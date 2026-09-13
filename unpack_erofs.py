#!/usr/bin/env python3
import os
import sys
import re
import time
import struct
import subprocess
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

TOOL_DIR = Path(__file__).parent.resolve()
BIN_DIR = TOOL_DIR / "bin"
DUMP_EROFS = BIN_DIR / "erofs" / "dump.erofs.exe"

ENV = os.environ.copy()
ENV["LANG"] = "C.UTF-8"
ENV["LC_ALL"] = "C.UTF-8"
ENV["PYTHONIOENCODING"] = "utf-8"

def parse_inode_raw(f, nid):
    f.seek(nid * 32)
    raw = f.read(32)
    if len(raw) < 32:
        return None
    fmt, xcount, mode, nlink, size, res, u, ino, uid, gid, csum = struct.unpack('<HHHHIIIIHHI', raw)
    is_extended = (fmt & 1) != 0
    if is_extended:
        f.seek(nid * 32)
        raw_ext = f.read(64)
        fmt, xcount, mode, res1, size, u, ino, uid, gid, ctime, ctime_nsec, nlink = struct.unpack('<HHHHQIIIIQII', raw_ext[:52])
    
    perm = oct(mode & 0o7777)[2:]
    if len(perm) == 3:
        perm = "0" + perm
    elif len(perm) == 4:
        pass
    else:
        perm = perm.zfill(4)
        
    return {
        'nid': nid,
        'mode_oct': perm,
        'mode_raw': mode,
        'uid': uid,
        'gid': gid,
        'size': size,
        'is_dir': (mode & 0o170000) == 0o040000,
        'is_reg': (mode & 0o170000) == 0o100000,
        'is_lnk': (mode & 0o170000) == 0o120000,
        'xcount': xcount
    }

def traverse_erofs(img_path, root_nid=38):
    print(f"Scanning directory tree from root NID {root_nid}...")
    pattern = re.compile(r'^\s*(\d+)\s+(\d+)\s+(.+)$')
    visited_nids = set()
    queue = [('/', root_nid)]
    entries = []
    
    while queue:
        curr_path, curr_nid = queue.pop(0)
        if curr_nid in visited_nids:
            continue
        visited_nids.add(curr_nid)
        
        cmd = [str(DUMP_EROFS), f'--nid={curr_nid}', '--ls', str(img_path)]
        proc = subprocess.run(cmd, capture_output=True, env=ENV)
        if proc.returncode != 0:
            print(f"Warning: Failed to list NID {curr_nid} ({curr_path})")
            continue
            
        stdout_text = proc.stdout.decode('utf-8', errors='replace')
        for line in stdout_text.splitlines():
            m = pattern.match(line)
            if m:
                nid = int(m.group(1))
                ftype = int(m.group(2))
                name = m.group(3).strip()
                if name in ('.', '..'):
                    continue
                cp = curr_path.rstrip('/') + '/' + name
                entries.append((cp, nid, ftype))
                if ftype == 2:
                    queue.append((cp, nid))
                    
    print(f"Scan complete: Found {len(entries)} items ({len(visited_nids)} directories).")
    return entries

def extract_file_worker(args):
    img_path, rel_path, out_file_path, nid, expected_size = args
    cmd = [str(DUMP_EROFS), f'--nid={nid}', '--cat', str(img_path)]
    proc = subprocess.run(cmd, capture_output=True, env=ENV)
    if proc.returncode != 0:
        return rel_path, False, f"dump.erofs error code {proc.returncode}"
    
    data = proc.stdout
    if len(data) != expected_size:
        try:
            with open(out_file_path, 'wb') as out_f:
                out_f.write(data)
        except Exception:
            pass
        return rel_path, False, f"Size mismatch: expected {expected_size}, got {len(data)}"
        
    try:
        with open(out_file_path, 'wb') as out_f:
            out_f.write(data)
        return rel_path, True, len(data)
    except Exception as e:
        return rel_path, False, str(e)

def unpack(img_file: Path):
    img_file = img_file.resolve()
    name = img_file.stem
    work_dir = img_file.parent
    extract_folder = work_dir / name
    config_dir = TOOL_DIR / "config"
    config_dir.mkdir(exist_ok=True)
    
    print(f"Unpacking: {img_file.name}")
    print(f"Destination: {extract_folder}")
    
    with open(img_file, 'rb') as f:
        f.seek(1024)
        sb = f.read(128)
        magic, csum, f_compat, blkszbits, sb_extslots, root_nid = struct.unpack('<IIIBBH', sb[:16])
        if magic != 0xE0F5E1E2:
            raise ValueError(f"Not an EROFS image! Magic: {hex(magic)}")
        
        root_info = parse_inode_raw(f, root_nid)
    
    entries = traverse_erofs(img_file, root_nid)
    
    if extract_folder.exists():
        import shutil
        shutil.rmtree(extract_folder)
    extract_folder.mkdir(parents=True, exist_ok=True)
    
    fs_config_lines = []
    file_contexts_lines = []
    
    # Root entry for both / and partition name
    fs_config_lines.append(f"/ {root_info['uid']} {root_info['gid']} {root_info['mode_oct']}")
    fs_config_lines.append(f"{name} {root_info['uid']} {root_info['gid']} {root_info['mode_oct']}")
    file_contexts_lines.append(f"/{name}(/.*)? u:object_r:system_file:s0")
    file_contexts_lines.append(f"/{name} u:object_r:system_file:s0")
    
    print("Reading inode metadata...")
    items_to_extract = []
    
    with open(img_file, 'rb') as f:
        for rel_path, nid, ftype in entries:
            clean_rel = rel_path.lstrip('/')
            out_path = extract_folder / clean_rel
            info = parse_inode_raw(f, nid)
            
            fs_path = f"{name}/{clean_rel}"
            fs_config_lines.append(f"{fs_path} {info['uid']} {info['gid']} {info['mode_oct']}")
            
            # SELinux libselinux rejects non-ASCII patterns; only write ASCII paths to file_contexts
            try:
                clean_rel.encode('ascii')
                esc_path = "/" + re.escape(f"{name}/{clean_rel}")
                file_contexts_lines.append(f"{esc_path} u:object_r:system_file:s0")
            except UnicodeEncodeError:
                # Covered by parent wildcard /{name}(/.*)?
                pass
            
            if ftype == 2:
                out_path.mkdir(parents=True, exist_ok=True)
            elif ftype == 1:
                out_path.parent.mkdir(parents=True, exist_ok=True)
                items_to_extract.append((img_file, clean_rel, out_path, nid, info['size']))
    
    print(f"Extracting {len(items_to_extract)} files using 16 worker threads...")
    t0 = time.time()
    extracted_count = 0
    total_bytes = 0
    errors = []
    
    with ThreadPoolExecutor(max_workers=16) as pool:
        futures = {pool.submit(extract_file_worker, item): item for item in items_to_extract}
        for future in as_completed(futures):
            rel_path, success, res = future.result()
            if success:
                extracted_count += 1
                total_bytes += res
                if extracted_count % 500 == 0 or extracted_count == len(items_to_extract):
                    print(f"  Extracted {extracted_count}/{len(items_to_extract)} files ({total_bytes // 1048576} MB)...")
            else:
                errors.append((rel_path, res))
                print(f"  [Notice] {rel_path}: {res}")
    
    elapsed = time.time() - t0
    print(f"\nExtraction completed in {elapsed:.2f} seconds!")
    print(f"Total files extracted: {extracted_count}/{len(items_to_extract)}")
    print(f"Total size: {total_bytes / (1024*1024):.2f} MB")
        
    fs_config_file = config_dir / f"{name}_fs_config"
    fs_config_file.write_text("\n".join(fs_config_lines) + "\n", encoding="utf-8")
    print(f"Saved: {fs_config_file} ({len(fs_config_lines)} entries)")
    
    file_contexts_file = config_dir / f"{name}_file_contexts"
    file_contexts_file.write_text("\n".join(file_contexts_lines) + "\n", encoding="utf-8")
    print(f"Saved: {file_contexts_file} ({len(file_contexts_lines)} entries)")
    
    fs_options_file = config_dir / f"{name}_fs_options"
    fs_options_file.write_text("-zlz4hc,12 -C 32768 -T 1230768000\n", encoding="utf-8")
    print(f"Saved: {fs_options_file}")
    
    print("\nUNPACK COMPLETED SUCCESSFULLY!")
    print(f"-> Files: {extract_folder}")
    print(f"-> Configs: {fs_config_file}, {file_contexts_file}")

if __name__ == '__main__':
    if len(sys.argv) < 2:
        img = Path("good.img")
    else:
        img = Path(sys.argv[1])
    unpack(img)