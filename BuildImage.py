#!/usr/bin/env python3
"""
BuildImage.py - Android Partition Image Builder & Signer
Rebuilds Android partition folders into EXT4 or EROFS images, with optional AVB hashtree signing.

Usage:
  Interactive Menu:
    python BuildImage.py
    python BuildImage.py my_product

  Command-line Flags:
    python BuildImage.py my_product -t 2            # Build EROFS image
    python BuildImage.py my_product -t 1            # Build EXT4 image
    python BuildImage.py my_product -t 4 --avb      # Build EROFS + AVB signing
    python BuildImage.py my_product -t 2 -y         # Non-interactive / CI
"""

import os
import sys
import re
import shutil
import secrets
import argparse
import subprocess
from pathlib import Path

TOOL_DIR = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).parent.resolve()
os.chdir(TOOL_DIR)

BIN_DIR = TOOL_DIR / "bin"
ENV = os.environ.copy()
ENV["PATH"] = str(BIN_DIR) + os.pathsep + ENV.get("PATH", "")
ENV["LANG"] = "C.UTF-8"
ENV["LC_ALL"] = "C.UTF-8"
ENV["PYTHONIOENCODING"] = "utf-8"


def parse_avb_info(avb_txt: Path) -> dict:
    """Parse AVB metadata from avbtool info_image output."""
    meta = {
        "algorithm": "",
        "hash_algorithm": "sha256",
        "partition_name": "",
        "props": []
    }

    if not avb_txt.exists():
        return meta

    for line in avb_txt.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = line.strip()
        if s.startswith("Algorithm:"):
            meta["algorithm"] = s.split(":", 1)[1].strip()
        elif s.startswith("Hash Algorithm:"):
            meta["hash_algorithm"] = s.split(":", 1)[1].strip()
        elif s.startswith("Partition Name:"):
            meta["partition_name"] = s.split(":", 1)[1].strip()
        elif s.startswith("Prop:"):
            m = re.match(r"Prop:\s*([^\s]+)\s*->\s*'?(.+?)'?\s*$", s)
            if m:
                k = m.group(1)
                v = m.group(2).strip("'\"")
                meta["props"].append((k, v))

    return meta


def add_avb_footer(img_path: Path, config_dir: Path, name: str, key_bits: int = 4096) -> bool:
    """Add AVB hashtree footer to the built partition image."""
    avbtool = TOOL_DIR / "bin" / "avbtool.py"
    if not avbtool.exists():
        avbtool = TOOL_DIR / "bin" / "avbtool"

    if not avbtool.exists():
        print("  [!] Warning: avbtool not found, skipping AVB footer")
        return False

    avb_txt = config_dir / f"{name}_avb.txt"
    meta = parse_avb_info(avb_txt)

    algorithm = meta["algorithm"]
    hash_algorithm = meta["hash_algorithm"] or "sha256"
    partition = meta["partition_name"] or name
    props = meta["props"]

    desired_bits = key_bits
    m = re.match(r"SHA256_RSA(\d+)$", algorithm or "")
    if m:
        try:
            desired_bits = int(m.group(1))
        except ValueError:
            pass

    openssl = TOOL_DIR / "bin" / "openssl.exe"
    key_private = None

    if algorithm == "NONE":
        algorithm = None

    if openssl and openssl.exists():
        if not algorithm or not algorithm.startswith("SHA256_RSA"):
            algorithm = f"SHA256_RSA{desired_bits}"

        key_private = config_dir / f"{name}_{desired_bits}_new_private.pem"

        if not key_private.exists():
            print(f"  Generating RSA-{desired_bits} signing key -> {key_private.name}...")
            cmd = [
                str(openssl), "genpkey",
                "-algorithm", "RSA",
                "-pkeyopt", f"rsa_keygen_bits:{desired_bits}",
                "-outform", "PEM",
                "-out", str(key_private)
            ]
            subprocess.run(cmd, check=True, env=ENV)

    python_exe = sys.executable
    cmd = [python_exe, str(avbtool), "add_hashtree_footer", "--image", str(img_path)]

    cmd.extend([
        "--partition_name", partition,
        "--do_not_generate_fec",
        "--hash_algorithm", hash_algorithm
    ])

    for k, v in props:
        cmd.extend(["--prop", f"{k}:{v}"])

    cmd.extend(["--salt", secrets.token_hex(16)])

    if key_private and key_private.exists() and algorithm:
        cmd.extend(["--key", str(key_private), "--algorithm", algorithm])

    print(f"  Adding AVB hashtree footer (partition={partition}, algo={algorithm or 'unsigned'})...")
    subprocess.run(cmd, check=True, env=ENV)
    return True


def sanitize_build_configs(config_dir: Path, name: str, folder_path: Path = None) -> tuple:
    """Verify, synchronize with disk state, and sanitize fs_config and file_contexts prior to image generation."""
    fs_config = config_dir / f"{name}_fs_config"
    file_contexts = config_dir / f"{name}_file_contexts"

    if not fs_config.exists():
        return False, f"Missing config file: {fs_config}"

    if folder_path is None:
        candidate = TOOL_DIR / name
        if candidate.exists() and candidate.is_dir():
            folder_path = candidate

    # 1. Sync fs_config with disk if folder_path exists
    if folder_path and folder_path.exists() and folder_path.is_dir():
        try:
            fs_lines = fs_config.read_text(encoding="utf-8", errors="ignore").splitlines()
            existing_entries = {}
            header_lines = []

            for line in fs_lines:
                line_str = line.strip()
                if not line_str:
                    continue
                parts = line_str.split()
                if not parts:
                    continue
                key = parts[0]
                if key in ["/", name, f"{name}/", f"/{name}", f"/{name}/"]:
                    if line_str not in header_lines:
                        header_lines.append(line_str)
                else:
                    existing_entries[key] = line_str

            disk_items = {}
            for p in folder_path.rglob("*"):
                rel = p.relative_to(folder_path).as_posix()
                disk_items[rel] = p

            def get_default_perm(rel_path: str, is_dir: bool, disk_p: Path) -> str:
                if is_dir:
                    return "0 0 0755"
                parent_rel = disk_p.parent.relative_to(folder_path).as_posix()
                if parent_rel != ".":
                    parent_key = f"{name}/{parent_rel}"
                    for k, v in existing_entries.items():
                        if k.startswith(parent_key + "/"):
                            parts = v.split()
                            if len(parts) >= 4:
                                return f"{parts[1]} {parts[2]} {parts[3]}"
                if "/bin/" in f"/{rel_path}/" or rel_path.startswith("bin/") or rel_path.endswith(".sh"):
                    return "0 2000 0755"
                return "0 0 0644"

            updated_entries = {}
            pruned_count = 0
            new_count = 0

            for key, line_str in existing_entries.items():
                rel = key
                if rel.startswith(f"{name}/"):
                    rel = rel[len(name) + 1:]
                elif rel.startswith(f"/{name}/"):
                    rel = rel[len(name) + 2:]
                elif rel.startswith("/"):
                    rel = rel[1:]

                colon_rel = rel.replace(":", "\uf03a")
                if rel in disk_items or colon_rel in disk_items:
                    updated_entries[key] = line_str
                else:
                    pruned_count += 1

            for rel, disk_p in disk_items.items():
                key = f"{name}/{rel}"
                colon_key = key.replace("\uf03a", ":")
                if key not in updated_entries and colon_key not in updated_entries:
                    is_dir = disk_p.is_dir()
                    perm = get_default_perm(rel, is_dir, disk_p)
                    updated_entries[key] = f"{key} {perm}"
                    if "\uf03a" in key:
                        alt_key = key.replace("\uf03a", ":")
                        updated_entries[alt_key] = f"{alt_key} {perm}"
                    new_count += 1
                elif "\uf03a" in key and key not in updated_entries:
                    perm_str = updated_entries[colon_key].split(maxsplit=1)[1]
                    updated_entries[key] = f"{key} {perm_str}"

            final_lines = []
            if not any(h.startswith("/ ") for h in header_lines):
                final_lines.append("/ 0 0 0755")
            final_lines.extend(header_lines)
            for k in sorted(updated_entries.keys()):
                final_lines.append(updated_entries[k])

            fs_config.write_text("\n".join(final_lines) + "\n", encoding="utf-8")
            if new_count > 0 or pruned_count > 0:
                print(f"  [+] Auto-synced fs_config with disk: added {new_count} item(s), pruned {pruned_count} deleted item(s)")
        except Exception as e:
            print(f"  [!] Warning: fs_config sync failed: {e}")

    # 2. Guarantee root '/' entry in fs_config
    try:
        fs_text = fs_config.read_text(encoding="utf-8", errors="ignore")
        if not fs_text.startswith("/ ") and "\n/ " not in fs_text:
            fs_config.write_text(f"/ 0 0 0755\n{fs_text}", encoding="utf-8")
            print("  [+] Verified root '/' entry in fs_config")
    except Exception as e:
        print(f"  [!] Warning: fs_config root check failed: {e}")

    # 3. Sanitize file_contexts: ensure wildcard exists and strip non-ASCII lines
    if file_contexts.exists():
        try:
            fc_lines = file_contexts.read_text(encoding="utf-8", errors="ignore").splitlines()
            clean_lines = []
            has_wildcard = any(line.startswith(f"/{name}(/.*)?") for line in fc_lines)
            if not has_wildcard:
                fallback_ctx = "vendor_file:s0" if any(x in name.lower() for x in ["odm", "vendor"]) else "system_file:s0"
                clean_lines.append(f"/{name}(/.*)? u:object_r:{fallback_ctx}")
                clean_lines.append(f"/{name} u:object_r:{fallback_ctx}")

            stripped_count = 0
            for line in fc_lines:
                try:
                    line.encode("ascii")
                    clean_lines.append(line)
                except UnicodeEncodeError:
                    stripped_count += 1

            if stripped_count > 0 or not has_wildcard:
                file_contexts.write_text("\n".join(clean_lines) + "\n", encoding="utf-8")
                if stripped_count > 0:
                    print(f"  [+] Sanitized {stripped_count} non-ASCII regex rule(s) from file_contexts")
        except Exception as e:
            print(f"  [!] Warning: file_contexts sanitization failed: {e}")

    return True, "OK"


def build_partition_image(
    folder_name: str,
    choice: str = "2",
    key_bits: int = 4096,
    non_interactive: bool = False
) -> bool:
    """Build EXT4 or EROFS image from extracted partition folder."""
    raw_path = Path(folder_name)
    if raw_path.exists() and raw_path.is_dir():
        folder_path = raw_path.resolve()
        name = folder_path.name
    elif (TOOL_DIR / folder_name).exists() and (TOOL_DIR / folder_name).is_dir():
        folder_path = (TOOL_DIR / folder_name).resolve()
        name = Path(folder_name).name
    else:
        name = Path(folder_name).name
        folder_path = TOOL_DIR / name

    if not folder_path.exists() or not folder_path.is_dir():
        print(f"\nError: Folder '{name}' not found at {folder_path}!")
        return False

    config_dir = TOOL_DIR / "config"
    ok, msg = sanitize_build_configs(config_dir, name, folder_path=folder_path)
    if not ok:
        print(f"\nError: {msg}")
        return False

    fs_config = config_dir / f"{name}_fs_config"
    file_contexts = config_dir / f"{name}_file_contexts"
    out_dir = TOOL_DIR / f"pack_output_{name}"
    img_path = out_dir / f"{name}.img"

    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    add_avb = choice in ["3", "4"]
    build_erofs = choice in ["2", "4"]

    print(f"\n==================================================")
    print(f"  Building: {name}.img ({'EROFS' if build_erofs else 'EXT4'})")
    print(f"  Source  : {folder_path}")
    print(f"  AVB Sign: {'Enabled' if add_avb else 'Disabled'}")
    print(f"==================================================\n")

    if not build_erofs:
        print(f"[1/2] Creating EXT4 filesystem...")
        size = sum(f.stat().st_size for f in folder_path.rglob("*") if f.is_file())
        blocks = (size + 50 * 1024 * 1024 + 4095) // 4096
        inodes = sum(1 for _ in open(fs_config, encoding="utf-8", errors="ignore")) + 1000

        mke2fs_tool = TOOL_DIR / "bin" / "e2fsprogs" / "mke2fs.exe"
        e2fsdroid_tool = TOOL_DIR / "bin" / "e2fsprogs" / "e2fsdroid.exe"

        subprocess.run([
            str(mke2fs_tool),
            "-t", "ext4", "-b", "4096", "-O", "^has_journal",
            "-L", name, "-I", "256", "-M", f"/{name}", "-m", "0",
            "-N", str(inodes), str(img_path), str(blocks)
        ], check=True, env=ENV)

        print(f"[2/2] Injecting files and SELinux contexts with e2fsdroid...")
        subprocess.run([
            str(e2fsdroid_tool),
            "-e", "-T", "1230768000",
            "-C", str(fs_config), "-S", str(file_contexts),
            "-f", name, "-a", f"/{name}", str(img_path)
        ], check=True, env=ENV)

        mb = img_path.stat().st_size // 1048576
        print(f"\n[+] EXT4 image created -> {mb} MB")

    else:
        print(f"[1/2] Building EROFS filesystem with mkfs.erofs...")
        fs_options_file = config_dir / f"{name}_fs_options"
        uuid_arg = None
        if fs_options_file.exists():
            text = fs_options_file.read_text(encoding="utf-8", errors="ignore")
            m = re.search(r"-U\s+([0-9a-fA-F-]+)", text)
            if not m:
                m = re.search(r"Filesystem UUID:\s+([0-9a-fA-F-]+)", text)
            if m:
                uuid_arg = m.group(1).strip()

        mkfs_tool = TOOL_DIR / "bin" / "erofs" / "mkfs.erofs.exe"
        cmd = [
            str(mkfs_tool),
            "--workers=16", "-zlz4hc,12", "-C", "32768", "-T", "1230768000",
            "--mount-point=/" + name,
            "--fs-config-file=" + str(fs_config),
            "--file-contexts=" + str(file_contexts),
        ]
        if uuid_arg:
            cmd.extend(["-U", uuid_arg])
        cmd.extend([str(img_path), str(folder_path)])
        subprocess.run(cmd, check=True, env=ENV)
        mb = img_path.stat().st_size // 1048576
        print(f"\n[+] EROFS image created -> {mb} MB")

    if add_avb:
        print(f"\n[AVB] Signing image with AVB footer...")
        try:
            add_avb_footer(img_path, config_dir, name, key_bits=key_bits)
            final_size = img_path.stat().st_size // 1048576
            print(f"[+] Final image with AVB -> {final_size} MB")
        except Exception as e:
            print(f"[!] Warning: AVB footer failed: {e}")

    print(f"\n==================================================")
    print(f"  BUILD COMPLETED SUCCESSFULLY!")
    print(f"  Output: {img_path.resolve()}")
    print(f"==================================================\n")
    return True


def main():
    parser = argparse.ArgumentParser(
        description="Android Partition Image Repacker (EXT4 & EROFS with AVB signing support)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Examples:
  Interactive Menu:
    python BuildImage.py
    python BuildImage.py my_product

  Direct Build Options:
    python BuildImage.py my_product -t 2            # Build EROFS image
    python BuildImage.py my_product -t 1            # Build EXT4 image
    python BuildImage.py my_product -t 4 --avb      # Build EROFS + AVB signing
    python BuildImage.py my_product -t 2 -y         # Non-interactive mode
"""
    )
    parser.add_argument("folder", nargs="?", help="Partition folder name (e.g. system, vendor, product, my_product)")
    parser.add_argument("-t", "--type", choices=["1", "2", "3", "4"], help="1=EXT4, 2=EROFS, 3=EXT4+AVB, 4=EROFS+AVB")
    parser.add_argument("--key-bits", type=int, default=4096, help="RSA key bits for AVB signing (default: 4096)")
    parser.add_argument("-y", "--yes", action="store_true", help="Non-interactive mode (do not pause for Enter)")

    args = parser.parse_args()

    # Step 1: Determine folder
    folder = args.folder
    if not folder:
        print("--------------------------------------------------")
        print(" Android Partition Image Builder")
        print(" Enter partition folder name to build:")
        print("--------------------------------------------------")
        try:
            folder = input("Folder name (e.g. system/vendor/product): ").strip().strip('"')
        except Exception:
            folder = None

    if not folder:
        print("No folder specified. Exiting.")
        return

    name = Path(folder).name
    if not (TOOL_DIR / name).exists():
        print(f"\nError: Folder '{name}' not found in {TOOL_DIR}!")
        return

    # Step 2: Determine build type
    choice = args.type
    if not choice:
        print(f"\nDetected folder: {name}")
        print("  1) Build EXT4 image (+50 MiB auto size)")
        print("  2) Build EROFS image (recommended for modern ROMs)")
        print("  3) Build EXT4 image + AVB footer")
        print("  4) Build EROFS image + AVB footer")

        while True:
            try:
                choice = input("\nChoose (1-4): ").strip()
                if choice in ["1", "2", "3", "4"]:
                    break
                print("Please enter 1, 2, 3, or 4.")
            except Exception:
                choice = "2"
                break

    success = build_partition_image(
        folder_name=name,
        choice=choice,
        key_bits=args.key_bits,
        non_interactive=args.yes
    )

    if not args.yes and sys.stdin.isatty():
        try:
            input("Done! Press Enter to exit...")
        except Exception:
            pass


if __name__ == "__main__":
    main()
