#!/usr/bin/env python3
"""
UnpackImage.py - Android Partition Image Unpacker
Supports EROFS, EXT4, Sparse Images, .dat, and .dat.br with AVB metadata extraction.

Usage:
  Interactive:
    python UnpackImage.py
    (Or drag and drop an image onto the script)

  Command-line:
    python UnpackImage.py <image_path> [-y]
"""

import os
import sys
import shutil
import argparse
import subprocess
from pathlib import Path

# Resolve base tool directory
TOOL_DIR = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).parent.resolve()
os.chdir(TOOL_DIR)

PYTHON = sys.executable
BIN_DIR = TOOL_DIR / "bin"

# Setup environment with UTF-8 and binary tools on PATH
ENV = os.environ.copy()
ENV["PATH"] = str(BIN_DIR) + os.pathsep + ENV.get("PATH", "")
ENV["LANG"] = "C.UTF-8"
ENV["LC_ALL"] = "C.UTF-8"
ENV["PYTHONIOENCODING"] = "utf-8"

EROFS_MAGIC = b"\xE2\xE1\xF5\xE0"
AVB_MAGIC = b"AVBf"


def is_erofs_image(img_path: Path) -> bool:
    """Detect EROFS filesystem by checking superblock magic bytes at offset 1024."""
    try:
        with img_path.open("rb") as f:
            f.seek(1024)
            return f.read(4) == EROFS_MAGIC
    except Exception:
        return False


def fix_logd_caps(fs_config_path: Path) -> None:
    """Fix oversized capability values generated for logd in certain Android builds."""
    if not fs_config_path.exists():
        return
    try:
        text = fs_config_path.read_text(encoding="utf-8", errors="ignore")
        new_text = text.replace("0x4000040000040", "0x440000040") \
                       .replace("0x40000400004000040", "0x440000040")
        if new_text != text:
            fs_config_path.write_text(new_text, encoding="utf-8")
            print("  [+] Fixed logd capabilities in fs_config")
    except Exception as e:
        print(f"  [!] Note: could not check logd caps: {e}")


def sanitize_extracted_configs(config_dir: Path, name: str) -> None:
    """Ensure fs_config has root entry and file_contexts has no non-ASCII rules that crash libselinux."""
    fs_config = config_dir / f"{name}_fs_config"
    file_contexts = config_dir / f"{name}_file_contexts"

    # 1. Guarantee root '/' entry in fs_config for mkfs.erofs compatibility
    if fs_config.exists():
        try:
            fs_lines = fs_config.read_text(encoding="utf-8", errors="ignore").splitlines()
            has_root = any(line.startswith("/ ") or line.startswith("/\t") for line in fs_lines)
            if not has_root:
                root_perm = "/ 0 0 0755"
                for l in fs_lines:
                    parts = l.split()
                    if parts and parts[0] == name and len(parts) >= 4:
                        root_perm = f"/ {parts[1]} {parts[2]} {parts[3]}"
                        break
                fs_config.write_text(root_perm + "\n" + "\n".join(fs_lines) + "\n", encoding="utf-8")
        except Exception:
            pass

    # 2. Sanitize file_contexts: ensure wildcard exists and strip non-ASCII patterns
    if file_contexts.exists():
        try:
            fc_lines = file_contexts.read_text(encoding="utf-8", errors="ignore").splitlines()
            clean_lines = []
            has_wildcard = any(line.startswith(f"/{name}(/.*)?") for line in fc_lines)
            if not has_wildcard:
                clean_lines.append(f"/{name}(/.*)? u:object_r:system_file:s0")
                clean_lines.append(f"/{name} u:object_r:system_file:s0")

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
        except Exception:
            pass


def extract_avb_info(img_path: Path, config_dir: Path, name: str) -> dict:
    """Extract Android Verified Boot (AVB) metadata using avbtool."""
    avbtool = TOOL_DIR / "bin" / "avbtool.py"
    if not avbtool.exists():
        avbtool = TOOL_DIR / "bin" / "avbtool"

    if not avbtool.exists():
        return {}

    avb_txt = config_dir / f"{name}_avb.txt"

    try:
        cmd = [PYTHON, str(avbtool), "info_image", "--image", str(img_path)]
        result = subprocess.run(cmd, capture_output=True, text=True, env=ENV)
        output = result.stdout + result.stderr

        avb_txt.write_text(output, encoding="utf-8")

        meta = {}
        for line in output.splitlines():
            s = line.strip()
            if s.startswith("Partition Name:"):
                meta["partition_name"] = s.split(":", 1)[1].strip()
            elif s.startswith("Algorithm:"):
                meta["algorithm"] = s.split(":", 1)[1].strip()
            elif s.startswith("Hash Algorithm:"):
                meta["hash_algorithm"] = s.split(":", 1)[1].strip()
            elif s.startswith("VBMeta offset:"):
                meta["vbmeta_offset"] = s.split(":", 1)[1].strip()

        if meta:
            print(f"  [+] AVB metadata saved -> {avb_txt.name}")
            if meta.get("partition_name"):
                (config_dir / f"{name}_part_name.txt").write_text(
                    meta["partition_name"] + "\n", encoding="utf-8"
                )

        return meta

    except Exception as e:
        print(f"  [!] Note: AVB extraction skipped: {e}")
        return {}


def dump_avb_tail(img_path: Path, config_dir: Path, name: str) -> bool:
    """Dump AVB hashtree footer binary data from the image tail if present."""
    try:
        size = img_path.stat().st_size
        read_size = min(128 * 1024 * 1024, size)

        with img_path.open("rb") as f:
            if size > read_size:
                f.seek(size - read_size)
            data = f.read(read_size)

        idx = data.find(AVB_MAGIC)
        if idx >= 0:
            start = (size - read_size) + idx if size > read_size else idx
            with img_path.open("rb") as f:
                f.seek(start)
                tail = f.read()

            tail_path = config_dir / f"{name}_avb_tail.bin"
            tail_path.write_bytes(tail)
            print(f"  [+] AVB footer binary dumped -> {tail_path.name}")
            return True
    except Exception:
        pass

    return False


def unpack_image(img_path: Path, non_interactive: bool = False) -> bool:
    """Main extraction pipeline for a partition image."""
    img_path = img_path.resolve()
    if not img_path.exists():
        print(f"Error: File not found: {img_path}")
        return False

    name = img_path.stem
    if name.endswith(".new"):
        name = name[:-4]
    work_dir = img_path.parent

    print(f"\n==================================================")
    print(f"  Unpacking: {img_path.name}")
    print(f"  Partition: {name}")
    print(f"==================================================\n")

    final_img = img_path

    # Step 1: Handle brotli compressed images (.new.dat.br -> .new.dat)
    if img_path.suffix.lower() == ".br":
        print("[1/4] Decompressing Brotli archive (.new.dat.br -> .new.dat)...")
        brotli_tool = TOOL_DIR / "bin" / "brotli.exe"
        if not brotli_tool.exists():
            print("Error: brotli executable not found in bin/!")
            return False
        out_dat = img_path.with_suffix("")
        subprocess.run([str(brotli_tool), "-d", str(img_path), "-o", str(out_dat)], check=True, env=ENV)
        final_img = out_dat

    # Step 2: Handle block-based OTA images (.new.dat -> .img)
    if final_img.suffix.lower() in [".dat", ".new.dat"] or final_img.name.endswith(".new.dat"):
        transfer = work_dir / f"{name}.transfer.list"
        if not transfer.exists():
            print(f"Error: Transfer list not found: {transfer.name}")
            return False
        converted_img = work_dir / f"{name}.img"
        print("[2/4] Converting sparse block data (.new.dat -> .img)...")
        subprocess.run([PYTHON, str(TOOL_DIR / "bin" / "sdat2img.py"),
                        str(transfer), str(final_img), str(converted_img)], check=True, env=ENV)
        final_img = converted_img

    extract_folder = work_dir / name
    if extract_folder.exists():
        def _on_rm_error(func, path, exc_info):
            import stat
            try:
                os.chmod(path, stat.S_IWRITE)
                func(path)
            except Exception:
                pass
        try:
            shutil.rmtree(extract_folder, onexc=_on_rm_error)
        except TypeError:
            shutil.rmtree(extract_folder, onerror=_on_rm_error)
    extract_folder.mkdir(parents=True, exist_ok=True)

    config_dir = TOOL_DIR / "config"
    config_dir.mkdir(exist_ok=True)

    # Step 3: Extract AVB metadata
    print("[3/4] Checking for AVB metadata and footers...")
    avb_meta = extract_avb_info(final_img, config_dir, name)
    dump_avb_tail(final_img, config_dir, name)

    # Step 4: Extract filesystem contents
    is_erofs = is_erofs_image(final_img)
    print(f"[4/4] Filesystem detected: {'EROFS' if is_erofs else 'EXT4 / Sparse'}")

    if is_erofs:
        erofs_tool = TOOL_DIR / "bin" / "erofs" / "extract.erofs.exe"
        cmd = [
            str(erofs_tool),
            "-T16", "-x", "-f",
            "-i", str(final_img),
            "-o", str(work_dir)
        ]

        extracted_with_fast_tool = False
        if erofs_tool.exists():
            try:
                proc = subprocess.run(cmd, capture_output=True, env=ENV)
                if proc.returncode == 0:
                    extracted_with_fast_tool = True
                else:
                    print(f"  [i] Native extract.erofs reported code {proc.returncode}. Switching to robust inode walker...")
            except Exception as e:
                print(f"  [i] extract.erofs exception ({e}). Switching to robust inode walker...")

        if not extracted_with_fast_tool:
            try:
                import unpack_erofs
                unpack_erofs.unpack(final_img)
            except Exception as e:
                print(f"Error: EROFS extraction failed: {e}")
                return False

        # Move configs if generated in root by extract.erofs
        for suffix in ["_fs_config", "_file_contexts", "_fs_options"]:
            src = work_dir / f"config/{name}{suffix}"
            dest = config_dir / f"{name}{suffix}"
            if src.exists() and src.resolve() != dest.resolve():
                if dest.exists():
                    dest.unlink()
                shutil.move(str(src), str(dest))

    else:
        # EXT4 or Sparse image
        cmd = [
            PYTHON,
            str(TOOL_DIR / "bin" / "imgextractor.py"),
            "-i", str(final_img),
            "-o", str(work_dir),
            "-T", "16"
        ]
        subprocess.run(cmd, check=True, env=ENV)

        for suffix in ["_fs_config", "_file_contexts"]:
            src = work_dir / f"config/{name}{suffix}"
            dest = config_dir / f"{name}{suffix}"
            if src.exists() and src.resolve() != dest.resolve():
                if dest.exists():
                    dest.unlink()
                shutil.move(str(src), str(dest))

    # Post-extraction sanity fixes
    fs_config = config_dir / f"{name}_fs_config"
    if fs_config.exists():
        fix_logd_caps(fs_config)
    sanitize_extracted_configs(config_dir, name)

    # Summary
    total_size = sum(f.stat().st_size for f in extract_folder.rglob("*") if f.is_file())
    total_files = sum(1 for f in extract_folder.rglob("*") if f.is_file())

    print(f"\n==================================================")
    print(f"  UNPACK COMPLETED SUCCESSFULLY!")
    print(f"==================================================")
    print(f"  -> Extracted Files : {extract_folder} ({total_files} files, {total_size // 1048576} MB)")
    print(f"  -> Permissions     : config/{name}_fs_config")
    print(f"  -> SELinux Contexts: config/{name}_file_contexts")
    if avb_meta:
        print(f"  -> AVB Metadata    : config/{name}_avb.txt")
    print(f"\n  [Ready for BuildImage.py]")
    print(f"==================================================\n")

    return True


def main():
    parser = argparse.ArgumentParser(
        description="Android Partition Image Unpacker (EROFS, EXT4, Sparse, .dat, .dat.br)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Examples:
  Interactive / Drag-and-drop:
    python UnpackImage.py
    python UnpackImage.py my_product.img

  Non-interactive / Scripts:
    python UnpackImage.py my_product.img -y
"""
    )
    parser.add_argument("image", nargs="?", help="Path to partition image (.img, .dat, .dat.br)")
    parser.add_argument("-y", "--yes", action="store_true", help="Non-interactive mode (do not pause for Enter)")

    args = parser.parse_args()

    img_arg = args.image
    if not img_arg:
        print("--------------------------------------------------")
        print(" Android Image Unpacker")
        print(" Drag and drop an image file here or enter path:")
        print("--------------------------------------------------")
        try:
            raw_in = input("Image path: ").strip().strip('"')
            img_arg = raw_in if raw_in else None
        except Exception:
            img_arg = None

    if not img_arg:
        print("No image provided. Exiting.")
        return

    success = unpack_image(Path(img_arg), non_interactive=args.yes)

    if not args.yes and sys.stdin.isatty():
        try:
            input("Press Enter to exit...")
        except Exception:
            pass


if __name__ == "__main__":
    main()
