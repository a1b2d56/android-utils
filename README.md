# Android Partition Repack Toolkit

[![CI & Tests](https://github.com/a1b2d56/android-utils/actions/workflows/ci.yml/badge.svg)](https://github.com/a1b2d56/android-utils/actions/workflows/ci.yml)
[![Python Version](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-Apache_2.0-green.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-lightgrey.svg)]()

A fast, battle-tested Android partition unpacker and repacker designed for modern Android 10 – 15+ ROMs (ColorOS, OxygenOS, HyperOS, OneUI, Pixel, LineageOS, etc.). Supports **EROFS** and **EXT4** with zero-configuration handling of SELinux contexts, permissions, and AVB 2.0 signatures.

> **New here?** Double-click `rp.bat` (or run `.\rp help`). See [RP_GUIDE.md](RP_GUIDE.md) for the everyday routine: status, build, check, and taking apps out of firmware zips.

---

## Why This Tool Exists

If you have tried unpacking and repacking modern Android vendor partitions (such as `my_product`, `system`, `vendor`, `odm`, or `cust`), you have likely hit one of several frustrating roadblocks with existing tools:

### 1. The EROFS "Bogus i_mode" Crash
```text
<E> erofs: bogus i_mode (0) @ nid 38519040
Extract: failed to initialize ErofsNode!
```
* **The Cause:** When raw partitions are pulled or dumped from devices, trailing unallocated zero blocks are frequently omitted or truncated. Traditional tools (like `extract.erofs`) attempt a linear scan over non-existent tail blocks and abort entirely.
* **Our Fix:** This toolkit features an automatic fallback to an inode-tree walker (`unpack_erofs.py`) that traverses from the root inode (`nid 38/39`) using parallel worker threads. It recovers 100% of intact data without crashing.

### 2. The Non-ASCII / Chinese Asset Bug
```text
config/my_product_file_contexts: line 3113 error due to: Non-ASCII characters found
<E> erofs: failed to open file contexts "config/my_product_file_contexts"
```
* **The Cause:** OEM ROMs frequently bundle regional asset files with Chinese or non-ASCII characters (e.g., `com.tencent.mm/微信扫一扫.png`, `com.heytap.yoli/免费领芒果会员.png`). `libselinux` inside `mkfs.erofs` and `e2fsdroid` explicitly rejects non-ASCII characters in regex rules.
* **Our Fix:** `file_contexts` is automatically sanitized prior to packing. Because the top-level wildcard rule (`/{partition}(/.*)?`) already assigns the correct security context to all subfiles, stripping redundant non-ASCII rules prevents `libselinux` crashes while maintaining full SELinux compliance.

### 3. Missing Root Inode in `fs_config`
```text
failed to find  in canned fs_config
```
* **The Cause:** `mkfs.erofs` resolves the filesystem root as `/`. If `fs_config` only defines `my_product 0 0 0755` without an explicit `/ 0 0 0755` entry, packing fails immediately.
* **Our Fix:** Both `UnpackImage.py` and `BuildImage.py` guarantee the root entry `/ 0 0 0755` is always present.

### 4. Preserved AVB 2.0 Signatures & Filesystem UUIDs
* When rebuilding partitions, bootloaders with Verified Boot enabled require hashtree footers. The toolkit automatically dumps existing AVB footers, extracts partition properties and salt, and can re-sign the output image using generated RSA-4096 keys. Original filesystem UUIDs from `_fs_options` are also preserved during repacking.

### 5. Automatic fs_config & SELinux Synchronization
```text
failed to find <path> in canned fs_config
```
* **The Cause:** When adding or removing files inside unpacked partition folders, repacking tools fail if new files are missing from the canned `fs_config`.
* **Our Fix:** `BuildImage.py` automatically synchronizes `fs_config` and `file_contexts` with your disk changes before packing. It assigns appropriate permissions (`0 0 0644` for files, `0 0 0755` for directories/executables, or inherits from sibling files) and prunes stale entries for deleted files. Zero manual configuration required.

---

## Supported Formats

| Format | Extension / Source | Unpack | Repack |
| :--- | :--- | :---: | :---: |
| **EROFS** | `.img` (read-only, LZ4 / LZ4HC) | Yes | Yes |
| **EXT4** | `.img` (sparse or raw) | Yes | Yes |
| **Block OTA** | `.new.dat` + `.transfer.list` | Yes | (Output as `.img`) |
| **Brotli Compressed** | `.new.dat.br` | Yes | (Output as `.img`) |

---

## Quick Start

### Prerequisites
* **Python 3.8+** installed and added to `PATH`.
* Windows 10/11 (64-bit) or Linux.

No external `pip` packages required — the toolkit runs entirely on the Python standard library.

### 1. Unpacking an Image

Drag and drop your image file onto `UnpackImage.py`, or run:

```bash
# Interactive / Drag & Drop
python UnpackImage.py my_product.img

# Non-interactive / Scripting
python UnpackImage.py my_product.img -y
```

This creates:
* `my_product/` – The extracted folder with all partition files.
* `config/my_product_fs_config` – Complete UID, GID, and octal permissions for every file and folder.
* `config/my_product_file_contexts` – SELinux security context mappings.
* `config/my_product_avb.txt` – Extracted AVB parameters (if partition has AVB).

### 2. Making Your Edits
Edit, add, or delete files inside the extracted folder (e.g. `my_product/`).

> [!TIP]
> You do not need to manually edit `fs_config` or `file_contexts` when adding or deleting files. `BuildImage.py` automatically detects added files on disk and assigns proper permissions, while pruning removed files before image generation.

### 3. Repacking the Image

```bash
# Interactive menu:
python BuildImage.py my_product
```

You will be presented with a simple menu:
```text
Detected folder: my_product
  1) Build EXT4 image (+50 MiB auto size)
  2) Build EROFS image (recommended for modern ROMs)
  3) Build EXT4 image + AVB footer
  4) Build EROFS image + AVB footer

Choose (1-4): 2
```

Or build non-interactively via CLI flags:
```bash
# Direct EROFS build
python BuildImage.py my_product -t 2 -y

# Direct EXT4 build with AVB signing
python BuildImage.py my_product -t 3 -y
```

Output image will be saved in `pack_output_{partition}/{partition}.img`.

---

## Unified Command Dispatcher (`repack.py`)

If you prefer a single command entry point:

```bash
# Unpack
python repack.py unpack my_product.img

# Repack
python repack.py build my_product -t 2
```

---

## Project Structure

```text
android-image-repack/
├── bin/                       # Native binaries (mkfs.erofs, e2fsprogs, openssl, etc.)
│   ├── e2fsprogs/             # mke2fs, e2fsdroid, e2fsck
│   ├── erofs/                 # mkfs.erofs, dump.erofs, extract.erofs, fsck.erofs
│   ├── avbtool.py             # Android Verified Boot tool
│   └── sdat2img.py            # Android sparse data converter
├── config/                    # Partition configs (fs_config, file_contexts, AVB info)
├── tests/                     # Automated unit tests
│   └── test_toolkit.py
├── .github/workflows/         # GitHub Actions (CI & automated releases)
│   ├── ci.yml
│   └── release.yml
├── BuildImage.py              # Main partition builder and signer
├── UnpackImage.py             # Main partition unpacker with fallbacks
├── unpack_erofs.py            # Parallel EROFS inode-walker engine
├── fix_context.py             # SELinux context and fs_config generator
├── repack.py                  # Unified CLI dispatcher
├── requirements.txt           # Python dependencies (stdlib only)
└── README.md
```

---

## Technical Details

### EROFS Compression & Cluster Size
Images are rebuilt using `mkfs.erofs` with LZ4HC compression:
```bash
mkfs.erofs --workers=16 -zlz4hc,12 -C 32768 -T 1230768000 --mount-point=/{name} ...
```
* `-zlz4hc,12`: Maximum LZ4HC compression level matching OEM stock ROM compression ratios.
* `-C 32768`: 32 KB pcluster size matching Android system requirements.
* `-T 1230768000`: Deterministic timestamp (Jan 1, 2009) matching AOSP build conventions.

### Running Tests

Run the automated test suite locally at any time:

```bash
python -m unittest discover -s tests -v
```

---

## Credits & Upstream Tools

* [erofs-utils](https://git.kernel.org/pub/scm/linux/kernel/git/xiang/erofs-utils.git) – EROFS user-space tools by Gao Xiang.
* [e2fsprogs](https://git.kernel.org/pub/scm/fs/ext2/e2fsprogs.git) – Theodore Ts'o.
* [avbtool](https://android.googlesource.com/platform/external/avb/) – Google AOSP.
* [sdat2img](https://github.com/xpirt/sdat2img) – xpirt.
* [imgextractor](https://github.com/AndroiableDroid) – ext4 unpacking logic.

---

## License

Distributed under the [Apache License 2.0](LICENSE). Free for personal, hobby, and commercial ROM development.
