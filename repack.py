#!/usr/bin/env python3
"""
repack.py - Android ROM Image Unpacker & Repacker Toolkit
Unified command-line and interactive dispatcher.
"""

import os
import sys
import argparse
from pathlib import Path

TOOL_DIR = Path(__file__).parent.resolve()

BANNER = r"""
   ___             __           _     __   ___                       __  
  / _ | ___  ___  / /____  ___ (_)___/ /  / _ \___ ___  ___ _____ / /__
 / __ |/ _ \/ _ \/ __/ _ \/ _ `/ / _  /  / , _/ -_) _ \/ _ `/ __//  '_/
/_/ |_/_//_/\___/\__/\___/\_,_/_/\_,_/  /_/|_|\__/ .__/\_,_/\__//_/\_\ 
                                                /_/                    
  Android EROFS / EXT4 Partition Unpack & Repack Toolkit
"""


def main():
    print(BANNER)

    parser = argparse.ArgumentParser(
        description="Android Partition Image Unpacker & Repacker Toolkit",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Commands:
  unpack    Unpack partition image (.img, .dat, .dat.br)
  build     Build partition image from folder (EROFS / EXT4)

Examples:
  python repack.py unpack my_product.img
  python repack.py build my_product -t 2
"""
    )

    subparsers = parser.add_subparsers(dest="command", help="Command to run")

    # Unpack sub-parser
    p_unpack = subparsers.add_parser("unpack", help="Unpack partition image")
    p_unpack.add_argument("image", nargs="?", help="Image path to unpack")
    p_unpack.add_argument("-y", "--yes", action="store_true", help="Non-interactive mode")

    # Build sub-parser
    p_build = subparsers.add_parser("build", help="Build partition image")
    p_build.add_argument("folder", nargs="?", help="Partition folder name to build")
    p_build.add_argument("-t", "--type", choices=["1", "2", "3", "4"], help="1=EXT4, 2=EROFS, 3=EXT4+AVB, 4=EROFS+AVB")
    p_build.add_argument("--key-bits", type=int, default=4096, help="RSA key bits for AVB signing")
    p_build.add_argument("-y", "--yes", action="store_true", help="Non-interactive mode")

    args = parser.parse_args()

    if args.command == "unpack":
        import UnpackImage
        UnpackImage.unpack_image(Path(args.image), non_interactive=args.yes)
    elif args.command == "build":
        import BuildImage
        BuildImage.build_partition_image(
            folder_name=args.folder,
            choice=args.type or "2",
            key_bits=args.key_bits,
            non_interactive=args.yes
        )
    else:
        # Interactive Mode
        print("Select an action:")
        print("  1) Unpack an Image (EROFS / EXT4 / .dat / .br)")
        print("  2) Build an Image from Partition Folder")
        print("  3) Exit")

        try:
            choice = input("\nChoose (1-3): ").strip()
            if choice == "1":
                import UnpackImage
                UnpackImage.main()
            elif choice == "2":
                import BuildImage
                BuildImage.main()
            else:
                print("Exiting.")
        except Exception:
            pass


if __name__ == "__main__":
    main()