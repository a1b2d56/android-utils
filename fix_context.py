#!/usr/bin/env python3
"""
Filesystem Config Creator - Generate Android fs_config and file_contexts files.

This tool generates filesystem configuration and SELinux context files for
Android vendor, odm, system, and other partitions. It scans directories and
creates appropriate permissions and security contexts for all files.
"""

import os
import sys
import argparse
import subprocess
from pathlib import Path
from typing import Optional, Set


__version__ = "1.1.0"
__author__ = "Android Build Tools"


BANNER = """
╔═══════════════════════════════════════════════════════════════╗
║           Android Filesystem Config Creator                   ║
║       Generate fs_config and file_contexts files              ║
╚═══════════════════════════════════════════════════════════════╝
"""

# SELinux context mappings
CONTEXTS = {
    'vendor': {
        'bin': 'u:object_r:vendor_file:s0',
        'bin_hw': 'u:object_r:hal_allocator_default_exec:s0',
        'shell': 'u:object_r:vendor_qti_init_shell_exec:s0',
        'default': 'u:object_r:vendor_file:s0',
        'overlay': 'u:object_r:vendor_overlay_file:s0',
        'config': 'u:object_r:vendor_configs_file:s0',
    },
    'odm': {
        'bin': 'u:object_r:vendor_file:s0',
        'bin_hw': 'u:object_r:hal_allocator_default_exec:s0',
        'shell': 'u:object_r:vendor_qti_init_shell_exec:s0',
        'default': 'u:object_r:vendor_file:s0',
        'overlay': 'u:object_r:vendor_overlay_file:s0',
        'config': 'u:object_r:vendor_configs_file:s0',
    },
    'system': {
        'bin': 'u:object_r:update_engine_exec:s0',
        'shell': 'u:object_r:update_engine_exec:s0',
        'default': 'u:object_r:system_file:s0',
        'overlay': 'u:object_r:system_file:s0',
        'config': 'u:object_r:system_file:s0',
    },
}


def is_quiet_mode() -> bool:
    """Check if quiet mode is enabled via command line args."""
    return '-q' in sys.argv or '--quiet' in sys.argv


class CustomArgumentParser(argparse.ArgumentParser):
    """Custom parser that prints banner before help/errors (unless quiet)."""
    
    def print_help(self, file=None):
        if not is_quiet_mode():
            print(BANNER, file=file or sys.stdout)
        super().print_help(file)
    
    def print_usage(self, file=None):
        if not is_quiet_mode():
            print(BANNER, file=file or sys.stderr)
        super().print_usage(file)
    
    def error(self, message):
        if not is_quiet_mode():
            print(BANNER, file=sys.stderr)
            print(f'\n{self.prog}: error: {message}', file=sys.stderr)
        sys.exit(2)


def get_file_type(filepath: str) -> str:
    """Run the 'file' command and return its output."""
    try:
        result = subprocess.run(
            ['file', filepath],
            capture_output=True,
            text=True,
            check=False
        )
        return result.stdout
    except Exception:
        return ""


def find_file_contexts(dirpath: str, tmp_dir: str) -> Optional[str]:
    """Find the first *file_contexts file in the directory tree."""
    search_path = os.path.join(tmp_dir, dirpath)
    for root, dirs, files in os.walk(search_path):
        for file in files:
            if file.endswith('file_contexts'):
                return os.path.join(root, file)
    return None


def get_contexts(dirpath: str) -> dict:
    """Get SELinux context mappings for a partition."""
    if dirpath in CONTEXTS:
        return CONTEXTS[dirpath]
    return CONTEXTS['system']


def load_existing_entries(fsconfig: str) -> Set[str]:
    """Load existing fs_config entries for deduplication."""
    entries = set()
    if os.path.exists(fsconfig):
        with open(fsconfig, 'r', errors='ignore') as f:
            for line in f:
                parts = line.strip().split()
                if parts:
                    entries.add(parts[0])
    return entries


def load_selinux_entries(selinux_file: str) -> Set[str]:
    """Load existing selinux file_contexts entries for deduplication."""
    entries = set()
    if selinux_file and os.path.exists(selinux_file):
        with open(selinux_file, 'r', errors='ignore') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    parts = line.split()
                    if parts:
                        # First part is the path pattern
                        entries.add(parts[0])
    return entries


def escape_selinux_path(path: str) -> str:
    """Escape special regex characters in path for SELinux file_contexts format."""
    # Characters that need escaping in SELinux file_contexts regex
    # Common ones: . + [ ] ( ) { } | ^ $ * ? \
    special_chars = {
        '.': r'\.',
        '+': r'\+',
        '[': r'\[',
        ']': r'\]',
        '(': r'\(',
        ')': r'\)',
        '{': r'\{',
        '}': r'\}',
        '|': r'\|',
        '^': r'\^',
        '$': r'\$',
        '*': r'\*',
        '?': r'\?',
    }
    
    result = path
    for char, escaped in special_chars.items():
        result = result.replace(char, escaped)
    
    return result


def is_bin_path(filepath: str) -> bool:
    """Check if filepath is under a bin directory."""
    normalized = filepath.replace('\\', '/')
    parts = normalized.split('/')
    for part in parts[:-1]:
        if part == 'bin':
            return True
    return False


def is_bin_hw_path(filepath: str) -> bool:
    """Check if filepath is under a bin/hw directory."""
    normalized = filepath.replace('\\', '/')
    parts = normalized.split('/')
    for i in range(len(parts) - 1):
        if parts[i] == 'bin' and i + 1 < len(parts) and parts[i + 1] == 'hw':
            return True
    return False


def fix_contexts(dirpath: str, tmp_dir: str, output_dir: Optional[str] = None,
                 verbose: bool = False, dry_run: bool = False, quiet: bool = False) -> dict:
    """Generate filesystem configs and SELinux contexts for a partition."""
    stats = {
        'directories': 0,
        'executables': 0,
        'regular_files': 0,
        'skipped': 0,
    }
    
    if output_dir:
        config_dir = output_dir
    else:
        config_dir = os.path.join(tmp_dir, "config")
    
    fsconfig = os.path.join(config_dir, f"{dirpath}_fs_config")
    fscontexts = os.path.join(config_dir, f"{dirpath}_file_contexts")
    
    contexts = get_contexts(dirpath)
    bincontext = contexts['bin']
    bin_hw_context = contexts.get('bin_hw', contexts['bin'])
    shellcontext = contexts['shell']
    default_context = contexts['default']
    
    if dirpath in ('vendor', 'odm'):
        selinux_file = os.path.join(tmp_dir, "vendor/etc/selinux/vendor_file_contexts")
    else:
        selinux_file = find_file_contexts(dirpath, tmp_dir)
    
    if verbose and not quiet:
        print(f"  Configuration:")
        print(f"    Partition:     {dirpath}")
        print(f"    TMP directory: {tmp_dir}")
        print(f"    Output dir:    {config_dir}")
        print(f"    fs_config:     {fsconfig}")
        print(f"    file_contexts: {fscontexts}")
        print(f"    selinux_file:  {selinux_file or 'Not found'}")
        print()
    
    if not dry_run:
        os.makedirs(config_dir, exist_ok=True)
    
    fsconfig_entries = load_existing_entries(fsconfig)
    selinux_entries = load_selinux_entries(selinux_file)
    
    fsconfig_lines = []
    fscontexts_lines = []
    selinux_lines = []
    
    search_path = os.path.join(tmp_dir, dirpath)
    
    if not os.path.exists(search_path):
        if not quiet:
            print(f"  Error: Directory not found: {search_path}", file=sys.stderr)
        return stats
    
    for root, dirs, files in os.walk(search_path):
        rel_dir = os.path.relpath(root, os.path.join(tmp_dir, dirpath))
        
        if rel_dir != '.':
            config_key = f"{dirpath}/{rel_dir}"
            if config_key not in fsconfig_entries:
                fsconfig_lines.append(f"{dirpath}/{rel_dir} 0 0 0755")
                
                # Determine correct context for directory
                # Check for overlay (starts with 'overlay' or contains '/overlay')
                if rel_dir.startswith('overlay') or '/overlay' in rel_dir:
                    dir_context = contexts['overlay']
                # Check for etc (starts with 'etc' or contains '/etc') - vendor/odm only
                elif dirpath in ('vendor', 'odm') and (rel_dir.startswith('etc') or '/etc' in rel_dir):
                    dir_context = contexts['config']
                else:
                    dir_context = default_context
                
                escaped_dir = escape_selinux_path(f"/{dirpath}/{rel_dir}")
                fscontexts_lines.append(f"{escaped_dir} {dir_context}")
                stats['directories'] += 1
                
                if verbose and not quiet:
                    print(f"    [DIR]  {dirpath}/{rel_dir}")
        
        for filename in files:
            filepath = os.path.join(root, filename)
            rel_path = os.path.relpath(filepath, os.path.join(tmp_dir, dirpath))
            
            basefile = os.path.basename(rel_path)
            config_key = f"{dirpath}/{rel_path}"
            
            if basefile == '[':
                stats['skipped'] += 1
                continue
            
            if config_key in fsconfig_entries:
                stats['skipped'] += 1
                continue
            
            if is_bin_path(rel_path):
                fsconfig_lines.append(f"{dirpath}/{rel_path} 0 2000 0755")
                filetype = get_file_type(filepath)
                
                if verbose and not quiet:
                    print(f"    [DEBUG] {rel_path} -> filetype: {filetype.strip()}")
                
                is_hw = is_bin_hw_path(rel_path)
                effective_bincontext = bin_hw_context if is_hw else bincontext
                
                if 'ASCII text executable' in filetype:
                    escaped_path = escape_selinux_path(f"/{dirpath}/{rel_path}")
                    fscontexts_lines.append(f"{escaped_path} {shellcontext}")
                    if escaped_path not in selinux_entries:
                        selinux_lines.append(f"{escaped_path} {shellcontext}")
                        selinux_entries.add(escaped_path)
                    
                    if verbose and not quiet:
                        print(f"    [SHELL] {dirpath}/{rel_path}")
                
                elif 'LSB executable' in filetype or 'LSB shared object' in filetype or '/system/bin/linker64' in filetype:
                    escaped_path = escape_selinux_path(f"/{dirpath}/{rel_path}")
                    fscontexts_lines.append(f"{escaped_path} {effective_bincontext}")
                    if escaped_path not in selinux_entries:
                        selinux_lines.append(f"{escaped_path} {effective_bincontext}")
                        selinux_entries.add(escaped_path)
                    
                    if verbose and not quiet:
                        hw_marker = " (hw)" if is_hw else ""
                        print(f"    [BIN{hw_marker}]  {dirpath}/{rel_path}")
                
                else:
                    escaped_path = escape_selinux_path(f"/{dirpath}/{rel_path}")
                    fscontexts_lines.append(f"{escaped_path} {effective_bincontext}")
                    if escaped_path not in selinux_entries:
                        selinux_lines.append(f"{escaped_path} {effective_bincontext}")
                        selinux_entries.add(escaped_path)
                    
                    if verbose and not quiet:
                        hw_marker = " (hw)" if is_hw else ""
                        print(f"    [EXEC{hw_marker}] {dirpath}/{rel_path}")
                
                stats['executables'] += 1
            
            else:
                fsconfig_lines.append(f"{dirpath}/{rel_path} 0 0 0644")
                escaped_path = escape_selinux_path(f"/{dirpath}/{rel_path}")
                
                # Check for overlay (starts with 'overlay/' or contains '/overlay/')
                if rel_path.startswith('overlay/') or '/overlay/' in rel_path:
                    fscontexts_lines.append(f"{escaped_path} {contexts['overlay']}")
                
                # Check for etc (starts with 'etc/' or contains '/etc/') - vendor/odm only
                elif dirpath in ('vendor', 'odm') and (rel_path.startswith('etc/') or '/etc/' in rel_path):
                    fscontexts_lines.append(f"{escaped_path} {contexts['config']}")
                
                else:
                    fscontexts_lines.append(f"{escaped_path} {default_context}")
                
                stats['regular_files'] += 1
                
                if verbose and not quiet:
                    print(f"    [FILE] {dirpath}/{rel_path}")
    
    if dry_run and not quiet:
        print("\n  --- DRY RUN: Would write to fs_config ---")
        for line in fsconfig_lines[:10]:
            print(f"    {line}")
        if len(fsconfig_lines) > 10:
            print(f"    ... and {len(fsconfig_lines) - 10} more lines")
        
        print("\n  --- DRY RUN: Would write to file_contexts ---")
        for line in fscontexts_lines[:10]:
            print(f"    {line}")
        if len(fscontexts_lines) > 10:
            print(f"    ... and {len(fscontexts_lines) - 10} more lines")
        
        if selinux_lines:
            print(f"\n  --- DRY RUN: Would write {len(selinux_lines)} lines to selinux_file ---")
    
    if not dry_run:
        with open(fsconfig, 'a') as f:
            for line in fsconfig_lines:
                f.write(line + '\n')
        
        with open(fscontexts, 'a') as f:
            for line in fscontexts_lines:
                f.write(line + '\n')
        
        if selinux_file and selinux_lines:
            os.makedirs(os.path.dirname(selinux_file), exist_ok=True)
            with open(selinux_file, 'a') as f:
                for line in selinux_lines:
                    f.write(line + '\n')
    
    return stats


def main():
    # Check quiet mode early
    quiet = is_quiet_mode()
    
    parser = CustomArgumentParser(
        prog='fs_config_creator',
        description='Generate fs_config and file_contexts files for Android partitions.',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  %(prog)s vendor /tmp/rom_extract
      Generate configs for vendor partition (output: /tmp/rom_extract/config/)

  %(prog)s -v odm /tmp/rom_extract
      Generate configs for odm partition with verbose output

  %(prog)s --dry-run system /tmp/rom_extract
      Preview what would be generated without writing files

  %(prog)s -a /tmp/rom_extract
      Process all standard partitions (vendor, odm, system, product)

  %(prog)s -o ./out/config vendor /tmp/rom_extract
      Generate configs to custom output directory ./out/config/

SELinux Contexts Applied:
  vendor/odm /bin/:        vendor_file
  vendor/odm /bin/hw/:     hal_allocator_default_exec
  vendor/odm shell:        vendor_qti_init_shell_exec
  vendor/odm files:        vendor_file
  vendor/odm overlay:      vendor_overlay_file
  vendor/odm config:       vendor_configs_file
  system executables:      update_engine_exec
  system files:            system_file

Output Files:
  <output_dir>/<partition>_fs_config      - Filesystem permissions
  <output_dir>/<partition>_file_contexts  - SELinux contexts
  <partition>/etc/selinux/*               - Partition selinux file (updated)
        '''
    )
    
    parser.add_argument(
        'partition',
        nargs='?',
        help='Partition name to process (vendor, odm, system, product, etc.)'
    )
    
    parser.add_argument(
        'tmp_dir',
        nargs='?',
        help='Base directory containing extracted partition files'
    )
    
    parser.add_argument(
        '-a', '--all',
        action='store_true',
        help='Process all standard partitions (vendor, odm, system, product)'
    )
    
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Enable verbose output showing each processed file'
    )
    
    parser.add_argument(
        '-n', '--dry-run',
        action='store_true',
        help='Show what would be done without writing any files'
    )
    
    parser.add_argument(
        '-q', '--quiet',
        action='store_true',
        help='Suppress all output including banner'
    )
    
    parser.add_argument(
        '--version',
        action='version',
        version=f'%(prog)s {__version__}'
    )
    
    parser.add_argument(
        '-o', '--output-dir',
        metavar='DIR',
        help='Custom output directory for config files (default: <tmp_dir>/config)'
    )
    
    if ('--version' in sys.argv or '-V' in sys.argv) and not quiet:
        print(BANNER)
    
    args = parser.parse_args()
    
    if args.all:
        if not args.tmp_dir and args.partition:
            args.tmp_dir = args.partition
            args.partition = None
        
        if not args.tmp_dir:
            parser.error("--all requires tmp_dir argument")
        
        partitions = ['vendor', 'odm', 'system', 'product']
    else:
        if not args.partition or not args.tmp_dir:
            parser.error("partition and tmp_dir are required (or use --all)")
        partitions = [args.partition]
    
    output_dir = args.output_dir
    if output_dir:
        output_dir = os.path.abspath(output_dir)
    
    if not args.quiet:
        print(BANNER)
        if output_dir:
            print(f"Output directory: {output_dir}\n")
    
    total_stats = {
        'directories': 0,
        'executables': 0,
        'regular_files': 0,
        'skipped': 0,
    }
    
    for partition in partitions:
        partition_path = os.path.join(args.tmp_dir, partition)
        
        if not os.path.exists(partition_path):
            if not args.quiet:
                print(f"⚠ Skipping {partition}: directory not found")
            continue
        
        if not args.quiet:
            print(f"▶ Processing: {partition}")
            print("  " + "─" * 48)
        
        stats = fix_contexts(
            dirpath=partition,
            tmp_dir=args.tmp_dir,
            output_dir=output_dir,
            verbose=args.verbose,
            dry_run=args.dry_run,
            quiet=args.quiet
        )
        
        for key in total_stats:
            total_stats[key] += stats[key]
        
        if not args.quiet:
            print(f"\n  Statistics:")
            print(f"    Directories:    {stats['directories']}")
            print(f"    Executables:    {stats['executables']}")
            print(f"    Regular files:  {stats['regular_files']}")
            print(f"    Skipped:        {stats['skipped']}")
            print()
    
    if not args.quiet and len(partitions) > 1:
        print("═" * 50)
        print("Total Summary:")
        print(f"  Directories:    {total_stats['directories']}")
        print(f"  Executables:    {total_stats['executables']}")
        print(f"  Regular files:  {total_stats['regular_files']}")
        print(f"  Skipped:        {total_stats['skipped']}")
    
    if not args.quiet:
        if args.dry_run:
            print("\n⚠ [DRY RUN] No files were written.")
        else:
            print("✓ Done! Config files generated successfully.")


if __name__ == "__main__":
    main()