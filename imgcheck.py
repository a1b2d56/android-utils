#!/usr/bin/env python3
"""
imgcheck.py - check a built EROFS image.

  fsck(img)                      decode every file in the image (catches a broken build)
  compare(img, root, paths, cfg) for each path: present, md5 same as the folder copy,
                                 owner/mode/label same as the config says
"""

import hashlib
import os
import re
import struct
import subprocess
from pathlib import Path

TOOL_DIR = Path(__file__).parent.resolve()
EROFS = TOOL_DIR / "bin" / "erofs"
ENV = dict(os.environ, MSYS_NO_PATHCONV="1", LANG="C.UTF-8", LC_ALL="C.UTF-8")
_PREFIX = {1: "user.", 2: "system.posix_acl_access", 3: "system.posix_acl_default", 4: "trusted.", 6: "security."}


def fsck(img: Path):
    r = subprocess.run([str(EROFS / "fsck.erofs.exe"), "--extract", str(img)],
                       capture_output=True, env=ENV)
    out = (r.stdout + r.stderr).decode("utf-8", "replace").strip()
    return r.returncode == 0, out[-800:]


def md5_file(path: Path, chunk=1 << 22) -> str:
    h = hashlib.md5()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(chunk), b""):
            h.update(b)
    return h.hexdigest()


class Image:
    def __init__(self, img: Path):
        self.img = img
        self.f = open(img, "rb")
        sb = self._read(1024, 128)
        if struct.unpack_from("<I", sb, 0)[0] != 0xE0F5E1E2:
            raise ValueError(f"{img} is not an EROFS image")
        self.blk = 1 << sb[12]
        self.meta, self.xattr = struct.unpack_from("<II", sb, 40)

    def close(self):
        self.f.close()

    def _read(self, off, n):
        self.f.seek(off)
        return self.f.read(n)

    def _entry(self, off):
        nl, idx, vs = struct.unpack("<BBH", self._read(off, 4))
        name = self._read(off + 4, nl).decode("latin1")
        return _PREFIX.get(idx & 0x7F, f"[{idx}]") + name, self._read(off + 4 + nl, vs), (4 + nl + vs + 3) & ~3

    def xattrs(self, nid):
        ioff = self.meta * self.blk + nid * 32
        fmt, xcount = struct.unpack("<HH", self._read(ioff, 4))
        if xcount == 0:
            return {}
        isize = 64 if fmt & 1 else 32
        base = ioff + isize
        shared = self._read(base, 12)[4]
        out = {}
        for i in range(shared):
            sid, = struct.unpack("<I", self._read(base + 12 + 4 * i, 4))
            k, v, _ = self._entry(self.xattr * self.blk + sid * 4)
            out[k] = v
        p, end = base + 12 + 4 * shared, base + 12 + (xcount - 1) * 4
        while p < end:
            k, v, step = self._entry(p)
            out[k] = v
            p += step
        return out

    def stat(self, path: str):
        """-> dict(kind, mode, uid, gid, label) or None if missing. path is inside the image (/a/b)."""
        r = subprocess.run([str(EROFS / "dump.erofs.exe"), f"--path={path}", str(self.img)],
                           capture_output=True, env=ENV)
        txt = (r.stdout + r.stderr).decode("utf-8", "replace")
        m = re.search(r"NID:\s*(\d+)", txt)
        if not m:
            return None
        acc = re.search(r"Access:\s*\(?([0-7]+)", txt)
        ug = re.search(r"Uid:\s*(\d+)\s+Gid:\s*(\d+)", txt)
        return dict(
            kind="f" if "regular file" in txt else "d" if "directory" in txt else "other",
            mode=acc.group(1) if acc else "?",
            uid=ug.group(1) if ug else "?", gid=ug.group(2) if ug else "?",
            label=self.xattrs(int(m.group(1))).get("security.selinux", b"").rstrip(b"\0").decode(),
            nid=int(m.group(1)),
        )

    def md5(self, path: str) -> str:
        r = subprocess.run([str(EROFS / "dump.erofs.exe"), f"--path={path}", "--cat", str(self.img)],
                           capture_output=True, env=ENV)
        return hashlib.md5(r.stdout).hexdigest()


def compare(img: Path, root: Path, name: str, keys, cfg=None):
    """keys: config keys 'name/a/b'. Yields (key, ok, message)."""
    im = Image(img)
    try:
        for key in keys:
            inner = "/" + key[len(name):].lstrip("/")
            disk = root / key[len(name):].lstrip("/")
            st = im.stat(inner)
            if st is None:
                yield key, False, "missing from the image"
                continue
            problems = []
            if cfg is not None and key in cfg.fs_attrs:
                uid, gid, mode = cfg.fs_attrs[key][:3]
                if (st["uid"], st["gid"]) != (uid, gid):
                    problems.append(f"owner {st['uid']}:{st['gid']} (config says {uid}:{gid})")
                if st["mode"] != "?" and int(st["mode"], 8) & 0o7777 != int(mode, 8) & 0o7777:
                    problems.append(f"mode {st['mode']} (config says {mode})")
                want = cfg.fc_exact.get(key)
                if want and st["label"] != want:
                    problems.append(f"label {st['label']} (config says {want})")
            if st["kind"] == "f" and disk.is_file():
                if im.md5(inner) != md5_file(disk):
                    problems.append("contents differ from the folder copy")
            if problems:
                yield key, False, "; ".join(problems)
            else:
                yield key, True, f"{st['mode']} {st['uid']}:{st['gid']} {st['label']}"
    finally:
        im.close()
