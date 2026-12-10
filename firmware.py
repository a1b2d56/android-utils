#!/usr/bin/env python3
"""
firmware.py - take partitions and files out of a stock OTA zip (payload.bin).

  partitions(zip)                      list partitions and sizes
  dump(zip, part)                      write <part>.img into firmware/<zip name>/ (kept for next time)
  entries(img)                         every path in an EROFS image with owner/mode/label
  extract(img, inner_path, out_dir)    copy one folder or file out of the image

Works with full OTAs (every partition stored whole). Incremental OTAs need the
old build and are refused.
"""

import bz2
import hashlib
import lzma
import os
import re
import struct
import subprocess
import zipfile
from pathlib import Path

try:
    import zstandard
except ImportError:  # only needed for REPLACE_ZSTD payloads
    zstandard = None

TOOL_DIR = Path(__file__).parent.resolve()
CACHE = TOOL_DIR / "firmware"
EROFS = TOOL_DIR / "bin" / "erofs"
ENV = dict(os.environ, MSYS_NO_PATHCONV="1", LANG="C.UTF-8", LC_ALL="C.UTF-8")


# ---------- protobuf (just enough of update_metadata.proto) ----------

def _varint(b, i):
    r = s = 0
    while True:
        c = b[i]
        i += 1
        r |= (c & 0x7F) << s
        s += 7
        if c < 0x80:
            return r, i


def _fields(b):
    i, n = 0, len(b)
    while i < n:
        key, i = _varint(b, i)
        f, wt = key >> 3, key & 7
        if wt == 0:
            v, i = _varint(b, i)
        elif wt == 1:
            v, i = b[i:i + 8], i + 8
        elif wt == 2:
            ln, i = _varint(b, i)
            v, i = b[i:i + ln], i + ln
        elif wt == 5:
            v, i = b[i:i + 4], i + 4
        else:
            raise ValueError(f"unexpected protobuf wire type {wt}")
        yield f, v


def _op(b):
    op = {"type": 0, "off": 0, "len": 0, "dst": [], "hash": None}
    for f, v in _fields(b):
        if f == 1:
            op["type"] = v
        elif f == 2:
            op["off"] = v
        elif f == 3:
            op["len"] = v
        elif f == 6:
            e = dict(_fields(v))
            op["dst"].append((e.get(1, 0), e.get(2, 0)))
        elif f == 8:
            op["hash"] = v
    return op


def _part(b):
    p = {"name": "", "ops": [], "size": 0, "hash": None}
    for f, v in _fields(b):
        if f == 1:
            p["name"] = v.decode()
        elif f == 7:
            for g, w in _fields(v):
                if g == 1:
                    p["size"] = w
                elif g == 2:
                    p["hash"] = w
        elif f == 8:
            p["ops"].append(_op(v))
    return p


class Payload:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.base = self._payload_offset()
        self.f = open(self.path, "rb")
        self.f.seek(self.base)
        hdr = self.f.read(24)
        if hdr[:4] != b"CrAU":
            raise ValueError("payload.bin not found (is this an A/B OTA zip?)")
        ver, msize = struct.unpack(">QQ", hdr[4:20])
        sig = struct.unpack(">I", hdr[20:24])[0] if ver >= 2 else 0
        hlen = 24 if ver >= 2 else 20
        self.f.seek(self.base + hlen)
        man = self.f.read(msize)
        self.block, self.parts = 4096, []
        for f, v in _fields(man):
            if f == 3:
                self.block = v
            elif f == 13:
                self.parts.append(_part(v))
        self.data = self.base + hlen + msize + sig

    def _payload_offset(self):
        if not zipfile.is_zipfile(self.path):
            return 0
        with zipfile.ZipFile(self.path) as z:
            info = z.getinfo("payload.bin")
            if info.compress_type != zipfile.ZIP_STORED:
                raise ValueError("payload.bin is compressed inside the zip; unzip it first")
        with open(self.path, "rb") as f:
            f.seek(info.header_offset)
            h = f.read(30)
            n, x = struct.unpack("<HH", h[26:30])
            return info.header_offset + 30 + n + x

    def close(self):
        self.f.close()

    def get(self, name):
        for p in self.parts:
            if p["name"] == name:
                return p
        raise KeyError(name)

    def dump(self, name, out: Path, progress=None):
        p = self.get(name)
        tmp = out.with_suffix(".part")
        with open(tmp, "wb") as o:
            o.truncate(p["size"])
            total = len(p["ops"])
            for n, op in enumerate(p["ops"], 1):
                t = op["type"]
                if t in (0, 1, 8, 14):
                    self.f.seek(self.data + op["off"])
                    raw = self.f.read(op["len"])
                    if op["hash"] and hashlib.sha256(raw).digest() != op["hash"]:
                        raise ValueError(f"{name}: damaged data block (download the zip again)")
                    if t == 1:
                        raw = bz2.decompress(raw)
                    elif t == 8:
                        raw = lzma.decompress(raw)
                    elif t == 14:
                        if zstandard is None:
                            raise RuntimeError("this OTA uses zstd: run  pip install zstandard")
                        raw = zstandard.ZstdDecompressor().decompressobj().decompress(raw)
                    pos = 0
                    for start, num in op["dst"]:
                        o.seek(start * self.block)
                        o.write(raw[pos:pos + num * self.block])
                        pos += num * self.block
                elif t in (6, 7):
                    for start, num in op["dst"]:
                        o.seek(start * self.block)
                        o.write(b"\0" * (num * self.block))
                else:
                    raise ValueError("this is an incremental OTA; a full OTA zip is needed")
                if progress and (n % 50 == 0 or n == total):
                    progress(n, total)
        if p["hash"]:
            h = hashlib.sha256()
            with open(tmp, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 22), b""):
                    h.update(chunk)
            if h.digest() != p["hash"]:
                tmp.unlink()
                raise ValueError(f"{name}: image hash does not match the OTA")
        os.replace(tmp, out)
        return out


def cache_dir(zip_path: Path) -> Path:
    d = CACHE / Path(zip_path).stem
    d.mkdir(parents=True, exist_ok=True)
    return d


def partitions(zip_path: Path):
    p = Payload(zip_path)
    try:
        return [(x["name"], x["size"]) for x in p.parts]
    finally:
        p.close()


def dump(zip_path: Path, name: str, progress=None) -> Path:
    out = cache_dir(zip_path) / f"{name}.img"
    if out.exists():
        return out
    p = Payload(zip_path)
    try:
        return p.dump(name, out, progress)
    finally:
        p.close()


_ENTRY = re.compile(r"type=(\w+) .*?fsConfig=\[(.*?) (\d+) (\d+) ([0-7]+)[^\]]*\] seLabel=\[([^\]]*)\]")


def entries(img: Path) -> dict:
    """{'/a/b': (kind, uid, gid, mode, label)} for every path in an EROFS image."""
    r = subprocess.run([str(EROFS / "extract.erofs.exe"), "-i", str(img), "-p", "-s"],
                       capture_output=True, env=ENV)
    text = re.sub(r"\x1b\[[0-9;]*m", "", (r.stdout + r.stderr).decode("utf-8", "replace"))
    out = {}
    for m in _ENTRY.finditer(text):
        kind, path, uid, gid, mode, label = m.groups()
        out[path] = ("d" if kind == "DIR" else "f", uid, gid, mode, label)
    return out


def extract(img: Path, inner: str, out_dir: Path) -> Path:
    """Copy /inner (file or folder) out of img into out_dir/<img name>/inner."""
    out_dir.mkdir(parents=True, exist_ok=True)
    r = subprocess.run([str(EROFS / "extract.erofs.exe"), "-i", str(img), "-X", inner,
                        "-o", str(out_dir), "-s", "-f"], capture_output=True, env=ENV)
    got = out_dir / img.stem / inner.lstrip("/")
    if r.returncode != 0 or not got.exists():
        msg = re.sub(r"\x1b\[[0-9;]*m", "", (r.stdout + r.stderr).decode("utf-8", "replace"))
        raise RuntimeError(f"could not extract {inner}: {msg.strip()[-300:]}")
    return got
