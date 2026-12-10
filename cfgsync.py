#!/usr/bin/env python3
"""
cfgsync.py - keep a partition's fs_config and file_contexts in step with its folder.

For every file or folder on disk that has no fs_config line, it adds one, and
an exact file_contexts line next to it, copying owner, mode and SELinux label
from the item's neighbours in the same folder (the closest thing to what the
stock image would have had). Lines for paths that no longer exist on disk are
removed from fs_config (file_contexts leftovers are harmless and only counted).

When neighbours disagree (for example HAL binaries in vendor/bin/hw, which each
have their own label), the guess is marked "check" so a person can decide.
Exact attributes can also be supplied by the caller (e.g. taken from a stock
image), which always win over guesses.
"""

import os
import re
import shutil
import time
from collections import Counter
from pathlib import Path

HISTORY_KEEP = 10

# A file_contexts path counts as exact (a single path, not a pattern) when it has
# no unescaped regex operators. "\." is an escaped dot; a bare "." only counts as
# an operator when it is followed by a quantifier (".*", ".+", ".?").
_FC_META = re.compile(r"(?<!\\)[\[\]()*+?|^${}]|(?<!\\)\.(?=[*+?])")
_FC_ESCAPE = re.compile(r"([.^$*+?()\[\]{}|\\])")


def android_name(s: str) -> str:
    """Undo Cygwin's mapping of characters Windows can't store (':' -> U+F03A, ...)."""
    return "".join(chr(ord(c) - 0xF000) if 0xF000 < ord(c) < 0xF080 else c for c in s)


def fc_escape(path: str) -> str:
    return _FC_ESCAPE.sub(r"\\\1", path)


def fc_unescape(rx: str) -> str:
    return re.sub(r"\\(.)", r"\1", rx)


class TextFile:
    """A config file read as lines, written back with its own line endings."""

    def __init__(self, path: Path):
        self.path = path
        raw = path.read_bytes() if path.exists() else b""
        self.eol = "\r\n" if b"\r\n" in raw else "\n"
        text = raw.decode("utf-8", errors="surrogateescape")
        self.lines = text.split(self.eol) if text else []
        if self.lines and self.lines[-1] == "":
            self.lines.pop()

    def save(self):
        data = self.eol.join(self.lines) + self.eol
        self.path.write_bytes(data.encode("utf-8", errors="surrogateescape"))


class PartitionConfig:
    def __init__(self, config_dir: Path, name: str):
        self.name = name
        self.fs = TextFile(config_dir / f"{name}_fs_config")
        self.fc = TextFile(config_dir / f"{name}_file_contexts")
        self.headers = {"/", name, f"{name}/", f"/{name}", f"/{name}/"}

        # fs_config: key "name/a/b" -> (uid, gid, mode, extra...)
        self.fs_attrs = {}
        for line in self.fs.lines:
            t = line.split()
            if not t or t[0] in self.headers:
                continue
            key = t[0].lstrip("/")
            self.fs_attrs[key] = tuple(t[1:])

        # file_contexts: exact entries and pattern rules
        self.fc_exact = {}
        self.fc_rules = []
        for line in self.fc.lines:
            t = line.split()
            if len(t) < 2 or t[0].startswith("#"):
                continue
            if _FC_META.search(t[0]):
                if t[0] in (f"/{name}(/.*)?",):
                    continue  # catch-all, used only as the last resort
                try:
                    self.fc_rules.append((re.compile(t[0] + r"\Z"), t[-1]))
                except re.error:
                    pass
            else:
                self.fc_exact[fc_unescape(t[0]).lstrip("/")] = t[-1]
        self.fc_default = next(
            (l.split()[-1] for l in self.fc.lines if l.startswith(f"/{name}(/.*)? ")), "u:object_r:system_file:s0")

    def rule_label(self, key: str):
        label = None
        for rx, lab in self.fc_rules:
            if rx.match("/" + key):
                label = lab  # later rules win, like libselinux
        return label


def scan_disk(root: Path, name: str) -> dict:
    """key 'name/a/b' (android spelling) -> ('d' | 'f', disk Path)."""
    items = {}
    for dp, dns, fns in os.walk(root):
        rel = os.path.relpath(dp, root).replace("\\", "/")
        base = name if rel == "." else f"{name}/{android_name(rel)}"
        for d in dns:
            items[f"{base}/{android_name(d)}"] = ("d", Path(dp) / d)
        for f in fns:
            items[f"{base}/{android_name(f)}"] = ("f", Path(dp) / f)
    return items


def _parent(key: str) -> str:
    return key.rsplit("/", 1)[0]


def plan(config_dir: Path, name: str, root: Path, known: dict = None) -> dict:
    """Work out what sync would change, without writing anything.

    known: optional {key: (uid, gid, mode, label)} with exact attributes to use.
    Returns dict(new=[(key, kind, uid, gid, mode, label, how, check)], stale=[keys],
                 fc_stale=int, disk=int, cfg=PartitionConfig)
    """
    cfg = PartitionConfig(config_dir, name)
    disk = scan_disk(root, name)
    known = known or {}

    kids = {}
    for key, (kind, _) in disk.items():
        kids.setdefault(_parent(key), []).append((key, kind))

    new_keys = sorted((k for k in disk if k not in cfg.fs_attrs), key=lambda k: (k.count("/"), k))
    stale = sorted(k for k in cfg.fs_attrs if k not in disk)
    fc_stale = sum(1 for k in cfg.fc_exact if k != name and k not in disk)

    decided = {}  # key -> (uid, gid, mode, label)

    def attrs_of(key):
        if key in decided:
            return decided[key]
        if key in cfg.fs_attrs:
            a = cfg.fs_attrs[key]
            return a[0], a[1], a[2], cfg.fc_exact.get(key)
        return None

    out = []
    for key in new_keys:
        kind = disk[key][0]
        if key in known:
            uid, gid, mode, label = known[key]
            decided[key] = (uid, gid, mode, label)
            out.append((key, kind, uid, gid, mode, label, "stock", False))
            continue

        parent = _parent(key)
        sibs = [k for k, kd in kids.get(parent, []) if kd == kind and k in cfg.fs_attrs]
        check = False
        how = []

        # owner / mode
        if sibs:
            (uid, gid, mode), n = Counter(cfg.fs_attrs[k][:3] for k in sibs).most_common(1)[0]
            how.append("mode like its neighbours")
        elif kind == "d" and attrs_of(parent):
            uid, gid, mode = attrs_of(parent)[:3]
            how.append("mode like its folder")
        elif kind == "d":
            uid, gid, mode = "0", "0", "0755"
        elif re.search(r"(^|/)(bin|xbin)(/|$)", key[len(name):]):
            uid, gid, mode = "0", "2000", "0755"
            how.append("looks like a program")
            check = True
        else:
            uid, gid, mode = "0", "0", "0644"

        # SELinux label: a specific rule from the stock policy wins, then neighbours, then folder
        label = cfg.rule_label(key)
        if label:
            how.append("label from a stock rule")
        else:
            labels = Counter(cfg.fc_exact[k] for k in sibs if k in cfg.fc_exact)
            if labels:
                label = labels.most_common(1)[0][0]
                if len(labels) > 1:
                    check = True
                    how.append("neighbours have different labels: " + ", ".join(
                        f"{l.split(':')[2]} x{n}" for l, n in labels.most_common(4)))
                else:
                    how.append("label like its neighbours")
            elif attrs_of(parent) and attrs_of(parent)[3]:
                label = attrs_of(parent)[3]
                how.append("label like its folder")
            else:
                label = cfg.fc_default
                how.append("default label")
                check = check or kind == "f" and gid == "2000"

        try:
            key.encode("ascii")
        except UnicodeEncodeError:
            # file_contexts can't hold non-ASCII paths, so the folder-wide rule decides
            real = cfg.rule_label(key) or cfg.fc_default
            if real != label:
                how = [f"non-ASCII name: file_contexts can't list it, so it gets {real.split(':')[2]}"]
                label, check = real, True

        decided[key] = (uid, gid, mode, label)
        out.append((key, kind, uid, gid, mode, label, "; ".join(how), check))

    return dict(new=out, stale=stale, fc_stale=fc_stale, disk=len(disk), cfg=cfg)


def backup(config_dir: Path, name: str) -> Path:
    hist = config_dir / "_history"
    stamp = time.strftime('%Y%m%d-%H%M%S')
    dest, n = hist / f"{stamp}_{name}", 1
    while dest.exists():
        n += 1
        dest = hist / f"{stamp}-{n}_{name}"
    dest.mkdir(parents=True)
    for suffix in ("fs_config", "file_contexts"):
        src = config_dir / f"{name}_{suffix}"
        if src.exists():
            shutil.copy2(src, dest / src.name)
    mine = sorted(p for p in hist.iterdir() if p.is_dir() and p.name.endswith("_" + name))
    for old in mine[:-HISTORY_KEEP]:
        shutil.rmtree(old, ignore_errors=True)
    return dest


def apply(result: dict, config_dir: Path, name: str, tag: str = "rp sync") -> Path:
    """Write the planned changes. Returns the backup folder (or None if nothing changed)."""
    new, stale, cfg = result["new"], set(result["stale"]), result["cfg"]
    if not new and not stale:
        return None
    bak = backup(config_dir, name)

    # fs_config: headers first, then every entry sorted (the same order BuildImage uses)
    heads, body = [], []
    for line in cfg.fs.lines:
        t = line.split()
        if not t:
            continue
        if t[0] in cfg.headers:
            heads.append(line)
        elif t[0].lstrip("/") not in stale:
            body.append(line)
    for key, kind, uid, gid, mode, label, how, check in new:
        body.append(f"{key} {uid} {gid} {mode}")
    if not any(h.split()[0] == "/" for h in heads):
        heads.insert(0, "/ 0 0 0755")
    body.sort(key=lambda l: l.split()[0])
    cfg.fs.lines = heads + body
    cfg.fs.save()

    # file_contexts: append exact lines in one labelled block
    fc_new = []
    for key, kind, uid, gid, mode, label, how, check in new:
        if not label or key in cfg.fc_exact:
            continue
        try:
            key.encode("ascii")
        except UnicodeEncodeError:
            continue  # libselinux rejects non-ASCII; the folder rule covers it
        fc_new.append(f"/{fc_escape(key)} {label}")
    if fc_new:
        cfg.fc.lines.append(f"# {tag} {time.strftime('%Y-%m-%d %H:%M')}")
        cfg.fc.lines.extend(fc_new)
        cfg.fc.save()
    return bak
