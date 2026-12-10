#!/usr/bin/env python3
"""
rp - one front door for the repack toolkit.

Run with no arguments for a menu, or:

  rp status [part ...]           what changed since the last build, is the config complete
  rp sync   [part ...]           add missing config lines for new files (--dry-run to preview)
  rp build  [part ...|changed]   sync, build, then check the image (default: EROFS, no AVB)
  rp verify part [path ...]      check a built image again
  rp fw ZIP                      list the partitions in a stock OTA zip
  rp fw ZIP PART [PATH]          list what is inside one partition (e.g. my_stock /priv-app)
  rp fw ZIP PART PATH --get      copy that file/folder into the port, with stock config lines
  rp port [NAME|PATH]            show or switch the port being worked on
  rp record part ...             say an image built earlier matches its folder (starts tracking)
  rp unpack IMAGE                unpack an image (backs up any config it would replace)

Parts are folder names in the port, e.g. system_a system_ext_a vendor_a.
"""

import argparse
import json
import os
import random
import re
import shutil
import sys
import time
from pathlib import Path

TOOL_DIR = Path(__file__).parent.resolve()
sys.path.insert(0, str(TOOL_DIR))

import cfgsync  # noqa: E402
import firmware  # noqa: E402
import imgcheck  # noqa: E402

CONFIG = TOOL_DIR / "config"
SAVED = TOOL_DIR / "config_saved"
STATE = TOOL_DIR / "_state"
SETTINGS = TOOL_DIR / "rp_settings.json"
STAMP = CONFIG / "PORT.txt"
TYPES = {("erofs", False): "2", ("ext4", False): "1", ("ext4", True): "3", ("erofs", True): "4"}
VERIFY_CAP = 400


# ---------------------------------------------------------------- helpers

def say(msg=""):
    print(msg, flush=True)


def warn(msg):
    print("  ! " + msg, flush=True)


def human_mb(n):
    return f"{n / 1048576:,.0f} MB"


def when(ts):
    return time.strftime("%d %b %H:%M", time.localtime(ts))


def load_settings():
    if SETTINGS.exists():
        return json.loads(SETTINGS.read_text(encoding="utf-8"))
    return {}


def save_settings(s):
    SETTINGS.write_text(json.dumps(s, indent=2), encoding="utf-8")


def port_dir() -> Path:
    s = load_settings()
    if not s.get("port"):
        raise SystemExit("No port chosen yet. Run:  rp port <full path of your port folder>")
    return Path(s["port"])


def stamp_owner():
    return Path(STAMP.read_text(encoding="utf-8").strip()) if STAMP.exists() else None


def same_path(a: Path, b: Path):
    return a is not None and b is not None and os.path.normcase(str(a.resolve())) == os.path.normcase(str(b.resolve()))


def guard_config(port: Path):
    """Refuse to touch a config that belongs to another port."""
    owner = stamp_owner()
    if owner is None:
        CONFIG.mkdir(exist_ok=True)
        STAMP.write_text(str(port), encoding="utf-8")
        return
    if not same_path(owner, port):
        raise SystemExit(
            f"The config folder belongs to {owner.name} ({owner}), but the port is {port.name}.\n"
            f"Building with another port's config gives broken images. Switch with:  rp port {port.name}")


def parts_in(port: Path):
    """(buildable, without_config) folder names in the port."""
    good, other = [], []
    for d in sorted(p for p in port.iterdir() if p.is_dir() and not p.name.startswith(("_", "."))):
        (good if (CONFIG / f"{d.name}_fs_config").exists() else other).append(d.name)
    return good, other


def pick_parts(port, names):
    good, other = parts_in(port)
    if not names:
        return good
    out = []
    for n in names:
        n = n.strip("/\\")
        if n in good:
            out.append(n)
        elif n in other:
            raise SystemExit(f"{n} has no config in {CONFIG}, so it can't be built. Unpack its stock image first.")
        else:
            raise SystemExit(f"No folder called {n} in {port}. Folders: {', '.join(good + other)}")
    return out


def image_path(part):
    return TOOL_DIR / f"pack_output_{part}" / f"{part}.img"


def state_file(port, part):
    return STATE / port.name / f"{part}.json"


def load_state(port, part):
    f = state_file(port, part)
    return json.loads(f.read_text(encoding="utf-8")) if f.exists() else None


def snapshot(root: Path, name: str):
    snap = {}
    for key, (kind, p) in cfgsync.scan_disk(root, name).items():
        if kind == "d":
            snap[key] = [-1, 0]
        else:
            st = p.stat()
            snap[key] = [st.st_size, st.st_mtime_ns]
    return snap


def diff(old, new):
    added = sorted(k for k in new if k not in old)
    removed = sorted(k for k in old if k not in new)
    changed = sorted(k for k in new if k in old and new[k] != old[k] and new[k][0] != -1)
    return added, changed, removed


def show_list(title, keys, limit):
    if not keys:
        return
    say(f"      {title}:")
    for k in keys[:limit]:
        say(f"        {k}")
    if len(keys) > limit:
        say(f"        ... and {len(keys) - limit} more")


# ---------------------------------------------------------------- status

def cmd_status(args):
    port = port_dir()
    owner = stamp_owner()
    say(f"Port   : {port.name}  ({port})")
    if owner and not same_path(owner, port):
        warn(f"config folder belongs to {owner.name}, not {port.name}  ->  rp port {port.name}")
    good, other = parts_in(port)
    if other and not args.parts:
        say(f"Not buildable (no config): {', '.join(other)}")
    limit = 10_000 if args.verbose else 8
    for part in pick_parts(port, args.parts):
        root = port / part
        say(f"\n{part}")
        img = image_path(part)
        st = load_state(port, part)
        snap = snapshot(root, part)
        if st and img.exists() and abs(img.stat().st_mtime - st["built"]) < 120:
            say(f"    last build : {when(st['built'])}, {human_mb(st['size'])} image, md5 {st['md5']}")
            added, changed, removed = diff(st["files"], snap)
            if added or changed or removed:
                say(f"    since then : {len(added)} added, {len(changed)} changed, {len(removed)} removed")
                show_list("added", added, limit)
                show_list("changed", changed, limit)
                show_list("removed", removed, limit)
            else:
                say("    since then : nothing changed")
        elif img.exists():
            say(f"    last build : {when(img.stat().st_mtime)}, {human_mb(img.stat().st_size)} image "
                f"(rp has no record of what went into it)")
        else:
            say("    last build : none here yet")
        res = cfgsync.plan(CONFIG, part, root)
        checks = [n for n in res["new"] if n[7]]
        if not res["new"] and not res["stale"]:
            say("    config     : complete")
        else:
            bits = []
            if res["new"]:
                bits.append(f"{len(res['new'])} new item(s) without config lines")
            if res["stale"]:
                bits.append(f"{len(res['stale'])} line(s) for deleted items")
            say("    config     : " + ", ".join(bits) + "  (rp sync fixes this)")
            if checks:
                warn(f"{len(checks)} new item(s) need a label decision -> rp sync {part} --dry-run")


# ---------------------------------------------------------------- sync

def print_plan(res, verbose):
    limit = 10_000 if verbose else 25
    shown = 0
    for key, kind, uid, gid, mode, label, how, check in sorted(res["new"]):
        if shown >= limit and not check:
            continue
        shown += 1
        flag = "CHECK " if check else "      "
        lab = label.split(":")[2] if label and label.count(":") >= 3 else label
        say(f"   {flag}{key}{'/' if kind == 'd' else ''}  {uid}:{gid} {mode} {lab}   ({how})")
    hidden = len(res["new"]) - shown
    if hidden > 0:
        say(f"         ... and {hidden} more like these (-v shows all)")
    if res["stale"]:
        say(f"   {len(res['stale'])} fs_config line(s) for items no longer on disk will be removed")
        for k in res["stale"][:limit if verbose else 5]:
            say(f"         - {k}")


def sync_part(port, part, dry_run=False, accept=False, verbose=False, known=None, quiet=False):
    """Returns (ok, list_of_new_keys)."""
    res = cfgsync.plan(CONFIG, part, port / part, known=known)
    if not res["new"] and not res["stale"]:
        if not quiet:
            say(f"{part}: config already complete")
        return True, []
    say(f"{part}: {len(res['new'])} new, {len(res['stale'])} removed")
    print_plan(res, verbose)
    checks = [n for n in res["new"] if n[7]]
    if dry_run:
        say("   (dry run, nothing written)")
        return True, []
    if checks and not accept:
        say("")
        warn(f"{len(checks)} item(s) marked CHECK: I'm not sure of their label/owner.")
        warn(f"Either put the right lines in config/{part}_fs_config and config/{part}_file_contexts,")
        warn("or run again with --accept to use the guesses shown above.")
        return False, []
    bak = cfgsync.apply(res, CONFIG, part)
    say(f"   written (previous config saved in {bak.relative_to(TOOL_DIR)})")
    return True, [n[0] for n in res["new"]]


def cmd_sync(args):
    port = port_dir()
    guard_config(port)
    ok = True
    for part in pick_parts(port, args.parts):
        ok &= sync_part(port, part, args.dry_run, args.accept, args.verbose)[0]
    return 0 if ok else 1


# ---------------------------------------------------------------- build

def verify_part(port, part, keys, cfg=None, label="changed items"):
    """keys: 'part/a/b' to compare with the folder, '!part/a/b' must be absent from the image."""
    img = image_path(part)
    say(f"   checking the image decodes cleanly (fsck)...")
    ok, out = imgcheck.fsck(img)
    say("   fsck: OK" if ok else f"   fsck: FAILED\n{out}")
    gone = [k[1:] for k in keys if k.startswith("!")]
    keys = [k for k in keys if k != part and not k.startswith("!")]
    if gone:
        im = imgcheck.Image(img)
        still = [k for k in gone if im.stat("/" + k[len(part):].lstrip("/")) is not None]
        im.close()
        for k in still[:30]:
            warn(f"{k}: was deleted from the folder but is still in the image")
        say(f"   deleted items gone from the image: {'OK' if not still else str(len(still)) + ' still there'}")
        ok &= not still
    if keys:
        if len(keys) > VERIFY_CAP:
            say(f"   {len(keys)} {label}; checking a random {VERIFY_CAP} of them")
            keys = sorted(random.sample(keys, VERIFY_CAP))
        else:
            say(f"   comparing {len(keys)} {label} with the folder (contents, owner, mode, label)...")
        cfg = cfg or cfgsync.PartitionConfig(CONFIG, part)
        bad = [(k, m) for k, good, m in imgcheck.compare(img, port / part, part, keys, cfg) if not good]
        for k, m in bad[:30]:
            warn(f"{k}: {m}")
        say(f"   compare: {'OK' if not bad else str(len(bad)) + ' problem(s)'}")
        ok &= not bad
    return ok


def build_part(port, part, fmt, avb, accept, do_verify):
    import BuildImage
    root = port / part
    say(f"\n=== {part} " + "=" * max(3, 50 - len(part)))
    ok, synced = sync_part(port, part, accept=accept, quiet=True)
    if not ok:
        return dict(part=part, ok=False, why="config needs a decision (see above)")

    prev = load_state(port, part)
    snap = snapshot(root, part)
    if prev:
        added, changed, removed = diff(prev["files"], snap)
        say(f"   since last build: {len(added)} added, {len(changed)} changed, {len(removed)} removed")
        to_check = sorted(set(added) | set(changed)) + ["!" + k for k in removed]
        what = "changed items"
    else:
        say("   no earlier build on record; will spot-check 40 random files")
        files = [k for k, v in snap.items() if v[0] != -1]
        to_check = sorted(set(random.sample(files, min(40, len(files)))) | set(synced))
        what = "items (random sample + newly configured)"

    try:
        good = BuildImage.build_partition_image(str(root), TYPES[(fmt, avb)], non_interactive=True)
    except Exception as e:  # mkfs/e2fsdroid failure
        good = False
        warn(f"build error: {e}")
    os.chdir(TOOL_DIR)
    img = image_path(part)
    if not good or not img.exists():
        return dict(part=part, ok=False, why="build failed (see the messages above)")

    verified = True
    if do_verify and fmt == "erofs":
        verified = verify_part(port, part, to_check, label=what)
    say("   working out md5...")
    md5 = imgcheck.md5_file(img)
    size = img.stat().st_size
    st = dict(built=img.stat().st_mtime, md5=md5, size=size, format=fmt, avb=avb,
              port=str(port), checked=to_check if len(to_check) <= VERIFY_CAP else [], files=snap)
    f = state_file(port, part)
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(json.dumps(st), encoding="utf-8")
    info = [f"partition : {part}", f"port      : {port}", f"built     : {time.ctime(st['built'])}",
            f"format    : {fmt.upper()}{' + AVB' if avb else ''}", f"size      : {size} bytes ({human_mb(size)})",
            f"md5       : {md5}", f"checks    : {'passed' if verified else 'FAILED'}"]
    if prev:
        added, changed, removed = diff(prev["files"], snap)
        info.append(f"changes since build of {time.ctime(prev['built'])}:")
        info += [f"  + {k}" for k in added] + [f"  ~ {k}" for k in changed] + [f"  - {k}" for k in removed]
    (img.parent / "build_info.txt").write_text("\n".join(info) + "\n", encoding="utf-8")
    return dict(part=part, ok=verified, why="" if verified else "image checks failed", md5=md5, size=size, img=img)


def cmd_build(args):
    port = port_dir()
    guard_config(port)
    names = args.parts
    if not names:
        raise SystemExit("Say which partitions to build, e.g.  rp build system_a system_ext_a   (or: rp build changed)")
    if names == ["changed"]:
        names = []
        for part in parts_in(port)[0]:
            st = load_state(port, part)
            if st is None or any(diff(st["files"], snapshot(port / part, part))):
                names.append(part)
        if not names:
            say("Nothing changed since the last builds.")
            return 0
        say("Changed since last build: " + ", ".join(names))
    parts = pick_parts(port, names)
    results = [build_part(port, p, "ext4" if args.ext4 else "erofs", args.avb, args.accept, not args.no_verify)
               for p in parts]
    say("\n=== summary " + "=" * 40)
    for r in results:
        if r["ok"]:
            say(f"  OK    {r['part']:<14} {human_mb(r['size']):>9}  md5 {r['md5']}  {r['img']}")
        else:
            say(f"  FAIL  {r['part']:<14} {r['why']}")
    return 0 if all(r["ok"] for r in results) else 1


def cmd_record(args):
    """Remember an image that was built before rp kept records, so status can track changes."""
    port = port_dir()
    guard_config(port)
    for part in pick_parts(port, args.parts):
        img = image_path(part)
        if not img.exists():
            warn(f"{part}: no image at {img}")
            continue
        snap = snapshot(port / part, part)
        built = img.stat().st_mtime
        newer = [k for k, (size, mt) in snap.items() if size != -1 and mt / 1e9 > built]
        if newer and not args.force:
            warn(f"{part}: {len(newer)} file(s) are newer than the image, so it can't be the same build:")
            for k in newer[:10]:
                say(f"        {k}")
            continue
        md5 = imgcheck.md5_file(img)
        st = dict(built=built, md5=md5, size=img.stat().st_size, format="erofs", avb=False,
                  port=str(port), checked=[], files=snap, recorded=True)
        f = state_file(port, part)
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(json.dumps(st), encoding="utf-8")
        say(f"{part}: recorded the {when(built)} image (md5 {md5}) as matching the folder")
    return 0


def cmd_verify(args):
    port = port_dir()
    part = pick_parts(port, [args.part])[0]
    if not image_path(part).exists():
        raise SystemExit(f"No image at {image_path(part)}; build it first.")
    keys = []
    for p in args.paths:
        bang = "!" if p.startswith("!") else ""
        p = image_inner(p.lstrip("!")).lstrip("/")
        keys.append(bang + (p if p.startswith(part + "/") else f"{part}/{p}"))
    if not keys:
        st = load_state(port, part)
        keys = st.get("checked", []) if st else []
    return 0 if verify_part(port, part, keys, label="item(s)") else 1


# ---------------------------------------------------------------- firmware

def image_inner(p):
    """A path inside an image: '/priv-app/X'. Accepts 'priv-app/X' too, and undoes Git Bash's
    habit of turning '/priv-app/X' into 'C:/Program Files/Git/priv-app/X'."""
    p = (p or "").replace("\\", "/")
    m = re.match(r"^/?[A-Za-z]:/Program Files/Git(/.*)?$", p)
    if m:
        p = m.group(1) or "/"
    return "/" + p.strip("/")


def find_target(port: Path, fw_part: str):
    """Where a firmware partition lives in the port, e.g. my_stock -> system_a/my_stock."""
    base = fw_part
    cands = [port / n for n in (base, base + "_a", base + "_b")]
    for top in parts_in(port)[0]:
        cands += [port / top / base]
    for c in cands:
        if c.is_dir():
            return c
    return None


def cmd_fw(args):
    zp = Path(args.zip)
    if not zp.exists():
        raise SystemExit(f"Can't find {zp}")
    if not args.part:
        say(f"Partitions in {zp.name}:")
        for name, size in firmware.partitions(zp):
            say(f"  {name:<22} {human_mb(size):>10}")
        say("\nApps usually live in my_stock, my_product, my_heytap, my_bigball, system_ext, product or system.")
        return 0

    img = firmware.cache_dir(zp) / f"{args.part}.img"
    if not img.exists():
        say(f"Taking {args.part} out of the OTA (only the first time; kept in {img.parent.relative_to(TOOL_DIR)})...")
        firmware.dump(zp, args.part, progress=lambda n, t: print(f"\r   {n * 100 // t}%", end="", flush=True))
        say("")
    ents = firmware.entries(img)
    if not ents:
        raise SystemExit(f"{args.part} isn't an EROFS filesystem image (firmware/raw partition?), nothing to list.")
    inner = image_inner(args.path)

    if args.find:
        needle = args.find.lower()
        hits = [p for p in ents if needle in p.rsplit("/", 1)[-1].lower()]
        for p in sorted(hits)[:200]:
            say(f"  {p}{'/' if ents[p][0] == 'd' else ''}")
        say(f"{len(hits)} match(es)")
        return 0

    if not args.get:
        pre = inner.rstrip("/") + "/"
        kids = sorted(p for p in ents if p.startswith(pre) and "/" not in p[len(pre):] and p != inner)
        if inner not in ents and not kids:
            raise SystemExit(f"{inner} is not in {args.part}")
        for p in kids:
            kind, uid, gid, mode, label = ents[p]
            say(f"  {p}{'/' if kind == 'd' else ''}")
        say(f"{len(kids)} item(s) in {args.part}:{inner}")
        return 0

    # --get: copy into the port with the stock owner/mode/label
    port = port_dir()
    guard_config(port)
    if inner not in ents:
        raise SystemExit(f"{inner} is not in {args.part}")
    dest_base = Path(args.into) if args.into else find_target(port, args.part)
    if dest_base is None:
        raise SystemExit(f"Can't tell where {args.part} lives in {port.name}; say it with --into <folder>")
    if not dest_base.is_absolute():
        dest_base = port / dest_base
    rel_in_port = dest_base.resolve().relative_to(port.resolve()).as_posix()
    part = rel_in_port.split("/")[0]
    if part not in parts_in(port)[0]:
        raise SystemExit(f"{dest_base} is not inside a buildable partition folder of {port.name}")
    dest = dest_base / inner.lstrip("/")
    if dest.exists():
        raise SystemExit(f"{dest} already exists; delete or rename it first if you want the stock one")

    tmp = firmware.cache_dir(zp) / "_extract"
    shutil.rmtree(tmp, ignore_errors=True)
    got = firmware.extract(img, inner, tmp)
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(got, dest) if got.is_dir() else shutil.copy2(got, dest)
    shutil.rmtree(tmp, ignore_errors=True)

    prefix = rel_in_port  # e.g. system_a/my_stock
    known = {}
    parents = {inner.rsplit("/", i)[0] for i in range(1, inner.count("/"))}
    for p, (kind, uid, gid, mode, label) in ents.items():
        if p == inner or p.startswith(inner.rstrip("/") + "/") or p in parents:
            known[prefix + p] = (uid, gid, mode, label)
    n_files = sum(1 for p in known if ents[p[len(prefix):]][0] == "f")
    say(f"Copied {inner} -> {dest}  ({n_files} files)")
    ok, _ = sync_part(port, part, accept=True, known=known)
    say("Build the partition when you're ready:  rp build " + part)
    return 0 if ok else 1


# ---------------------------------------------------------------- port / unpack

def cmd_port(args):
    s = load_settings()
    if not args.target:
        cur = s.get("port")
        say(f"Port: {cur or '(not set)'}")
        owner = stamp_owner()
        say(f"Config folder belongs to: {owner or '(not marked)'}")
        if SAVED.exists():
            say("Saved configs for: " + ", ".join(sorted(p.name for p in SAVED.iterdir() if p.is_dir())))
        return 0
    t = Path(args.target)
    if not t.is_dir():
        home = Path(s["port"]).parent if s.get("port") else Path.home() / "Documents" / "ports"
        t = home / args.target
    if not t.is_dir():
        raise SystemExit(f"No folder {args.target} (looked in {t.parent})")
    t = t.resolve()
    owner = stamp_owner()
    if owner and not same_path(owner, t):
        # park this port's config, bring back the other one's if we have it
        park = SAVED / owner.name
        if park.exists():
            shutil.rmtree(park)
        park.mkdir(parents=True)
        for f in CONFIG.iterdir():
            if f.name != "_history":
                shutil.move(str(f), park / f.name)
        say(f"Saved {owner.name}'s config in {park.relative_to(TOOL_DIR)}")
        back = SAVED / t.name
        if back.exists():
            for f in back.iterdir():
                shutil.move(str(f), CONFIG / f.name)
            back.rmdir()
            say(f"Restored {t.name}'s config")
        else:
            warn(f"No saved config for {t.name}; unpack its stock images (rp unpack) to create one")
            STAMP.write_text(str(t), encoding="utf-8")
    elif owner is None:
        CONFIG.mkdir(exist_ok=True)
        STAMP.write_text(str(t), encoding="utf-8")
    s["port"] = str(t)
    save_settings(s)
    say(f"Port is now {t.name} ({t})")
    return 0


def cmd_unpack(args):
    import UnpackImage
    img = Path(args.image).resolve()
    name = img.stem[:-4] if img.stem.endswith(".new") else img.stem
    if (CONFIG / f"{name}_fs_config").exists():
        bak = cfgsync.backup(CONFIG, name)
        say(f"Existing config for {name} saved in {bak.relative_to(TOOL_DIR)} before it gets replaced")
    target = img.parent / name
    if target.exists():
        warn(f"{target} will be deleted and replaced by the unpacked files")
        if sys.stdin.isatty() and input("   Continue? (y/n) ").strip().lower() != "y":
            return 1
    ok = UnpackImage.unpack_image(img, non_interactive=True)
    os.chdir(TOOL_DIR)
    return 0 if ok else 1


# ---------------------------------------------------------------- menu

def menu():
    while True:
        s = load_settings()
        say("\n" + "=" * 60)
        say(f"  Repack toolkit      port: {Path(s['port']).name if s.get('port') else '(none yet)'}")
        say("=" * 60)
        say("  1) What changed since my last build?")
        say("  2) Build images")
        say("  3) Check a built image again")
        say("  4) Get an app or file from a stock firmware zip")
        say("  5) Fix config for new files (without building)")
        say("  6) Switch port")
        say("  7) Unpack an image")
        say("  0) Exit")
        c = input("\nChoose: ").strip()
        try:
            if c == "1":
                run(["status"])
            elif c == "2":
                port = port_dir()
                good = parts_in(port)[0]
                say("Partitions: " + "  ".join(good))
                ans = input("Which ones? (names separated by spaces, or 'changed'): ").split()
                if ans:
                    run(["build"] + ans)
            elif c == "3":
                ans = input("Which partition? ").strip()
                if ans:
                    run(["verify", ans])
            elif c == "4":
                z = input("Path of the firmware zip: ").strip().strip('"')
                run(["fw", z])
                part = input("Which partition to look in? ").strip()
                if not part:
                    continue
                while True:
                    path = input("Folder to look in (Enter = top, or type 'find NAME'): ").strip()
                    if path.startswith("find "):
                        run(["fw", z, part, "--find", path[5:].strip()])
                        continue
                    run(["fw", z, part, path or "/"])
                    if input("Copy this folder into the port? (y/n) ").strip().lower() == "y":
                        run(["fw", z, part, path, "--get"])
                        break
                    if input("Look somewhere else? (y/n) ").strip().lower() != "y":
                        break
            elif c == "5":
                run(["sync"])
            elif c == "6":
                ans = input("Port folder name or full path: ").strip().strip('"')
                if ans:
                    run(["port", ans])
            elif c == "7":
                ans = input("Image path: ").strip().strip('"')
                if ans:
                    run(["unpack", ans])
            elif c in ("0", "q", ""):
                return 0
        except SystemExit as e:
            if e.code not in (0, None):
                say(f"\n{e.code}")
        except KeyboardInterrupt:
            say("\n(cancelled)")


# ---------------------------------------------------------------- main

def parser():
    ap = argparse.ArgumentParser(prog="rp", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd")
    p = sp.add_parser("status", help="what changed, is the config complete")
    p.add_argument("parts", nargs="*")
    p.add_argument("-v", "--verbose", action="store_true")
    p = sp.add_parser("sync", help="add config lines for new files")
    p.add_argument("parts", nargs="*")
    p.add_argument("--dry-run", action="store_true", help="only show what would change")
    p.add_argument("--accept", action="store_true", help="use the guesses for items marked CHECK")
    p.add_argument("-v", "--verbose", action="store_true")
    p = sp.add_parser("build", help="sync, build and check images")
    p.add_argument("parts", nargs="*", help="partition folders, or 'changed'")
    p.add_argument("--ext4", action="store_true", help="EXT4 instead of EROFS")
    p.add_argument("--avb", action="store_true", help="add an AVB hashtree footer")
    p.add_argument("--accept", action="store_true", help="use the guesses for items marked CHECK")
    p.add_argument("--no-verify", action="store_true", help="skip the checks after building")
    p = sp.add_parser("verify", help="check a built image again")
    p.add_argument("part")
    p.add_argument("paths", nargs="*", help="paths to compare (default: what the last build checked)")
    p = sp.add_parser("fw", help="look inside / take files from a stock OTA zip")
    p.add_argument("zip")
    p.add_argument("part", nargs="?")
    p.add_argument("path", nargs="?")
    p.add_argument("--get", action="store_true", help="copy PATH into the port with stock config lines")
    p.add_argument("--into", help="port folder that matches the partition's root (auto-detected)")
    p.add_argument("--find", help="search the partition for a file/folder name")
    p = sp.add_parser("record", help="remember an existing image as matching its folder")
    p.add_argument("parts", nargs="+")
    p.add_argument("--force", action="store_true")
    p = sp.add_parser("port", help="show or switch the port")
    p.add_argument("target", nargs="?")
    p = sp.add_parser("unpack", help="unpack an image")
    p.add_argument("image")
    return ap


def run(argv):
    args = parser().parse_args(argv)
    fn = {"status": cmd_status, "sync": cmd_sync, "build": cmd_build, "verify": cmd_verify,
          "fw": cmd_fw, "port": cmd_port, "unpack": cmd_unpack, "record": cmd_record}.get(args.cmd)
    if fn is None:
        return menu()
    return fn(args) or 0


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except AttributeError:
            pass
    os.chdir(TOOL_DIR)
    try:
        sys.exit(run(sys.argv[1:]))
    except KeyboardInterrupt:
        say("\n(cancelled)")
        sys.exit(130)
