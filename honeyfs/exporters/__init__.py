"""Exporters: dir (+ metadata sidecar), tar.gz, Cowrie, zip."""
from __future__ import annotations

import json
import os
import stat
import struct
import tarfile
import zipfile
import datetime as dt
from pathlib import Path
from typing import Optional

from honeyfs.safety import UnsafePath, check_component, ensure_outside, safe_join
from honeyfs.tree import Entry, Tree

MAGIC = {
    "elf": b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8 + struct.pack("<HHI", 3, 62, 1),
    "pe": b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00",
    "macho": b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01",
    "jpeg": b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00",
    "png": b"\x89PNG\r\n\x1a\n",
    "gzip": b"\x1f\x8b\x08\x00",
    "zip": b"PK\x03\x04",
    "regf": b"regf",
    "tzif": b"TZif2",
    "zero": b"",
}


def stub_prefix(e: Entry) -> bytes:
    return MAGIC.get(e.magic or "zero", b"")[: e.size]


class StubReader:
    """File-like object producing a stub's magic bytes then zeros, without holding it in memory."""

    def __init__(self, e: Entry) -> None:
        self.prefix = stub_prefix(e)
        self.size = e.size
        self.pos = 0

    def read(self, n: int = -1) -> bytes:
        if n < 0:
            n = self.size - self.pos
        n = min(n, self.size - self.pos)
        if n <= 0:
            return b""
        out = b""
        if self.pos < len(self.prefix):
            out = self.prefix[self.pos:self.pos + n]
        out += b"\x00" * (n - len(out))
        self.pos += n
        return out


def entry_meta(e: Entry) -> dict:
    d = {"path": e.path, "type": e.kind, "mode": oct(e.mode), "uid": e.uid, "gid": e.gid, "owner": e.owner,
         "group": e.group, "mtime": e.mtime, "size": e.length, "category": e.category}
    if e.is_stub:
        d["stub"] = True
        d["magic"] = e.magic
    if e.kind == "link":
        d["target"] = e.target
    if e.attrs:
        d["attrs"] = list(e.attrs)
    if e.kind in ("chr", "blk"):
        d["dev"] = [e.major, e.minor]
    return d


def finalise_dir_mtimes(tree: Tree, now: int, floor: Optional[int] = None) -> None:
    """Give every directory an mtime that follows from what is in it.

    A directory's mtime changes when an entry is created in it, not when something
    deeper down changes. So a directory gets the newest of: its own recorded time,
    the files and links directly inside it, and the creation time (oldest content)
    of each subdirectory. A container such as a share root therefore lies between
    its oldest and newest content. A directory with nothing dated in it takes
    floor (default: the oldest time in the tree), never 0 (1970).
    """
    ents = tree.entries
    if floor is None:
        dated = [e.mtime for e in ents.values() if e.mtime > 0 and e.kind != "dir"] or                 [e.mtime for e in ents.values() if e.mtime > 0]
        floor = min(dated) if dated else now - 30 * 86400
    children: dict = {}
    for path, e in ents.items():
        if path != "/":
            children.setdefault(e.parent, []).append(e)
    created: dict = {}
    dirs = [p for p, e in ents.items() if e.kind == "dir"]
    for path in sorted(dirs, key=lambda p: -(0 if p == "/" else p.count("/"))):
        e = ents[path]
        own = min(e.mtime, now) if e.mtime > 0 else 0
        if path in ("/proc", "/sys", "/dev") or path.startswith(("/proc/", "/sys/", "/dev/")):
            e.mtime = e.mtime or floor
            created[path] = e.mtime
            continue
        direct = [min(c.mtime, now) for c in children.get(path, []) if c.kind != "dir" and c.mtime > 0]
        subs = [created[c.path] for c in children.get(path, []) if c.kind == "dir" and created.get(c.path)]
        inside = direct + subs
        newest = max(inside + [own]) if inside or own else 0
        e.mtime = newest or floor
        oldest = min(inside + ([own] if own else [])) if inside or own else e.mtime
        created[path] = min(oldest, e.mtime)


def export_dir(tree: Tree, dest: Path, sidecar: Path, stub_mode: str = "header", extra_meta: Optional[dict] = None) -> dict:
    """Write the tree under dest; metadata goes to sidecar (outside dest)."""
    dest = Path(dest)
    ensure_outside(sidecar, dest)
    dest.mkdir(parents=True, exist_ok=True)
    skipped = []
    windows = os.name == "nt"
    dirs = []
    for e in tree:
        if e.path == "/":
            dirs.append((dest, e))
            continue
        try:
            for part in e.path.strip("/").split("/"):
                check_component(part, windows=windows)
            target = safe_join(dest, e.path, windows=windows)
        except UnsafePath as ex:
            skipped.append({"path": e.path, "reason": str(ex)})
            continue
        try:
            if e.kind == "dir":
                target.mkdir(parents=True, exist_ok=True)
                dirs.append((target, e))
            elif e.kind == "file":
                target.parent.mkdir(parents=True, exist_ok=True)
                with open(target, "wb") as f:
                    if e.data is not None:
                        f.write(e.data)
                    elif stub_mode == "sparse":
                        f.write(stub_prefix(e))
                        f.truncate(e.size)
                    else:
                        f.write(stub_prefix(e))
                os.utime(target, (e.mtime, e.mtime))
            # links and device nodes are recorded in the sidecar only
        except OSError as ex:
            skipped.append({"path": e.path, "reason": str(ex)})
    for target, e in sorted(dirs, key=lambda x: -len(str(x[0]))):
        try:
            os.utime(target, (e.mtime, e.mtime))
        except OSError:
            pass
    meta = {"format": "honeyfs-meta/1", "stub_mode": stub_mode, "entries": [entry_meta(e) for e in tree], "skipped": skipped}
    if extra_meta:
        meta.update(extra_meta)
    sidecar.write_text(json.dumps(meta, indent=1), encoding="utf-8")
    return meta


MAX_STUB = 256 * 1024 * 1024


def export_tar(tree: Tree, dest: Path, root_name: str = "", max_stub: int = MAX_STUB, omitted: Optional[list] = None) -> int:
    """tar.gz with real ownership, modes and mtimes. Stubs are written at full size as magic bytes followed
    by zeros (gzip shrinks the zeros to almost nothing; tar extraction recreates real-size files)."""
    count = 0
    with tarfile.open(dest, "w:gz", format=tarfile.GNU_FORMAT) as tf:
        for e in tree:
            if e.path == "/":
                if root_name:
                    # the top folder itself, so that extraction does not stamp it with today's date
                    ti = tarfile.TarInfo(root_name.rstrip("/"))
                    ti.type, ti.mode, ti.mtime = tarfile.DIRTYPE, e.mode & 0o7777, e.mtime
                    ti.uid, ti.gid, ti.uname, ti.gname = max(0, e.uid), max(0, e.gid), e.owner[:31], e.group[:31]
                    tf.addfile(ti)
                continue
            if e.is_stub and e.size > max_stub:
                if omitted is not None:
                    omitted.append(e.path)
                continue
            name = (root_name.rstrip("/") + "/" if root_name else "") + e.path.lstrip("/")
            ti = tarfile.TarInfo(name)
            ti.uid, ti.gid = max(0, e.uid), max(0, e.gid)
            ti.uname, ti.gname = e.owner[:31], e.group[:31]
            ti.mtime = e.mtime
            ti.mode = e.mode & 0o7777
            if e.kind == "dir":
                ti.type = tarfile.DIRTYPE
                tf.addfile(ti)
            elif e.kind == "link":
                ti.type = tarfile.SYMTYPE
                ti.linkname = e.target or ""
                tf.addfile(ti)
            elif e.kind in ("chr", "blk"):
                ti.type = tarfile.CHRTYPE if e.kind == "chr" else tarfile.BLKTYPE
                ti.devmajor, ti.devminor = e.major, e.minor
                tf.addfile(ti)
            else:
                ti.size = e.length
                if e.data is not None:
                    import io
                    tf.addfile(ti, io.BytesIO(e.data))
                else:
                    tf.addfile(ti, StubReader(e))
            count += 1
    return count


def export_zip(tree: Tree, dest: Path, max_stub: int = MAX_STUB, omitted: Optional[list] = None) -> int:
    """Zip of a Windows tree with DOS attributes, for SMB honeypot shares."""
    count = 0
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
        for e in tree:
            if e.path == "/" or e.kind not in ("dir", "file"):
                continue
            if e.is_stub and e.size > max_stub:
                if omitted is not None:
                    omitted.append(e.path)
                continue
            d = dt.datetime.fromtimestamp(e.mtime, tz=dt.timezone.utc)
            name = e.path.lstrip("/") + ("/" if e.kind == "dir" else "")
            zi = zipfile.ZipInfo(name, (max(1980, d.year), d.month, d.day, d.hour, d.minute, d.second - d.second % 2))
            attrs = (0x10 if e.kind == "dir" else 0x20) | (0x02 if "hidden" in e.attrs else 0) | (0x04 if "system" in e.attrs else 0) | (0x01 if "readonly" in e.attrs else 0)
            zi.external_attr = attrs
            zi.create_system = 0
            zi.compress_type = zipfile.ZIP_DEFLATED
            if e.kind == "dir":
                z.writestr(zi, b"")
            elif e.data is not None:
                z.writestr(zi, e.data)
            else:
                with z.open(zi, "w") as f:
                    r = StubReader(e)
                    while True:
                        chunk = r.read(1 << 20)
                        if not chunk:
                            break
                        f.write(chunk)
            count += 1
    return count
