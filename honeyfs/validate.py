"""honeyfs validate: consistency, leftovers, model leaks, timestamps and self-fingerprints."""
from __future__ import annotations

import collections
import gzip
import io
import json
import os
import re
import tarfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from honeyfs.safety import UnsafePath, check_archive_name
from honeyfs.sanitise import find_leaks, find_placeholders

# strings that identify a tool's defaults rather than a real machine
SELF_FINGERPRINTS = [
    (r"\bsvr04\b", "Cowrie default hostname svr04"),
    (r"(?m)^phil:", "Cowrie default user phil"),
    (r"(?<![A-Za-z])rootDir", "honeyfs v1 leftover rootDir"),
    (r"(?i)\bhoneyfs\b", "tool name honeyfs"),
    (r"(?i)\bcowrie\b", "tool name cowrie"),
    (r"(?i)\bhoney ?pot\b", "the word honeypot"),
    (r"Intel\(R\) Core\(TM\)2 Duo CPU\s+E8200", "Cowrie default cpuinfo"),
    (r"nodename 'ubuntu'|\bnas3\b", "stock emulator hostname"),
]
TEXT_LIMIT = 2 * 1024 * 1024
ROTATED = re.compile(r"^(.*?)\.(\d{1,3})(\.gz)?$")
LOG_DIRS = re.compile(r"(?i)/(?:var/log|log|logs|private/var/log)/")
LOG_NAMES = {"syslog", "messages", "secure", "cron", "maillog", "wtmp", "btmp", "lastlog", "faillog", "spooler",
             "boot", "debug", "dmesg", "access_log", "error_log", "ssl_access_log", "ssl_error_log"}


def is_rotated_log(path: str) -> bool:
    """A rotated log: name.N or name.N.gz where name is a log (by name or because it lives in a log directory).

    Versioned names such as /usr/bin/python3.11 or pydoc3.11 are not rotations."""
    m = ROTATED.match(path)
    if not m:
        return False
    base = m.group(1)
    name = base.rsplit("/", 1)[-1].lower()
    in_log_dir = bool(LOG_DIRS.search(base.rsplit("/", 1)[0] + "/"))
    return in_log_dir or name.endswith((".log", "_log")) or name in LOG_NAMES


@dataclass
class Item:
    path: str
    kind: str
    mtime: int = 0
    owner: str = ""
    size: int = 0
    data: Optional[bytes] = None
    category: str = ""
    target: str = ""


@dataclass
class Report:
    errors: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    stats: dict = field(default_factory=dict)

    def err(self, msg: str) -> None:
        self.errors.append(msg)

    def warn(self, msg: str) -> None:
        self.warnings.append(msg)

    @property
    def ok(self) -> bool:
        return not self.errors

    def to_json(self) -> dict:
        return {"ok": self.ok, "errors": self.errors, "warnings": self.warnings, "stats": self.stats}


def _is_text(b: bytes) -> bool:
    if not b:
        return True
    if b.startswith((b"PK\x03\x04", b"%PDF", b"SQLite format 3", b"\x1f\x8b", b"\x7fELF", b"MZ", b"x\x9c", b"x\x01")):
        return False
    if b.startswith(b"\xff\xfe") or b.startswith(b"\xfe\xff"):
        return True
    return b"\x00" not in b[:4096]


def _decode(b: bytes) -> str:
    if b.startswith((b"\xff\xfe", b"\xfe\xff")):
        return b.decode("utf-16", "replace")
    if b.startswith(b"\x1f\x8b"):
        try:
            return gzip.decompress(b).decode("utf-8", "replace")
        except OSError:
            return ""
    return b.decode("utf-8", "replace")


def load(path: Path, report: Report) -> tuple:
    """Return (items, meta) from a dir (with optional sidecar), an output dir, tar.gz, zip or Cowrie pickle."""
    path = Path(path)
    meta: dict = {}
    items: list = []
    if path.is_dir() and (path / "tree").is_dir():
        sc = path / "tree.meta.json"
        return load(path / "tree", report) if not sc.exists() else _load_dir(path / "tree", sc, report)
    if path.is_dir():
        sc = path.parent / (path.name + ".meta.json")
        return _load_dir(path, sc if sc.exists() else None, report)
    name = path.name.lower()
    if name.endswith((".tar.gz", ".tgz", ".tar")):
        with tarfile.open(path) as tf:
            for m in tf.getmembers():
                try:
                    n = "/" + check_archive_name(m.name)
                except UnsafePath as e:
                    report.err(f"unsafe archive member: {e}")
                    continue
                if m.issym() or m.islnk():
                    tgt = m.linkname
                    if m.islnk() and (tgt.startswith("/") or ".." in tgt.split("/")):
                        report.err(f"hard link escapes the archive: {m.name} -> {tgt}")
                    items.append(Item(n, "link", m.mtime, m.uname, 0, target=tgt))
                elif m.isdir():
                    items.append(Item(n, "dir", m.mtime, m.uname))
                elif m.isfile():
                    data = None
                    if m.size <= TEXT_LIMIT:
                        f = tf.extractfile(m)
                        data = f.read() if f else b""
                    items.append(Item(n, "file", m.mtime, m.uname, m.size, data))
                else:
                    items.append(Item(n, "dev", m.mtime, m.uname))
        return items, meta
    if name.endswith(".zip"):
        with zipfile.ZipFile(path) as z:
            for zi in z.infolist():
                try:
                    n = "/" + check_archive_name(zi.filename)
                except UnsafePath as e:
                    report.err(f"unsafe archive member: {e}")
                    continue
                import datetime as dt
                mt = int(dt.datetime(*zi.date_time).timestamp())
                if zi.is_dir():
                    items.append(Item(n.rstrip("/"), "dir", mt))
                else:
                    items.append(Item(n, "file", mt, "", zi.file_size, z.read(zi) if zi.file_size <= TEXT_LIMIT else None))
        return items, meta
    if name.endswith(".pickle"):
        from honeyfs.exporters.cowrie import safe_load
        root = safe_load(path)

        def walk(node, prefix):
            for c in node[7] if isinstance(node[7], list) else []:
                p = f"{prefix}/{c[0]}" if prefix != "/" else f"/{c[0]}"
                if "/" in c[0] or c[0] in (".", ".."):
                    report.err(f"bad name in pickle: {c[0]!r}")
                kind = {0: "link", 1: "dir", 2: "file"}.get(c[1], "dev")
                items.append(Item(p, kind, c[6], str(c[2]), c[4], c[7] if isinstance(c[7], bytes) else None, target=c[8] or ""))
                if kind == "dir":
                    walk(c, p)
        walk(root, "/")
        return items, meta
    raise ValueError(f"do not know how to validate {path}")


def _load_dir(root: Path, sidecar: Optional[Path], report: Report) -> tuple:
    items = []
    meta: dict = {}
    by_path: dict = {}
    if sidecar:
        meta = json.loads(sidecar.read_text(encoding="utf-8"))
        for e in meta.get("entries", []):
            if e["path"].startswith("/") is False or ".." in e["path"].split("/"):
                report.err(f"bad path in sidecar: {e['path']}")
                continue
            by_path[e["path"]] = e
    real_root = Path(os.path.realpath(root))
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for n in dirnames + filenames:
            fp = Path(dirpath) / n
            rel = "/" + fp.relative_to(root).as_posix()
            if fp.is_symlink():
                tgt = os.path.realpath(fp)
                if Path(tgt) != real_root and real_root not in Path(tgt).parents:
                    report.err(f"symlink leaves the tree: {rel}")
                continue
            st = fp.stat()
            m = by_path.get(rel, {})
            if fp.is_dir():
                items.append(Item(rel, "dir", int(m.get("mtime", st.st_mtime)), m.get("owner", ""), 0, category=m.get("category", "")))
            else:
                data = fp.read_bytes() if st.st_size <= TEXT_LIMIT else None
                size = m.get("size", st.st_size)
                items.append(Item(rel, "file", int(m.get("mtime", st.st_mtime)), m.get("owner", ""), size, data, m.get("category", "")))
    seen = {i.path for i in items}
    for pth, e in by_path.items():
        if pth not in seen and e["type"] in ("link", "chr", "blk"):
            items.append(Item(pth, e["type"] if e["type"] == "link" else "dev", e["mtime"], e.get("owner", ""), 0, target=e.get("target", ""), category=e.get("category", "")))
    return items, meta


def _get(items_by: dict, path: str) -> Optional[str]:
    it = items_by.get(path)
    if it and it.data is not None:
        return _decode(it.data)
    return None


def validate(path: Path, compare: Optional[Path] = None) -> Report:
    rep = Report()
    items, meta = load(Path(path), rep)
    by = {i.path: i for i in items}
    files = [i for i in items if i.kind == "file"]
    rep.stats = {"entries": len(items), "files": len(files)}
    texts = {}
    for f in files:
        if f.data is not None and _is_text(f.data) and len(f.data) <= TEXT_LIMIT:
            texts[f.path] = _decode(f.data)
    # names
    for i in items:
        for part in i.path.strip("/").split("/"):
            if part in ("..", ".") or "\\" in part or "\x00" in part:
                rep.err(f"unsafe name: {i.path}")
    # placeholders, leaks and fingerprints
    for pth, text in texts.items():
        if pth.startswith(("/proc/", "/sys/")):
            continue
        for label in find_placeholders(text):
            rep.err(f"placeholder ({label}) in {pth}")
        for label in find_leaks(text):
            rep.err(f"model text ({label}) in {pth}")
    for i in items:
        hay = [i.path]
        if i.path in texts:
            hay.append(texts[i.path])
        for pat, label in SELF_FINGERPRINTS:
            if any(re.search(pat, h) for h in hay):
                rep.err(f"self-fingerprint ({label}) in {i.path}")
    # hostname and users agree
    hostname = (_get(by, "/etc/hostname") or "").strip()
    if hostname:
        hosts = _get(by, "/etc/hosts") or ""
        if hostname not in hosts and "manage_etc_hosts" not in hosts:
            rep.err("/etc/hostname does not appear in /etc/hosts")
        for logf in ("/var/log/syslog", "/var/log/auth.log", "/var/log/messages", "/var/log/secure"):
            text = _get(by, logf)
            if not text:
                continue
            for line in text.splitlines()[:400]:
                m = re.match(r"^(?:\w{3}\s+\d+ [\d:]{8}|\d{4}-\d\d-\d\dT[\d:.]+[+-]\d\d:\d\d) (\S+) ", line)
                if m and m.group(1) != hostname:
                    rep.err(f"{logf} names host {m.group(1)}, not {hostname}")
                    break
        ph = _get(by, "/proc/sys/kernel/hostname")
        if ph and ph.strip() != hostname:
            rep.err("/proc/sys/kernel/hostname differs from /etc/hostname")
    passwd = _get(by, "/etc/passwd") or _get(by, "/private/etc/passwd")
    if passwd:
        users = {}
        for l in passwd.splitlines():
            parts = l.split(":")
            if len(parts) >= 7 and not l.startswith("#"):
                users[parts[0]] = parts[5]
        shadow = _get(by, "/etc/shadow")
        if shadow:
            su = {l.split(":")[0] for l in shadow.splitlines() if ":" in l}
            if set(users) != su:
                rep.err(f"passwd and shadow users differ: {sorted(set(users) ^ su)[:6]}")
        for i in items:
            m = re.match(r"^/home/([^/]+)$", i.path)
            if m and i.kind == "dir" and m.group(1) not in users and m.group(1) not in ("vmail",):
                rep.err(f"/home/{m.group(1)} has no passwd entry")
            if i.owner and i.owner.isidentifier() is False and re.fullmatch(r"[a-z_][a-z0-9_.-]*", i.owner or "") and i.owner not in users and i.path.startswith(("/etc", "/home", "/var", "/root")):
                rep.warn(f"{i.path} owned by unknown user {i.owner}")
        for home_dir in [d for d in items if d.kind == "dir" and re.match(r"^/home/[^/]+$", d.path)]:
            u = home_dir.path.split("/")[2]
            if home_dir.owner and not home_dir.owner.isdigit() and home_dir.owner not in (u, ""):
                rep.err(f"{home_dir.path} is owned by {home_dir.owner}")
    # timestamps
    mts = [i.mtime for i in items if i.kind == "file" and i.mtime and i.category not in ("stock", "binary", "proc")]
    if mts:
        now = meta.get("now") or max(mts)
        future = [i.path for i in items if i.mtime > now + 3600 and not i.path.startswith(("/proc", "/sys"))]
        if future:
            rep.err(f"{len(future)} entries dated in the future, e.g. {future[0]}")
        old = [i.path for i in items if 0 < i.mtime < 631152000]
        if old:
            rep.err(f"{len(old)} entries dated before 1990, e.g. {old[0]}")
        cnt = collections.Counter(mts)
        top, n = cnt.most_common(1)[0]
        if len(mts) > 40 and n > 0.25 * len(mts):
            rep.err(f"{n} of {len(mts)} files share one mtime ({top})")
        days = collections.Counter(m // 86400 for m in mts)
        dtop, dn = days.most_common(1)[0]
        if len(mts) > 60 and dn > 0.6 * len(mts):
            rep.warn(f"{dn} of {len(mts)} files share one day")
        for i in items:
            m = ROTATED.match(i.path)
            if m and m.group(1) in by and i.kind == "file" and is_rotated_log(i.path):
                newer = by[m.group(1)]
                if newer.mtime < i.mtime:
                    rep.err(f"rotated log {i.path} is newer than {m.group(1)}")
        sizes0 = [i for i in files if i.size == 0 and not i.path.startswith(("/proc", "/sys"))]
        if len(files) > 40 and len(sizes0) > 0.3 * len(files):
            rep.err(f"{len(sizes0)} of {len(files)} files are empty")
    if compare:
        other_items, _ = load(Path(compare), Report())
        ob = {i.path: i for i in other_items if i.kind == "file"}
        same = []
        for f in files:
            o = ob.get(f.path)
            if o and f.data and o.data and f.data == o.data and f.category not in ("stock", "binary", "proc") and len(f.data) > 32:
                same.append(f.path)
        rep.stats["identical_non_stock"] = same[:50]
        if same:
            rep.err(f"{len(same)} non-stock files identical to the other tree, e.g. {same[:5]}")
    return rep
