"""In-memory filesystem tree with ownership, modes and timestamps."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterator, Optional

from honeyfs.safety import UnsafePath, split_virtual


@dataclass
class Entry:
    path: str
    kind: str  # "dir", "file", "link", "chr", "blk"
    mode: int = 0o644
    uid: int = 0
    gid: int = 0
    owner: str = "root"
    group: str = "root"
    mtime: int = 0
    data: Optional[bytes] = None  # None for a size-only (stub) file
    size: int = 0
    target: Optional[str] = None
    magic: Optional[str] = None  # stub format: "elf", "pe", "macho", "zero"
    category: str = "system"  # system, stock, package, config, user, log, lure, doc, binary, proc, runtime
    attrs: list = field(default_factory=list)  # Windows: hidden, system
    major: int = 0
    minor: int = 0

    @property
    def name(self) -> str:
        return self.path.rsplit("/", 1)[-1] or "/"

    @property
    def parent(self) -> str:
        p = self.path.rsplit("/", 1)[0]
        return p or "/"

    @property
    def is_stub(self) -> bool:
        return self.kind == "file" and self.data is None

    @property
    def length(self) -> int:
        if self.kind == "file":
            return len(self.data) if self.data is not None else self.size
        if self.kind == "link":
            return len(self.target or "")
        return self.size


class Tree:
    """A filesystem as a flat map of absolute virtual paths to entries.

    Paths are POSIX style. For Windows the root stands for the C: drive.
    """

    def __init__(self, windows: bool = False, case_insensitive: bool = False) -> None:
        self.windows = windows
        self.case_insensitive = case_insensitive
        self.entries: dict[str, Entry] = {}
        self._folded: dict[str, str] = {}
        self.default_dir_owner = (0, 0, "root", "root")
        self.entries["/"] = Entry("/", "dir", mode=0o755)
        self._folded["/"] = "/"

    # -- lookup -----------------------------------------------------------
    def _key(self, path: str) -> str:
        return path.lower() if self.case_insensitive else path

    def get(self, path: str) -> Optional[Entry]:
        real = self._folded.get(self._key(path))
        return self.entries.get(real) if real else None

    def exists(self, path: str) -> bool:
        return self.get(path) is not None

    def __contains__(self, path: str) -> bool:
        return self.exists(path)

    def __iter__(self) -> Iterator[Entry]:
        for p in sorted(self.entries):
            yield self.entries[p]

    def children(self, path: str) -> list[Entry]:
        base = "" if path == "/" else path
        out = []
        for p, e in self.entries.items():
            if p != "/" and p.rsplit("/", 1)[0] == base:
                out.append(e)
        return sorted(out, key=lambda e: e.path)

    def files(self) -> list[Entry]:
        return [e for e in self if e.kind == "file"]

    # -- building ---------------------------------------------------------
    def _norm(self, path: str) -> str:
        parts = split_virtual(path, windows=self.windows)
        return "/" + "/".join(parts) if parts else "/"

    def _put(self, e: Entry) -> Entry:
        existing = self._folded.get(self._key(e.path))
        if existing and existing != e.path:
            # same name in another case on a case-insensitive tree: replace it
            del self.entries[existing]
        prev = self.entries.get(e.path)
        if prev is not None and prev.kind == "dir" and e.kind != "dir":
            raise UnsafePath(f"cannot replace directory {e.path} with a {e.kind}")
        self.entries[e.path] = e
        self._folded[self._key(e.path)] = e.path
        return e

    def mkdirs(self, path: str, **kw) -> Entry:
        path = self._norm(path)
        parts = [p for p in path.split("/") if p]
        cur = ""
        entry = self.entries["/"]
        for i, part in enumerate(parts):
            cur = f"{cur}/{part}"
            got = self.get(cur)
            last = i == len(parts) - 1
            if got is None:
                if last:
                    entry = self._put(Entry(cur, "dir", mode=kw.get("mode", 0o755), **self._own(kw)))
                    self._apply(entry, kw)
                else:
                    uid, gid, owner, group = self.default_dir_owner
                    entry = self._put(Entry(cur, "dir", mode=0o755, uid=uid, gid=gid, owner=owner, group=group))
            else:
                if got.kind == "link" and not last:
                    raise UnsafePath(f"{cur} is a link; write through the target path instead")
                if got.kind not in ("dir", "link"):
                    raise UnsafePath(f"{cur} exists and is not a directory")
                entry = got
                if last and kw:
                    if "mode" in kw:
                        entry.mode = kw["mode"]
                    own = self._own(kw)
                    if any(k in kw for k in ("uid", "owner", "own")):
                        for k, v in own.items():
                            setattr(entry, k, v)
                    self._apply(entry, kw)
        return entry

    @staticmethod
    def _own(kw: dict) -> dict:
        o = kw.get("own")
        if o is not None:
            uid, gid, owner, group = o
            return {"uid": uid, "gid": gid, "owner": owner, "group": group}
        return {k: kw[k] for k in ("uid", "gid", "owner", "group") if k in kw}

    @staticmethod
    def _apply(e: Entry, kw: dict) -> None:
        for k in ("mtime", "category", "attrs"):
            if k in kw and kw[k] is not None:
                setattr(e, k, kw[k])

    def add_file(self, path: str, data, mode: int = 0o644, **kw) -> Entry:
        path = self._norm(path)
        if isinstance(data, str):
            data = data.encode("utf-8")
        parent = path.rsplit("/", 1)[0] or "/"
        self.mkdirs(parent)
        e = Entry(path, "file", mode=mode, data=bytes(data), size=len(data), **self._own(kw))
        self._apply(e, kw)
        return self._put(e)

    def add_stub(self, path: str, size: int, mode: int = 0o755, magic: str = "elf", **kw) -> Entry:
        path = self._norm(path)
        parent = path.rsplit("/", 1)[0] or "/"
        self.mkdirs(parent)
        e = Entry(path, "file", mode=mode, data=None, size=int(size), magic=magic, **self._own(kw))
        e.category = "binary"
        self._apply(e, kw)
        return self._put(e)

    def add_link(self, path: str, target: str, **kw) -> Entry:
        path = self._norm(path)
        if "\x00" in target or len(target) > 1024:
            raise UnsafePath("bad link target")
        parent = path.rsplit("/", 1)[0] or "/"
        self.mkdirs(parent)
        e = Entry(path, "link", mode=0o777, target=target, **self._own(kw))
        self._apply(e, kw)
        return self._put(e)

    def add_device(self, path: str, kind: str, major: int, minor: int, mode: int = 0o666, **kw) -> Entry:
        path = self._norm(path)
        parent = path.rsplit("/", 1)[0] or "/"
        self.mkdirs(parent)
        e = Entry(path, kind, mode=mode, major=major, minor=minor, **self._own(kw))
        self._apply(e, kw)
        return self._put(e)

    def remove(self, path: str) -> None:
        real = self._folded.get(self._key(path))
        if not real:
            return
        prefix = real.rstrip("/") + "/"
        for p in [p for p in self.entries if p == real or p.startswith(prefix)]:
            self._folded.pop(self._key(p), None)
            del self.entries[p]

    def text(self, path: str) -> Optional[str]:
        e = self.get(path)
        if e is None or e.kind != "file" or e.data is None:
            return None
        return e.data.decode("utf-8", "replace")

    def resolve(self, path: str, depth: int = 0) -> Optional[Entry]:
        """Follow links (absolute or relative targets) to the final entry."""
        if depth > 16:
            return None
        parts = [p for p in path.split("/") if p]
        cur = "/"
        for i, part in enumerate(parts):
            nxt = (cur.rstrip("/") + "/" + part)
            e = self.get(nxt)
            if e is None:
                return None
            if e.kind == "link":
                tgt = e.target or ""
                base = tgt if tgt.startswith("/") else (cur.rstrip("/") + "/" + tgt)
                norm = _normpath(base)
                rest = "/".join(parts[i + 1:])
                return self.resolve(norm + ("/" + rest if rest else ""), depth + 1)
            cur = nxt
        return self.get(cur)


def _normpath(p: str) -> str:
    out: list[str] = []
    for part in p.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if out:
                out.pop()
            continue
        out.append(part)
    return "/" + "/".join(out)
