"""Path safety.

The generator only ever writes below an output directory chosen by the
operator. Names can come from a language model, so each one is checked before
it reaches the in-memory tree, and every exporter checks the final on-disk
path again after resolving symlinks.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

MAX_COMPONENT = 255
MAX_DEPTH = 64
_WINDOWS_BAD = set('<>:"|?*')
_RESERVED_WIN = re.compile(r"^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$", re.I)


class UnsafePath(ValueError):
    """A path or name that would leave the output directory or is malformed."""


def check_component(name: str, windows: bool = False) -> str:
    """Return name if it is a safe single path component, else raise."""
    if not isinstance(name, str) or name == "":
        raise UnsafePath("empty name")
    if name in (".", ".."):
        raise UnsafePath(f"relative name {name!r}")
    if "/" in name or "\\" in name:
        raise UnsafePath(f"separator in name {name!r}")
    if any(ord(c) < 32 or ord(c) == 127 for c in name):
        raise UnsafePath(f"control character in name {name!r}")
    if len(name.encode("utf-8")) > MAX_COMPONENT:
        raise UnsafePath("name too long")
    if re.match(r"^[A-Za-z]:", name):
        raise UnsafePath(f"drive letter in name {name!r}")
    if windows:
        if set(name) & _WINDOWS_BAD:
            raise UnsafePath(f"character not allowed on Windows in {name!r}")
        if name.endswith((" ", ".")):
            raise UnsafePath(f"trailing dot or space in {name!r}")
        if _RESERVED_WIN.match(name):
            raise UnsafePath(f"reserved Windows name {name!r}")
    return name


def split_virtual(path: str, windows: bool = False) -> list[str]:
    """Split an absolute virtual path ("/etc/hosts") into checked components."""
    if not isinstance(path, str) or not path.startswith("/"):
        raise UnsafePath(f"virtual path must be absolute: {path!r}")
    parts = [p for p in path.split("/") if p != ""]
    if len(parts) > MAX_DEPTH:
        raise UnsafePath("path too deep")
    for p in parts:
        check_component(p, windows=windows)
    return parts


def sanitise_model_name(raw: str, windows: bool = False) -> str | None:
    """Clean a file name suggested by a model. Returns None if unusable.

    Only a bare file name is accepted: list markers, quotes and backticks are
    removed, and anything that still contains a separator, a drive letter or a
    relative component is rejected rather than repaired.
    """
    if not isinstance(raw, str):
        return None
    name = raw.strip()
    name = re.sub(r"^\s*(?:[-*+•]|\d+[.)])\s+", "", name)
    name = name.strip().strip("`'\"").strip()
    if not name or len(name) > 120:
        return None
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._()+-]*", name):
        return None
    try:
        return check_component(name, windows=windows)
    except UnsafePath:
        return None


def safe_join(root: Path, virtual: str, windows: bool = False) -> Path:
    """Map a virtual path to a real path below root, refusing escapes.

    Every existing component on the way is checked: symlinks are refused, so a
    link planted in the output directory cannot redirect a write.
    """
    root_real = Path(os.path.realpath(root))
    parts = split_virtual(virtual, windows=windows)
    cur = root_real
    for p in parts:
        cur = cur / p
        if cur.is_symlink():
            raise UnsafePath(f"symlink in output path: {cur}")
    final = Path(os.path.realpath(cur))
    if final != root_real and root_real not in final.parents:
        raise UnsafePath(f"{virtual!r} resolves outside {root_real}")
    return cur


def ensure_outside(inner: Path, outer: Path) -> None:
    """Raise if inner is the same as, or inside, outer (after resolving)."""
    a = Path(os.path.realpath(inner))
    b = Path(os.path.realpath(outer))
    if a == b or b in a.parents:
        raise UnsafePath(f"{a} must not be inside {b}")


def check_archive_name(name: str) -> str:
    """Check a member name read from a tar or zip archive."""
    n = name.replace("\\", "/")
    if n.startswith("/") or re.match(r"^[A-Za-z]:", n):
        raise UnsafePath(f"absolute member {name!r}")
    parts = [p for p in n.split("/") if p not in ("",)]
    if any(p == ".." for p in parts):
        raise UnsafePath(f"parent reference in member {name!r}")
    return "/".join(parts)
