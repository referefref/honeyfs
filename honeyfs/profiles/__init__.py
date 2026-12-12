"""OS profiles. Each profile is one YAML file in this directory.

A profile holds the data for one operating system release (version strings,
kernel ranges, users, package versions); the code that turns it into files
lives in honeyfs.render.<family>. To add a profile, copy the YAML file of the
closest release, change the data and give it a new id.
"""
from __future__ import annotations

import datetime as _dt
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

FAMILIES = ("linux", "busybox", "windows", "macos", "android")


class ProfileError(ValueError):
    pass


def _load_file(text: str, origin: str) -> dict[str, Any]:
    data = yaml.safe_load(text)
    if not isinstance(data, dict) or "id" not in data or "family" not in data:
        raise ProfileError(f"{origin}: a profile needs at least 'id' and 'family'")
    if data["family"] not in FAMILIES:
        raise ProfileError(f"{origin}: unknown family {data['family']!r}")
    data.setdefault("roles", [])
    for rel in data.get("releases", []) or []:
        if isinstance(rel.get("date"), str):
            rel["date"] = _dt.date.fromisoformat(rel["date"])
    for gen in data.get("generations", []) or []:
        for k in ("from", "to"):
            if isinstance(gen.get(k), str):
                gen[k] = _dt.date.fromisoformat(gen[k])
    data["_origin"] = origin
    return data


@lru_cache(maxsize=None)
def _builtin() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    pkg = resources.files(__name__)
    for item in sorted(pkg.iterdir(), key=lambda p: p.name):
        if item.name.endswith(".yaml"):
            prof = _load_file(item.read_text(encoding="utf-8"), item.name)
            out[prof["id"]] = prof
    return out


def all_profiles(extra_dir: str | None = None) -> dict[str, dict[str, Any]]:
    profs = dict(_builtin())
    if extra_dir:
        for f in sorted(Path(extra_dir).glob("*.yaml")):
            prof = _load_file(f.read_text(encoding="utf-8"), str(f))
            profs[prof["id"]] = prof
    return profs


def get_profile(pid: str, extra_dir: str | None = None) -> dict[str, Any]:
    profs = all_profiles(extra_dir)
    if pid not in profs:
        raise ProfileError(f"unknown profile {pid!r}; try 'honeyfs profiles'")
    return profs[pid]
