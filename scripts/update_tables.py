#!/usr/bin/env python3
"""Refresh the dated version tables in honeyfs/profiles/*.yaml from public vendor sources.

Maintainer tool, not part of the package: honeyfs itself never touches the network
while generating. Run it by hand, with network access, before a release:

    python scripts/update_tables.py --dry-run          # fetch, show what would change
    python scripts/update_tables.py                    # fetch and rewrite the YAML tables
    python scripts/update_tables.py --only ubuntu,windows

Rules: an entry is only added when a vendor source names the version and gives a
date for it; nothing is extrapolated or made up. Entries already in a table are
kept; when a source disagrees with one (for example another build date), the
source wins and the change is listed in the summary.

Sources:
  ubuntu    Launchpad publishing history (linux, openssh) and the kernel changelog
            from changelogs.ubuntu.com (build number and date); ISO listings on
            releases.ubuntu.com and old-releases.ubuntu.com (point releases)
  debian    package changelogs from metadata.ftp-master.debian.org (kernel ABI,
            upload date, OpenSSH and OpenSSL revisions) and dists/<suite>/ChangeLog
            (point releases)
  rocky     dl.rockylinux.org package and ISO listings (kernel, OpenSSL, point releases)
  alpine    alpinelinux.org/releases.json (point releases) and the aports history on
            gitlab.alpinelinux.org (linux-lts and openssl upgrades)
  openssl   NEWS.md of each openssl/openssl 3.x branch (upstream release dates for version strings)
  windows   Microsoft release health pages on learn.microsoft.com (OS build and date)
  macos     Apple software update catalogue (swscan.apple.com, installer builds); the
            gdmf.apple.com feed as well when --apple-ca names Apple's root certificate
  android   Google factory image page for Pixel models; only with
            --accept-google-image-terms, because the page sits behind Google's terms
  busybox   release dates of the BusyBox, kernel and Dropbear versions already listed
            (busybox.net, kernel.org, matt.ucc.asn.au)
"""
from __future__ import annotations

import argparse
import datetime as dt
import email.utils
import gzip
import json
import plistlib
import re
import ssl
import sys
import time
import urllib.request
from pathlib import Path
from typing import Callable, Optional

import yaml

ROOT = Path(__file__).resolve().parent.parent
PROFILES = ROOT / "honeyfs" / "profiles"
UA = "honeyfs-update-tables"
MONTHS = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}


# -- network (only used from main) ------------------------------------------------------------
class Fetcher:
    def __init__(self, verbose: bool = False, cookies: str = "", apple_ca: Optional[str] = None) -> None:
        self.verbose = verbose
        self.cookies = cookies
        self.apple_ctx = ssl.create_default_context(cafile=apple_ca) if apple_ca else None

    def get(self, url: str, binary: bool = False, cookie: bool = False, ctx=None):
        headers = {"User-Agent": UA}
        if cookie and self.cookies:
            headers["Cookie"] = self.cookies
        if self.verbose:
            print("  GET", url, file=sys.stderr)
        for attempt in range(3):
            try:
                with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=120, context=ctx) as r:
                    data = r.read()
                return data if binary else data.decode("utf-8", "replace")
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    return None
                if attempt == 2:
                    raise
            except urllib.error.URLError:
                if attempt == 2:
                    raise
            time.sleep(2 + attempt * 3)
        return None


# -- parsers (pure, unit-tested on saved snippets) ------------------------------------------------
def _utc(d: dt.datetime) -> dt.datetime:
    return d.astimezone(dt.timezone.utc).replace(tzinfo=None)


def parse_deb_changelog(text: str) -> list:
    """Debian-format changelog -> [{version, dist, date (UTC datetime), body}] newest first."""
    out = []
    head = re.compile(r"^(\S+) \(([^)]+)\) ([^;]+);")
    cur = None
    for line in text.splitlines():
        m = head.match(line)
        if m:
            cur = {"source": m.group(1), "version": m.group(2), "dist": m.group(3).strip(), "body": []}
            continue
        if cur is None:
            continue
        if line.startswith(" -- "):
            m2 = re.search(r">\s+(.+)$", line)
            if m2:
                try:
                    cur["date"] = _utc(email.utils.parsedate_to_datetime(m2.group(1).strip()))
                    out.append(cur)
                except (TypeError, ValueError):
                    pass
            cur = None
        else:
            cur["body"].append(line)
    return out


def debian_kernel_rows(entries: list, suite: str, series: str = "6.1") -> list:
    """Kernel rows {abi, upstream, date} for one Debian suite. The ABI is the last
    'Bump ABI to N' seen up to that upload (oldest first). From the upload that made the
    ABI name automatic (6.1.148-1 in bookworm) the changelog no longer says which ABI a
    version has, so the table stops there rather than guess."""
    rows, abi = [], None
    for e in reversed(entries):
        if any("ABI name suffix automatically" in line for line in e["body"]):
            break
        for line in e["body"]:
            m = re.search(r"Bump ABI to (\d+)", line)
            if m:
                abi = int(m.group(1))
        if abi is None or suite not in e["dist"] or not e["version"].startswith(series + "."):
            continue
        rows.append({"abi": abi, "upstream": e["version"], "date": e["date"]})
    return rows


def parse_launchpad_sources(doc: dict) -> list:
    """getPublishedSources page -> [(version, pocket, date_published UTC datetime or None)]."""
    out = []
    for e in doc.get("entries", []):
        dp = e.get("date_published")
        d = _utc(dt.datetime.fromisoformat(dp)) if dp else None
        out.append((e["source_package_version"], e["pocket"], d))
    return out


def ubuntu_kernel_rows(published: list, changelog: list, base: str) -> list:
    """Kernel rows {abi, build, date} for versions that reached users (Release, Updates or
    Security); the date is the upload date in the kernel changelog."""
    reached = {v for v, pocket, _ in published if pocket in ("Release", "Updates", "Security")}
    dates = {e["version"]: e["date"] for e in changelog}
    rows = []
    for v in sorted(reached):
        m = re.fullmatch(re.escape(base) + r"-(\d+)\.(\d+)", v)
        if m and v in dates:
            rows.append({"abi": int(m.group(1)), "build": int(m.group(2)), "date": dates[v]})
    return sorted(rows, key=lambda r: r["date"])


def ubuntu_package_rows(published: list, upstream: str) -> list:
    """[(debian revision, first publication date)] of a package that reached users."""
    first: dict = {}
    for v, pocket, d in published:
        if pocket not in ("Release", "Updates", "Security") or d is None:
            continue
        m = re.fullmatch(r"(?:\d+:)?" + re.escape(upstream) + r"-(.+)", v)
        if m:
            rev = m.group(1)
            first[rev] = min(first.get(rev, d), d)
    return sorted(first.items(), key=lambda x: x[1])


def parse_apache_index(html: str, name_re: str) -> list:
    """Apache or nginx-style listing -> [(match groups, UTC datetime)] for links matching name_re."""
    out = []
    for m in re.finditer(r'href="([^"]+)".*?(\d{4}-\d\d-\d\d \d\d:\d\d|\d{4}-[A-Z][a-z]{2}-\d\d \d\d:\d\d:\d\d|\d\d-[A-Z][a-z]{2}-\d{4} \d\d:\d\d)', html):
        nm = re.fullmatch(name_re, m.group(1))
        if not nm:
            continue
        s = m.group(2)
        if re.match(r"\d{4}-\d\d-\d\d ", s):
            d = dt.datetime.strptime(s, "%Y-%m-%d %H:%M")
        elif re.match(r"\d{4}-[A-Z]", s):
            d = dt.datetime.strptime(s, "%Y-%b-%d %H:%M:%S")
        else:
            d = dt.datetime.strptime(s, "%d-%b-%Y %H:%M")
        out.append((nm.groups(), d))
    return out


def parse_debian_dists_changelog(text: str, major: str) -> list:
    """dists/<codename>/ChangeLog -> [(point, date)] from lines 'Sat, 10 Feb 2024 - Debian 12.5 released'."""
    out = []
    for m in re.finditer(r"^\w{3}, (\d{1,2} \w{3} \d{4}) - Debian (" + re.escape(major) + r"\.\d+) released", text, re.M):
        out.append((m.group(2), dt.datetime.strptime(m.group(1), "%d %b %Y").date()))
    return sorted(set(out), key=lambda x: x[1])


def parse_alpine_releases(doc: dict, branch: str) -> list:
    for b in doc.get("release_branches", []):
        if b.get("rel_branch") == f"v{branch}":
            return sorted(((r["version"], dt.date.fromisoformat(r["date"])) for r in b.get("releases", []) if r.get("date")),
                          key=lambda x: x[1])
    return []


def parse_gitlab_upgrades(commits: list, package: str) -> list:
    """aports commits -> [(version, UTC datetime)] for 'main/<package>: upgrade to X'."""
    out = []
    for c in commits:
        m = re.match(r"main/" + re.escape(package) + r": (?:security )?upgrade to (\S+)$", c.get("title", "").strip())
        if m:
            out.append((m.group(1), _utc(dt.datetime.fromisoformat(c["committed_date"]))))
    return sorted(out, key=lambda x: x[1])


def parse_ms_release_table(html: str, build: int, kinds: tuple = ("B", "OOB")) -> list:
    """Microsoft release health table -> [(ubr, date)] for one OS build. Preview (D) releases are skipped."""
    out = set()
    for m in re.finditer(r"<td>(\d{4}-\d\d) ([A-Z]+)[^<]*</td>\s*<td>(\d{4}-\d\d-\d\d)</td>\s*<td>" + str(build) + r"\.(\d+)</td>", html):
        if m.group(2) in kinds:
            out.add((int(m.group(4)), dt.date.fromisoformat(m.group(3))))
    return sorted(out, key=lambda x: (x[1], x[0]))


def parse_apple_dist(text: str) -> Optional[tuple]:
    v = re.search(r"<key>VERSION</key>\s*<string>([^<]+)</string>", text)
    b = re.search(r"<key>BUILD</key>\s*<string>([^<]+)</string>", text)
    return (v.group(1), b.group(1)) if v and b else None


def parse_gdmf(doc: dict) -> list:
    """gdmf.apple.com/v2/pmv -> [(version, build, date)] for macOS."""
    out = set()
    for key in ("PublicAssetSets", "AssetSets"):
        for e in (doc.get(key) or {}).get("macOS", []):
            if e.get("ProductVersion") and e.get("Build") and e.get("PostingDate"):
                out.add((e["ProductVersion"], e["Build"], dt.date.fromisoformat(e["PostingDate"])))
    return sorted(out, key=lambda x: x[2])


def darwin_for(version: str) -> str:
    """Darwin kernel version of a macOS release: major + 9, minor capped at 6 (Apple keeps
    x.6.0 for every later update of a release, as on macOS 13 and 14)."""
    parts = [int(x) for x in version.split(".")]
    minor = parts[1] if len(parts) > 1 else 0
    return f"{parts[0] + 9}.{min(minor, 6)}.0"


def parse_pixel_images(html: str, device: str) -> list:
    """Google factory image page -> [(android major, build id, incremental)] for one device.
    The incremental is the build number in the row's flash.android.com link. Global builds
    only: rows that name a carrier or region are left out."""
    i = html.find(f'id="{device}"')
    if i < 0:
        return []
    j = html.find('<h2', i + 10)
    section = html[i:j if j > 0 else len(html)]
    out = []
    for m in re.finditer(r"<td>(\d+)\.\d+\.\d+ \(([A-Z0-9]{4}\.\d{6}\.\d{3}(?:\.[A-Z]\d)?), [A-Z][a-z]{2} \d{4}\)</td>\s*"
                         r"<td><a href=\"https://flash\.android\.com/build/(\d+)", section):
        out.append((int(m.group(1)), m.group(2), m.group(3)))
    return out


def parse_busybox_news(html: str) -> dict:
    return {m.group(2): dt.datetime.strptime(m.group(1), "%d %B %Y").date()
            for m in re.finditer(r"<b>(\d{1,2} \w+ \d{4}) -- BusyBox (\d+\.\d+\.\d+)", html)}


def parse_dropbear_changes(text: str) -> dict:
    out = {}
    for m in re.finditer(r"^(\d{4}\.\d+) - (?:\w+day )?(\d{1,2} \w+ \d{4})", text, re.M):
        out[m.group(1)] = dt.datetime.strptime(m.group(2), "%d %B %Y").date()
    return out


def parse_kernel_org_index(html: str) -> dict:
    return {g[0]: d.date() for g, d in parse_apache_index(html, r"ChangeLog-(\d+\.\d+(?:\.\d+)?)")}


def parse_openssl_news(text: str) -> dict:
    """OpenSSL NEWS.md -> {version: release date}; the date is the one 'openssl version' prints."""
    out = {}
    for m in re.finditer(r"and OpenSSL (\d+\.\d+\.\d+) \[(\d{1,2} \w{3} \d{4})\]", text):
        out[m.group(1)] = dt.datetime.strptime(m.group(2), "%d %b %Y").date()
    return out


def openssl_string(version: str, released: dt.date) -> str:
    return f"OpenSSL {version} {released.day} {released:%b %Y}"


# -- YAML table editing ------------------------------------------------------------------------
def _d(v) -> str:
    if isinstance(v, dt.datetime):
        return v.strftime("%Y-%m-%d %H:%M:%S")
    return v.isoformat() if isinstance(v, dt.date) else str(v)


def _q(s) -> str:
    return json.dumps(str(s))


class Report:
    def __init__(self) -> None:
        self.lines: list = []

    def add(self, profile: str, table: str, added: list, changed: list) -> None:
        if added or changed:
            self.lines.append(f"{profile}: {table}: {len(added)} added, {len(changed)} changed")
            for a in added[:6]:
                self.lines.append(f"    + {a}")
            if len(added) > 6:
                self.lines.append(f"    + ... {len(added) - 6} more")
            for c in changed[:6]:
                self.lines.append(f"    ~ {c}")


def merge(existing: list, fetched: list, key: Callable, same: Callable) -> tuple:
    """Union by key; a fetched row replaces an existing one it disagrees with."""
    by = {key(r): r for r in existing}
    added, changed = [], []
    for r in fetched:
        k = key(r)
        if k not in by:
            by[k] = r
            added.append(k)
        elif not same(by[k], r):
            changed.append(f"{k}: {by[k]} -> {r}")
            by[k] = r
    return list(by.values()), added, changed


def replace_block(text: str, key: str, lines: list, indent: str = "") -> str:
    """Replace a top-level (or indented) 'key:' list block of flow-style rows."""
    pat = re.compile(r"(?m)^" + re.escape(indent + key) + r":(?: \[.*\])?\n(?:" + re.escape(indent) + r"  - .*\n)*")
    body = indent + key + ":\n" + "".join(f"{indent}  - {l}\n" for l in lines)
    if not pat.search(text):
        raise ValueError(f"no {key} block")
    return pat.sub(lambda m: body, text, count=1)


def replace_line(text: str, key: str, value: str, indent: str = "") -> str:
    pat = re.compile(r"(?m)^" + re.escape(indent + key) + r": .*(?:\n" + re.escape(indent) + r"  +\S.*)*\n")
    if not pat.search(text):
        raise ValueError(f"no {key} line")
    return pat.sub(lambda m: f"{indent}{key}: {value}\n", text, count=1)


class Profile:
    def __init__(self, pid: str) -> None:
        self.pid = pid
        self.path = PROFILES / f"{pid}.yaml"
        self.text = self.path.read_text(encoding="utf-8")
        self.data = yaml.safe_load(self.text)
        self.changed = False

    def save(self, dry: bool) -> None:
        if self.changed and not dry:
            self.path.write_text(self.text, encoding="utf-8", newline="\n")


def set_releases(p: Profile, rep: Report, fetched: list, extra: Optional[dict] = None, keep_known: bool = False) -> None:
    """Point releases [(point, date)]. keep_known: the source dates ISO images, which are built a
    few days before the release is announced, so dates already in the table are kept."""
    cur = [(r["point"], _date(r["date"])) for r in p.data.get("releases") or []]
    if keep_known:
        known = {r[0] for r in cur}
        fetched = [r for r in fetched if r[0] not in known]
    rows, added, changed = merge(cur, fetched, lambda r: r[0], lambda a, b: a[1] == b[1])
    rows.sort(key=lambda r: r[1])
    rep.add(p.pid, "releases", added, changed)
    if added or changed:
        tail = "".join(f", {k}: {v}" for k, v in (extra or {}).items())
        p.text = replace_block(p.text, "releases", [f"{{point: {_q(pt)}, date: {d.isoformat()}{tail}}}" for pt, d in rows])
        p.changed = True


def set_kernels(p: Profile, rep: Report, fetched: list, fields: tuple) -> None:
    cur = []
    for k in p.data.get("kernels") or []:
        r = {f: k[f] for f in fields}
        r["date"] = dt.datetime.fromisoformat(str(k["date"]))
        cur.append(r)
    rows, added, changed = merge(cur, fetched, lambda r: tuple(r[f] for f in fields[:2]),
                                 lambda a, b: _d(a["date"]) == _d(b["date"]) and all(a[f] == b[f] for f in fields))
    rows.sort(key=lambda r: r["date"])
    rep.add(p.pid, "kernels", added, changed)
    if added or changed:
        def fmt(r):
            vals = ", ".join(f"{f}: {r[f] if isinstance(r[f], int) else _q(r[f])}" for f in fields)
            return f"{{{vals}, date: {_q(_d(r['date']))}}}"
        p.text = replace_block(p.text, "kernels", [fmt(r) for r in rows])
        p.changed = True


def set_dated_pairs(p: Profile, rep: Report, key: str, fetched: list, indent: str = "  ") -> None:
    """openssh n_dates or openssl: [[value, date]] on one line under openssh."""
    raw = (p.data.get("openssh") or {}).get(key)
    cur = [(str(a), _date(b)) for a, b in raw] if isinstance(raw, list) else []
    rows, added, changed = merge(cur, fetched, lambda r: r[0], lambda a, b: a[1] == b[1])
    rows.sort(key=lambda r: (r[1], r[0]))
    rep.add(p.pid, f"openssh.{key}", added, changed)
    if added or changed:
        val = "[" + ", ".join(f"[{_q(a)}, {d.isoformat()}]" for a, d in rows) + "]"
        p.text = replace_line(p.text, key, val, indent)
        p.changed = True


def _date(v) -> dt.date:
    if isinstance(v, dt.datetime):
        return v.date()
    if isinstance(v, dt.date):
        return v
    return dt.date.fromisoformat(str(v)[:10])


# -- per-source updates --------------------------------------------------------------------------
LP = "https://api.launchpad.net/1.0/ubuntu/+archive/primary?ws.op=getPublishedSources&source_name={pkg}&exact_match=true&distro_series=https://api.launchpad.net/1.0/ubuntu/{series}&ws.size=300"


def launchpad_all(f: Fetcher, pkg: str, series: str) -> list:
    out, url = [], LP.format(pkg=pkg, series=series)
    while url:
        doc = json.loads(f.get(url))
        out += parse_launchpad_sources(doc)
        url = doc.get("next_collection_link")
    return out


def update_ubuntu(f: Fetcher, rep: Report, profiles: dict) -> None:
    for pid, series, base, ssh_up in [("ubuntu-22.04", "jammy", "5.15.0", "8.9p1"), ("ubuntu-24.04", "noble", "6.8.0", "9.6p1")]:
        p = profiles[pid]
        pub = launchpad_all(f, "linux", series)
        versions = sorted({v for v, pocket, _ in pub if pocket in ("Updates", "Security") and v.startswith(base + "-")},
                          key=lambda v: [int(x) for x in re.findall(r"\d+", v)], reverse=True)
        changelog = []
        for v in versions[:5]:  # the newest kernel changelog holds every earlier upload
            text = f.get(f"https://changelogs.ubuntu.com/changelogs/pool/main/l/linux/linux_{v}/changelog")
            if text:
                changelog = parse_deb_changelog(text)
                break
        set_kernels(p, rep, ubuntu_kernel_rows(pub, changelog, base), ("abi", "build"))
        ssh = ubuntu_package_rows(launchpad_all(f, "openssh", series), ssh_up)
        set_dated_pairs(p, rep, "n_dates", ssh)
        vid = p.data["version_id"]
        points = []
        for url in (f"https://releases.ubuntu.com/{vid}/", f"https://old-releases.ubuntu.com/releases/{vid}/"):
            html = f.get(url) or ""
            for (pt,), d in parse_apache_index(html, r"ubuntu-(" + re.escape(vid) + r"\.\d+)-live-server-amd64\.iso"):
                points.append((pt, d.date()))
        first = {}
        for pt, d in points:
            first[pt] = min(first.get(pt, d), d)
        set_releases(p, rep, sorted(first.items(), key=lambda x: x[1]), keep_known=True)


def _debian_changelog(f: Fetcher, path: str, codename: str) -> list:
    for suite in ("oldstable", "stable", "oldoldstable"):
        text = f.get(f"https://metadata.ftp-master.debian.org/changelogs/{path}/{suite}_changelog")
        if text and codename in text.split("\n", 1)[0]:
            return parse_deb_changelog(text)
    return []


def update_debian(f: Fetcher, rep: Report, profiles: dict, gh: dict) -> None:
    p = profiles["debian-12"]
    kern = debian_kernel_rows(_debian_changelog(f, "main/l/linux", "bookworm"), "bookworm")
    set_kernels(p, rep, kern, ("abi", "upstream"))
    ssh = _debian_changelog(f, "main/o/openssh", "bookworm")
    rows = []
    for e in ssh:
        m = re.fullmatch(r"1:9\.2p1-(2(?:\+deb12u\d+)?)", e["version"])
        if m and ("bookworm" in e["dist"] or e["version"] == "1:9.2p1-2"):
            rows.append((m.group(1), e["date"].date()))
    set_dated_pairs(p, rep, "n_dates", rows)
    ossl = []
    for e in _debian_changelog(f, "main/o/openssl", "bookworm"):
        m = re.fullmatch(r"(3\.0\.\d+)-\d+(?:~deb12u\d+)?", e["version"])
        if m and "bookworm" in e["dist"] and m.group(1) in gh:
            ossl.append((openssl_string(m.group(1), gh[m.group(1)]), e["date"].date()))
    first = {}
    for s, d in ossl:
        first[s] = min(first.get(s, d), d)
    set_dated_pairs(p, rep, "openssl", sorted(first.items(), key=lambda x: x[1]))
    text = f.get("https://deb.debian.org/debian/dists/bookworm/ChangeLog") or ""
    set_releases(p, rep, parse_debian_dists_changelog(text, "12"))


def update_rocky(f: Fetcher, rep: Report, profiles: dict, gh: dict) -> None:
    p = profiles["rocky-9"]
    top = f.get("https://dl.rockylinux.org/vault/rocky/") or ""
    minors = sorted({int(x) for x in re.findall(r'href="9\.(\d+)/"', top)})
    kern, ossl, points = [], {}, []
    k_re = r"kernel-5\.14\.0-(\d+\.\d+\.\d+)\.(el9_\d+(?:\.\d+\.\d+)?)\.x86_64\.rpm"
    o_re = r"openssl-libs-(\d+\.\d+\.\d+)-[\d.]+\.el9_\d+(?:\.\d+)*\.x86_64\.rpm"
    roots = [f"https://dl.rockylinux.org/vault/rocky/9.{n}" for n in minors] + ["https://dl.rockylinux.org/pub/rocky/9"]
    for base in roots:
        for (kv, el), d in parse_apache_index(f.get(f"{base}/BaseOS/x86_64/os/Packages/k/") or "", k_re):
            kern.append({"kver": kv, "el": el, "date": d})
        for (ov,), d in parse_apache_index(f.get(f"{base}/BaseOS/x86_64/os/Packages/o/") or "", o_re):
            ossl[ov] = min(ossl.get(ov, d), d)
    pub = f.get("https://dl.rockylinux.org/pub/rocky/") or ""
    current = sorted({int(x) for x in re.findall(r'href="9\.(\d+)/"', pub)} - set(minors))
    for n in minors + current:
        root = "vault" if n in minors else "pub"
        for (pt,), d in parse_apache_index(f.get(f"https://dl.rockylinux.org/{root}/rocky/9.{n}/isos/x86_64/") or "",
                                           r"Rocky-(9\.\d+)-x86_64-dvd\.iso"):
            points.append((pt, d.date()))
    uniq = {}
    for r in kern:
        k = (r["kver"], r["el"])
        if k not in uniq or r["date"] < uniq[k]["date"]:
            uniq[k] = r
    set_kernels(p, rep, list(uniq.values()), ("kver", "el"))
    set_dated_pairs(p, rep, "openssl", [(openssl_string(v, gh[v]), d.date()) for v, d in ossl.items() if v in gh])
    set_releases(p, rep, points, {"codename": "Blue Onyx"}, keep_known=True)


def update_alpine(f: Fetcher, rep: Report, profiles: dict, gh: dict) -> None:
    doc = json.loads(f.get("https://alpinelinux.org/releases.json"))
    for pid in ("alpine-3.19", "alpine-3.20"):
        p = profiles[pid]
        br = p.data["version_id"]
        branch_date = next((dt.date.fromisoformat(b["branch_date"]) for b in doc["release_branches"]
                            if b["rel_branch"] == f"v{br}" and b.get("branch_date")), dt.date(2000, 1, 1))
        set_releases(p, rep, [(v, d) for v, d in parse_alpine_releases(doc, br) if not v.endswith(".0")])

        def commits(pkg, since):
            out, page = [], 1
            while page < 40:
                url = (f"https://gitlab.alpinelinux.org/api/v4/projects/alpine%2Faports/repository/commits?"
                       f"path=main/{pkg}/APKBUILD&ref_name={br}-stable&per_page=100&page={page}&since={since}T00:00:00Z")
                batch = json.loads(f.get(url) or "[]")
                out += batch
                if len(batch) < 100:
                    break
                page += 1
            return out

        def from_branch(rows):
            """Upgrades on the stable branch, starting with the version current when it was cut."""
            before = [r for r in rows if r[1].date() < branch_date]
            start = before[-1][1] if before else None
            return [r for r in rows if start is None or r[1] >= start]
        kern = [{"sub": int(v.split(".")[2]), "date": d}
                for v, d in from_branch(parse_gitlab_upgrades(commits("linux-lts", branch_date - dt.timedelta(days=120)), "linux-lts"))
                if re.fullmatch(r"6\.6\.\d+", v)]
        set_kernels(p, rep, kern, ("sub",))
        series = str(p.data["openssh"].get("openssl_series", ""))
        if series:
            ups = [r for r in parse_gitlab_upgrades(commits("openssl", branch_date - dt.timedelta(days=365)), "openssl")
                   if r[0].startswith(series + ".")]
            ossl = [(openssl_string(v, gh[v]), d.date()) for v, d in from_branch(ups) if v in gh]
            set_dated_pairs(p, rep, "openssl", ossl)


def openssl_dates(f: Fetcher) -> dict:
    """Upstream release dates from NEWS.md of each OpenSSL 3.x release branch."""
    out = {}
    for minor in range(0, 10):
        text = f.get(f"https://raw.githubusercontent.com/openssl/openssl/openssl-3.{minor}/NEWS.md")
        if text:
            out.update(parse_openssl_news(text))
    return out


def update_windows(f: Fetcher, rep: Report, profiles: dict) -> None:
    pages = {"windows-10": "release-information", "windows-11": "windows11-release-information",
             "windows-server-2019": "windows-server-release-info", "windows-server-2022": "windows-server-release-info"}
    cache: dict = {}
    for pid, page in pages.items():
        p = profiles[pid]
        html = cache.setdefault(page, f.get(f"https://learn.microsoft.com/en-us/windows/release-health/{page}") or "")
        fetched = parse_ms_release_table(html, p.data["build"])
        cur = [(int(a), _date(b)) for a, b in p.data["ubr"]]
        rows, added, changed = merge(cur, fetched, lambda r: r[0], lambda a, b: a[1] == b[1])
        rows.sort(key=lambda r: (r[1], r[0]))
        rep.add(pid, "ubr", added, changed)
        if added or changed:
            p.text = replace_line(p.text, "ubr", "[" + ", ".join(f"[{u}, {d.isoformat()}]" for u, d in rows) + "]")
            p.changed = True


def update_macos(f: Fetcher, rep: Report, profiles: dict) -> None:
    url = ("https://swscan.apple.com/content/catalogs/others/index-15-14-13-12-10.16-10.15-10.14-10.13-10.12-10.11-10.10-"
           "10.9-mountainlion-lion-snowleopard-leopard.merged-1.sucatalog.gz")
    raw = f.get(url, binary=True)
    try:
        raw = gzip.decompress(raw)
    except OSError:
        pass
    cat = plistlib.loads(raw)
    found = []
    for prod in cat.get("Products", {}).values():
        if not any(x.get("URL", "").endswith("InstallAssistant.pkg") for x in prod.get("Packages", [])):
            continue
        dist = (prod.get("Distributions") or {}).get("English")
        vb = parse_apple_dist(f.get(dist) or "") if dist else None
        if vb and prod.get("PostDate"):
            found.append((vb[0], vb[1], prod["PostDate"].date()))
    if f.apple_ctx is not None:
        found += parse_gdmf(json.loads(f.get("https://gdmf.apple.com/v2/pmv", ctx=f.apple_ctx)))
    for pid in ("macos-14", "macos-15"):
        p = profiles[pid]
        major = pid.split("-")[1]
        cur = [(r["version"], r["build"], _date(r["date"])) for r in p.data["releases"]]
        fetched = [x for x in found if x[0].split(".")[0] == major]
        rows, added, changed = merge(cur, fetched, lambda r: r[1], lambda a, b: a[0] == b[0])
        rows.sort(key=lambda r: (r[2], [int(x) for x in r[0].split(".")]))
        rep.add(pid, "releases", added, changed)
        if added or changed:
            p.text = replace_block(p.text, "releases", [f"{{version: {_q(v)}, build: {_q(b)}, darwin: {_q(darwin_for(v))}, date: {d.isoformat()}}}"
                                                       for v, b, d in rows])
            p.changed = True


def update_android(f: Fetcher, rep: Report, profiles: dict) -> None:
    html = f.get("https://developers.google.com/android/images", cookie=True) or ""
    android_from_page(html, rep, profiles)


def android_from_page(html: str, rep: Report, profiles: dict) -> None:
    for pid in ("android-13", "android-14"):
        p = profiles[pid]
        major = int(p.data["release"])
        text = p.text
        for m in p.data["models"]:
            if m["brand"] != "google":
                continue
            cur = [(e[0], str(e[1])) if isinstance(e, list) else (e, None) for e in m.get("build_ids") or []]
            fetched = [(bid, inc) for maj, bid, inc in parse_pixel_images(html, m["device"]) if maj == major]
            rows, added, changed = merge(cur, fetched, lambda r: r[0], lambda a, b: a[1] == b[1])
            if not (added or changed):
                continue
            rows = [r for r in rows if r[1]]  # keep only builds whose incremental is known
            rows.sort(key=lambda r: (r[0].split(".")[1], r[0]))
            old_line = next(l for l in text.splitlines() if f"device: {m['device']}," in l)
            new_line = re.sub(r"build_ids: \[.*\]\}$", "build_ids: [" + ", ".join(f"[{b}, {i}]" for b, i in rows) + "]}", old_line)
            text = text.replace(old_line, new_line)
            rep.add(pid, f"{m['model']} builds", added, changed)
        if text != p.text:
            p.text, p.changed = text, True


def update_busybox(f: Fetcher, rep: Report, profiles: dict) -> None:
    bb = parse_busybox_news(f.get("https://busybox.net/news.html") or "")
    db = parse_dropbear_changes(f.get("https://matt.ucc.asn.au/dropbear/CHANGES") or "")
    korg: dict = {}
    for major in (2, 3, 4, 5, 6):
        korg.update(parse_kernel_org_index(f.get(f"https://cdn.kernel.org/pub/linux/kernel/v{major}.x/") or ""))
    for pid in ("busybox-router", "busybox-ipcam"):
        p = profiles[pid]
        text, changed = p.text, []
        for g in p.data["generations"]:
            for key, table in (("busybox", bb), ("kernel", korg)):
                for ver, d in g[key]:
                    real = table.get(str(ver))
                    if real and real != _date(d):
                        text = text.replace(f'["{ver}", {_date(d).isoformat()}]', f'["{ver}", {real.isoformat()}]')
                        changed.append(f"{key} {ver}: {_date(d)} -> {real}")
            real = db.get(str(g["dropbear"]))
            if real and g.get("dropbear_date") and real != _date(g["dropbear_date"]):
                text = text.replace(f'dropbear: "{g["dropbear"]}", dropbear_date: {_date(g["dropbear_date"]).isoformat()}',
                                    f'dropbear: "{g["dropbear"]}", dropbear_date: {real.isoformat()}')
                changed.append(f"dropbear {g['dropbear']}: -> {real}")
        rep.add(pid, "component dates", [], changed)
        if text != p.text:
            p.text, p.changed = text, True


SOURCES = ("ubuntu", "debian", "rocky", "alpine", "windows", "macos", "android", "busybox")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--dry-run", action="store_true", help="fetch and report, do not write the profiles")
    ap.add_argument("--only", help="comma list of sources: " + ", ".join(SOURCES))
    ap.add_argument("--apple-ca", help="PEM file with Apple's root certificate, to also read gdmf.apple.com")
    ap.add_argument("--accept-google-image-terms", action="store_true",
                    help="read the Pixel factory image page, which requires accepting Google's terms for that page")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)
    only = [s.strip() for s in args.only.split(",")] if args.only else [s for s in SOURCES if s != "android"]
    if "android" in only and not args.accept_google_image_terms:
        print("android: skipped (needs --accept-google-image-terms)", file=sys.stderr)
        only.remove("android")
    f = Fetcher(args.verbose, cookies="devsite_wall_acks=nexus-image-tos" if args.accept_google_image_terms else "",
                apple_ca=args.apple_ca)
    profiles = {p.stem: Profile(p.stem) for p in sorted(PROFILES.glob("*.yaml"))}
    rep = Report()
    gh = openssl_dates(f) if set(only) & {"debian", "rocky", "alpine"} else {}
    for src in only:
        try:
            if src == "ubuntu":
                update_ubuntu(f, rep, profiles)
            elif src == "debian":
                update_debian(f, rep, profiles, gh)
            elif src == "rocky":
                update_rocky(f, rep, profiles, gh)
            elif src == "alpine":
                update_alpine(f, rep, profiles, gh)
            elif src == "windows":
                update_windows(f, rep, profiles)
            elif src == "macos":
                update_macos(f, rep, profiles)
            elif src == "android":
                update_android(f, rep, profiles)
            elif src == "busybox":
                update_busybox(f, rep, profiles)
            else:
                print(f"unknown source {src}", file=sys.stderr)
        except Exception as e:  # one failing source must not stop the others
            print(f"{src}: failed: {e}", file=sys.stderr)
    for p in profiles.values():
        if p.changed:
            yaml.safe_load(p.text)  # never write a profile that no longer parses
        p.save(args.dry_run)
    print("\n".join(rep.lines) or "no changes")
    print("(dry run: nothing written)" if args.dry_run else f"wrote {sum(p.changed for p in profiles.values())} profiles")
    return 0


if __name__ == "__main__":
    sys.exit(main())
