"""The persona "world model".

Everything about the decoy machine is decided here, once, from the seed:
organisation, names, network, dates, hardware, users and software. Every file
is then rendered from this one object, so they all agree with each other.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Optional

from honeyfs import data
from honeyfs.org import Org, build_org
from honeyfs.roles import ROLES, PEER_SHORT, SERVICE_USERS, choose_stack, service_accounts
from honeyfs.rng import HASH64, Rng
from honeyfs.timeline import DAY, Clock, Zone, date_to_ts

SIZES = {
    "small": {"humans": (1, 2), "docs": 6, "log_lines": 80, "binaries": 0.5, "projects": 1, "share_files": 8},
    "medium": {"humans": (2, 4), "docs": 14, "log_lines": 300, "binaries": 0.8, "projects": 2, "share_files": 20},
    "large": {"humans": (3, 7), "docs": 36, "log_lines": 1200, "binaries": 1.0, "projects": 4, "share_files": 50},
}


@dataclass
class User:
    name: str
    uid: int
    gid: int
    gecos: str
    home: str
    shell: str
    kind: str  # human, service, system, cloud
    groups: list = field(default_factory=list)
    first: str = ""
    last: str = ""
    title: str = ""
    created: int = 0
    pw_hash: str = "*"
    last_change_days: int = 19000
    email: str = ""

    @property
    def full(self) -> str:
        return f"{self.first} {self.last}".strip() or self.name


@dataclass
class Group:
    name: str
    gid: int
    members: list = field(default_factory=list)


@dataclass
class Host:
    key: str
    name: str
    ip: str
    fqdn: str


@dataclass
class Persona:
    seed: str
    profile_id: str
    family: str
    flavour: str
    role: str
    role_description: str
    os_name: str
    os_pretty: str
    os_version: str
    point: str
    codename: str
    kernel_release: str
    kernel_build: str
    kernel_version_line: str
    machine: str
    org: str
    org_short: str
    domain: str
    internal_domain: str
    hostname: str
    fqdn: str
    region: str
    timezone: str
    tz_fallback: int
    locale: str
    cloud: bool
    virt: str
    product_name: str
    nic: str
    mac: str
    ip: str
    prefix: int
    gateway: str
    dns: list
    peers: list
    install_ts: int
    now: int
    boot_ts: int
    updates: list
    cpu_vendor: str
    cpu_model: str
    cpu_family: int
    cpu_model_id: int
    cpu_stepping: int
    cpu_mhz: float
    cpu_cache_kb: int
    cores: int
    mem_kb: int
    disk_gb: int
    disk_used_pct: int
    root_dev: str
    root_fs: str
    root_uuid: str
    boot_uuid: str
    swap_mb: int
    users: list
    groups: list
    stack: dict
    ssh_version: str
    ssh_banner: str
    openssl: str
    extra: dict
    size: str
    world: Any = None

    # -- helpers ---------------------------------------------------------
    def user(self, name: str) -> Optional[User]:
        for u in self.users:
            if u.name == name:
                return u
        return None

    def humans(self) -> list:
        return [u for u in self.users if u.kind in ("human", "cloud")]

    def staff(self) -> list:
        return [u for u in self.users if u.kind == "human"]

    def admin(self) -> User:
        hs = self.humans()
        return hs[0] if hs else self.users[0]

    def group(self, name: str) -> Optional[Group]:
        for g in self.groups:
            if g.name == name:
                return g
        return None

    def own(self, user: str, group: Optional[str] = None) -> tuple:
        u = self.user(user)
        if u is None:
            return (0, 0, "root", "root")
        gname = group
        if gname is None:
            g = next((g for g in self.groups if g.gid == u.gid), None)
            gname = g.name if g else u.name
        g = self.group(gname)
        return (u.uid, g.gid if g else u.gid, u.name, gname)

    def peer(self, key: str) -> Optional[Host]:
        for h in self.peers:
            if h.key == key:
                return h
        return None

    def peer_or_any(self, key: str) -> Host:
        return self.peer(key) or self.peers[0]

    @property
    def zone(self) -> Zone:
        return Zone(self.timezone, self.tz_fallback)

    @property
    def uptime(self) -> int:
        return self.now - self.boot_ts

    @property
    def network(self) -> ipaddress.IPv4Network:
        return ipaddress.ip_network(f"{self.ip}/{self.prefix}", strict=False)

    def all_ips(self) -> list:
        return [self.ip, self.gateway] + list(self.dns) + [h.ip for h in self.peers]

    def to_json(self) -> dict:
        d = asdict(self)
        return d


# --------------------------------------------------------------------------
def fake_hash(rng: Rng, scheme: str) -> str:
    """A password hash in the right format that is not the hash of anything."""
    if scheme == "yescrypt":
        return f"$y$j9T${rng.chars(22, HASH64)}${rng.chars(43, HASH64)}"
    if scheme == "md5":
        return f"$1${rng.chars(8, HASH64)}${rng.chars(22, HASH64)}"
    return f"$6${rng.chars(16, HASH64)}${rng.chars(86, HASH64)}"


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def make_username(first: str, last: str, style: str) -> str:
    f, l = _slug(first), _slug(last)
    if style == "flast":
        n = f[0] + l
    elif style == "first.last":
        n = f"{f}.{l}"
    elif style == "first":
        n = f
    elif style == "lastf":
        n = l + f[0]
    else:
        n = f + l[0]
    return n[:20]


def _date(d: Any) -> dt.date:
    if isinstance(d, dt.datetime):
        return d.date()
    if isinstance(d, dt.date):
        return d
    return dt.date.fromisoformat(str(d)[:10])


def when_ts(v: Any) -> int:
    """Epoch seconds (UTC) for a YAML date, datetime or 'YYYY-MM-DD[ HH:MM:SS]' string."""
    if isinstance(v, dt.datetime):
        return int((v if v.tzinfo else v.replace(tzinfo=dt.timezone.utc)).timestamp())
    if isinstance(v, dt.date):
        return date_to_ts(v)
    s = str(v).strip()
    if len(s) > 10:
        return int(dt.datetime.fromisoformat(s.replace("T", " ")).replace(tzinfo=dt.timezone.utc).timestamp())
    return date_to_ts(dt.date.fromisoformat(s))


def stable_int(key: str) -> int:
    """A number fixed by the key alone, so one release always carries the same details whatever the seed."""
    return int(hashlib.sha256(key.encode("utf-8")).hexdigest()[:15], 16)


def latest_dated(items: list, cutoff: int, key) -> Any:
    """The newest item whose date is at or before cutoff, or None."""
    best = None
    for it in items:
        if key(it) <= cutoff and (best is None or key(it) >= key(best)):
            best = it
    return best


def dated_choice(rng: Rng, items: list, cutoff: int, margin: int = 14 * DAY) -> tuple:
    """(value, release ts) of a component released at least margin before cutoff; the oldest one if none was."""
    rows = [(x[0], when_ts(x[1])) if isinstance(x, (list, tuple)) else (x, 0) for x in items]
    ok = [r for r in rows if r[1] + margin <= cutoff]
    if ok:
        return rng.pick(ok)
    return min(rows, key=lambda r: r[1])


def kernel_table(profile: dict, releases: list) -> list:
    """Kernel builds sorted by date, each with '_ts'. Profiles without a 'kernels' table
    (older custom profiles) get one derived from the 'abi' ranges of their releases."""
    out = []
    if profile.get("kernels"):
        for k in profile["kernels"]:
            e = dict(k)
            e["_ts"] = when_ts(e.pop("date"))
            out.append(e)
    else:
        for i, rel in enumerate(releases):
            a_lo, a_hi = rel.get("abi", [1, 1])
            start = date_to_ts(_date(rel["date"])) - 10 * DAY
            end = date_to_ts(_date(releases[i + 1]["date"])) - 10 * DAY if i + 1 < len(releases) else start + 180 * DAY
            n = max(1, a_hi - a_lo + 1)
            for j, abi in enumerate(range(a_lo, a_hi + 1)):
                e = {"abi": abi, "build": abi + 7, "kmaj": rel.get("kmaj", 0), "el": rel.get("el", ""),
                     "_ts": start + (end - start) * j // n + 50000}
                if "upstream" in rel:
                    u_lo, u_hi = rel["upstream"]
                    e["upstream"] = int(u_lo + (u_hi - u_lo) * j / max(1, n - 1))
                out.append(e)
    if not out:
        raise ValueError(f"profile {profile.get('id')!r} has no kernel table")
    return sorted(out, key=lambda e: e["_ts"])


def series_start(profile: dict, fam: str, releases: list, abuilds: list) -> Optional[int]:
    """Earliest date a machine of this profile can have been installed."""
    c = []
    if profile.get("ga"):
        c.append(when_ts(profile["ga"]))
    if releases:
        c.append(date_to_ts(_date(releases[0]["date"])))
    if fam == "windows":
        c.append(ubr_anchors(profile)[0][1])
    if abuilds:
        c.append(abuilds[0]["patch_ts"] + 7 * DAY)
    return max(c) if c else None


def patch_tuesday_before(ts: int) -> int:
    """18:00 UTC on the second Tuesday of the month, the latest one at or before ts."""
    d = dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc)
    y, m = d.year, d.month
    for _ in range(3):
        first = dt.date(y, m, 1)
        pt = first + dt.timedelta(days=(1 - first.weekday()) % 7 + 7)
        pts = date_to_ts(pt) + 18 * 3600
        if pts <= ts:
            return pts
        y, m = (y, m - 1) if m > 1 else (y - 1, 12)
    return pts


def ubr_anchors(profile: dict) -> list:
    """[(ubr, ts)] for a Windows profile; the old [lo, hi] form is read as one year of updates from GA."""
    u = profile["ubr"]
    if u and isinstance(u[0], (list, tuple)):
        return sorted(((int(a), when_ts(b)) for a, b in u), key=lambda x: x[1])
    start = when_ts(profile["ga"]) if profile.get("ga") else date_to_ts(dt.date(2023, 1, 1))
    return [(int(u[0]), start), (int(u[1]), start + 365 * DAY)]


def ubr_at(anchors: list, ts: int) -> int:
    """UBR of the cumulative update current at ts: linear between anchors, at the last known pace after them."""
    if ts <= anchors[0][1] or len(anchors) == 1:
        return anchors[0][0] + (0 if ts <= anchors[0][1] else int((ts - anchors[0][1]) / (30 * DAY)) * 100)
    for (u0, t0), (u1, t1) in zip(anchors, anchors[1:]):
        if ts <= t1:
            return int(u0 + (u1 - u0) * (ts - t0) / max(1, t1 - t0))
    (u0, t0), (u1, t1) = anchors[-2], anchors[-1]
    return int(u1 + (u1 - u0) * (ts - t1) / max(1, t1 - t0))


def android_builds(profile: dict, amodel: dict) -> list:
    """Every OS build of one phone model, oldest first: id, incremental, patch level and build date agree."""
    out = []
    if amodel["brand"] == "google":
        for bid in amodel["build_ids"]:
            ymd = bid.split(".")[1]
            d = dt.date(2000 + int(ymd[:2]), int(ymd[2:4]), int(ymd[4:6]))
            patch = dt.date(d.year, d.month, 5)
            h = stable_int(f"{amodel['model']}/{bid}")
            out.append({"id": bid, "patch": f"{patch:%Y-%m-%d}", "patch_ts": date_to_ts(patch),
                        "build_ts": date_to_ts(d) - (20 + h % 31) * DAY - (h >> 8) % DAY,
                        "inc": str(10000000 + (h >> 20) % 3000000)})
    else:
        bid = amodel["build_ids"][0]
        p_from = _date(amodel.get("patch_from", profile.get("patch_from")))
        p_to = _date(amodel.get("patch_to", profile.get("patch_to")))
        code = amodel["model"].split("-")[1]
        y, m, i = p_from.year, p_from.month, 0
        while (y, m) <= (p_to.year, p_to.month):
            patch = dt.date(y, m, 1)
            h = stable_int(f"{amodel['model']}/{patch}")
            bts = date_to_ts(patch) - (5 + h % 21) * DAY - (h >> 8) % DAY
            bd = dt.datetime.fromtimestamp(bts, tz=dt.timezone.utc)
            inc = f"{code}XXU{1 + i // 8}A{chr(ord('A') + bd.year - 2001)}{chr(ord('A') + bd.month - 1)}{1 + (h >> 20) % 9}"
            out.append({"id": bid, "patch": f"{patch:%Y-%m-%d}", "patch_ts": date_to_ts(patch), "build_ts": bts, "inc": inc})
            y, m, i = (y, m + 1, i + 1) if m < 12 else (y + 1, 1, i + 1)
    return sorted(out, key=lambda b: b["patch_ts"])


def build_persona(profile: dict, role: str, seed: Any, now: Optional[int] = None,
                  size: str = "medium") -> Persona:
    if role not in ROLES:
        raise ValueError(f"unknown role {role!r}")
    if role not in profile.get("roles", []):
        raise ValueError(f"role {role!r} is not available for profile {profile['id']!r} "
                         f"(choose from {', '.join(profile.get('roles', []))})")
    if size not in SIZES:
        raise ValueError("size must be small, medium or large")
    import time as _time
    now = int(now if now is not None else (int(_time.time()) // 3600) * 3600)
    root = Rng(seed)
    fam = profile["family"]
    flav = profile.get("flavour", fam)
    sz = SIZES[size]

    # -- organisation and place (shared world model) ---------------------
    world = build_org(seed, now, size)
    region, tzname, tzoff, locale = world.region, world.timezone, world.tz_fallback, world.locale
    first_word, org, domain, org_short = world.word, world.name, world.domain, world.org_short
    internal, site = world.internal_domain, world.site
    # people who would log in to this machine
    rsel = root.child("staff-pick")
    if fam in ("linux", "busybox") or profile.get("server"):
        pool = world.by_dept("IT") + (world.by_dept("Engineering") if role in ("dev-workstation", "ci-server", "web-server") else [])
    elif role == "dev-workstation" or fam == "macos":
        pool = world.by_dept("Engineering") or world.by_dept("IT")
    else:
        pool = world.employees
    pool = [e for e in pool if "Chief" not in e.title and "Head" not in e.title] or world.employees
    staff_pick = rsel.subset(pool, min(len(pool), 8))

    # -- cloud or on-premises --------------------------------------------
    rv = root.child("virt")
    cloud = fam == "linux" and rv.chance(0.18)
    if fam == "linux":
        virt = "aws" if cloud else rv.weighted([("vmware", 4), ("kvm", 3), ("hyperv", 1), ("bare", 1)])
    elif fam == "windows":
        virt = rv.weighted([("vmware", 4), ("hyperv", 3), ("bare", 2)]) if profile.get("server") else "bare"
    else:
        virt = "bare"
    if cloud:
        tzname, tzoff = "Etc/UTC", 0

    # -- naming ----------------------------------------------------------
    rn = root.child("naming")
    scheme = rn.pick(["plain", "site", "env", "org", "plain2"])
    env_prefix = rn.pick(["prd", "prod", "p"])
    nums: dict[str, int] = {}

    def name_for(short: str, upper: bool = False) -> str:
        n = nums.get(short, rn.randint(1, 4))
        nums[short] = n + rn.randint(1, 2)
        if scheme == "plain":
            s = f"{short}{n:02d}"
        elif scheme == "plain2":
            s = f"{short}{n}"
        elif scheme == "site":
            s = f"{site}-{short}{n:02d}"
        elif scheme == "env":
            s = f"{env_prefix}-{short}{n:02d}"
        else:
            s = f"{org_short}-{short}{n:02d}"
        s = s.replace("_", "-")
        return s.upper()[:15] if upper else s.lower()

    # -- network ---------------------------------------------------------
    rnet = root.child("net")
    if cloud:
        if rnet.chance(0.5):
            net = ipaddress.ip_network(f"172.31.{rnet.pick([0, 16, 32, 48])}.0/20")
        else:
            net = ipaddress.ip_network(f"10.{rnet.randint(0, 40)}.{rnet.randint(0, 15) * 16}.0/20")
        prefix = 20
    else:
        kind = rnet.weighted([("10", 5), ("172", 2), ("192", 3)])
        if kind == "10":
            net = ipaddress.ip_network(f"10.{rnet.randint(1, 250)}.{rnet.randint(0, 254)}.0/24")
        elif kind == "172":
            net = ipaddress.ip_network(f"172.{rnet.randint(16, 31)}.{rnet.randint(0, 254)}.0/24")
        else:
            net = ipaddress.ip_network(f"192.168.{rnet.randint(1, 254)}.0/24")
        prefix = 24
    hosts_all = list(net.hosts())
    used: set = set()

    def take(lo: int = 10, hi: Optional[int] = None) -> str:
        hi = hi if hi is not None else len(hosts_all) - 5
        for _ in range(500):
            ip = hosts_all[rnet.randint(lo, hi)]
            if ip not in used:
                used.add(ip)
                return str(ip)
        raise RuntimeError("address pool exhausted")

    gateway = str(hosts_all[0]) if (cloud or rnet.chance(0.7)) else str(hosts_all[-1])
    used.add(ipaddress.ip_address(gateway))
    if fam == "busybox":
        gateway_ip = gateway
        my_ip = gateway  # a router is the gateway itself
        if profile.get("device") == "ipcam":
            my_ip = take(20, 200)
            gateway_ip = gateway
        ip = my_ip
        gateway = gateway_ip
    else:
        ip = take(10)

    # -- hostname --------------------------------------------------------
    rh = root.child("hostname")
    role_def = ROLES[role]
    admin_first = staff_pick[0].first
    admin_last = staff_pick[0].last
    if fam == "linux":
        if cloud:
            hostname = "ip-" + ip.replace(".", "-")
        else:
            hostname = name_for(rh.pick(role_def["short"]))
    elif fam == "windows":
        if profile.get("server"):
            if role != "domain-controller" and rh.chance(0.15):
                hostname = "WIN-" + rh.chars(11, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
            else:
                hostname = name_for(rh.pick(role_def["win_short"]), upper=True)
        else:
            style = rh.pick(["desktop", "asset", "initials"])
            if style == "desktop":
                hostname = "DESKTOP-" + rh.chars(7, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
            elif style == "asset":
                hostname = f"{site.upper()}-LT{rh.randint(100, 999)}"[:15]
            else:
                hostname = f"LT-{admin_first[0]}{_slug(admin_last)[:6].upper()}"[:15].upper()
    elif fam == "android":
        amodel = rh.pick(profile["models"])
        hostname = amodel["model"].replace(" ", "-") if amodel["brand"] == "google" else "Galaxy-" + amodel["model"].split("-")[1][:4]
    elif fam == "macos":
        m = rh.pick(profile.get("models", [["MacBook Pro", "Mac15,3"]]))
        hostname = f"{_slug(admin_first).capitalize()}s-{m[0].replace(' ', '-')}"
    else:
        model = rh.pick(profile.get("models", ["Router"]))
        mac_tail = rh.chars(6, "0123456789ABCDEF")
        style = rh.pick(profile.get("hostname_styles", ["{model}"]))
        hostname = style.format(model=model, mac=mac_tail)
    fqdn = f"{hostname.lower()}.{internal}" if fam in ("linux", "windows") else hostname

    # -- peers -----------------------------------------------------------
    peers: list = []
    seen_names = {hostname.lower()}
    peer_keys = list(role_def["peers"])
    for extra_key in ("dc", "backup", "monitor"):
        if extra_key not in peer_keys and rnet.chance(0.5):
            peer_keys.append(extra_key)
    if fam == "windows" or role == "domain-controller":
        if "dc" not in peer_keys:
            peer_keys.insert(0, "dc")
    for key in peer_keys:
        for _ in range(10):
            short = rnet.pick(PEER_SHORT.get(key, [key]))
            nm = name_for(short, upper=(fam == "windows"))
            if nm.lower() not in seen_names:
                break
        seen_names.add(nm.lower())
        pip = take(5) if rnet.chance(0.75) else str(ipaddress.ip_network(
            f"{'.'.join(ip.split('.')[:2])}.{(int(ip.split('.')[2]) + rnet.randint(1, 3)) % 255}.0/24").network_address + rnet.randint(5, 240))
        peers.append(Host(key, nm, pip, f"{nm.lower()}.{internal}"))
    if fam == "busybox":
        peers = []

    # DNS servers
    if cloud:
        dns = [str(net.network_address + 2)]
    elif fam == "busybox":
        dns = [rnet.pick(["1.1.1.1", "8.8.8.8", "9.9.9.9"]), rnet.pick(["1.0.0.1", "8.8.4.4", "149.112.112.112"])]
        if profile.get("device") == "ipcam":
            dns = [gateway]
    else:
        dcs = [h for h in peers if h.key == "dc"]
        if role == "domain-controller":
            dns = ["127.0.0.1"] + [h.ip for h in dcs[:1]]
        elif dcs and (fam == "windows" or rnet.chance(0.6)):
            dns = [h.ip for h in dcs[:1]] + ([take(5)] if rnet.chance(0.6) else [])
        else:
            dns = [gateway] if rnet.chance(0.5) else [take(2, 9), take(2, 9)]

    # -- dates -----------------------------------------------------------
    # The install and update history is decided first; every version string
    # below is then taken from dated tables so that nothing reports a release
    # published after the moment it could have been installed.
    rt = root.child("dates")
    rk = root.child("kernel")
    now_date = dt.datetime.fromtimestamp(now, tz=dt.timezone.utc).date()
    releases = sorted(profile.get("releases") or [], key=lambda x: _date(x["date"]))
    amodel = None
    abuilds: list = []
    if fam == "android":
        amodel = next(m for m in profile["models"] if (m["model"].replace(" ", "-") == hostname or hostname.endswith(m["model"].split("-")[-1][:4])))
        abuilds = android_builds(profile, amodel)
    ga_ts = series_start(profile, fam, releases, abuilds)
    lo = max((ga_ts or 0) + 2 * DAY, now - 900 * DAY)
    hi = now - 90 * DAY
    if lo > hi:
        hi = max(hi, min(lo + 30 * DAY, now - 10 * DAY))
        lo = min(lo, hi)
    install_ts = rt.randint(lo, hi)
    zone = Zone(tzname, tzoff)
    d = zone.local(install_ts)
    install_ts = int(d.replace(hour=rt.randint(9, 16), minute=rt.randint(0, 59), second=rt.randint(0, 59)).timestamp())
    # most machines are patched until recently; some were left alone months ago
    up_end = now - 2 * DAY
    if fam in ("linux", "windows") and rt.chance(0.15):
        up_end = max(install_ts + 40 * DAY, now - rt.randint(120, 420) * DAY)
    updates = []
    t = install_ts
    while True:
        t += rt.randint(9, 60) * DAY
        if t > up_end:
            break
        ld = zone.local(t)
        updates.append(int(ld.replace(hour=rt.randint(8, 19), minute=rt.randint(0, 59)).timestamp()))
    if not updates:
        updates = [install_ts + 3 * DAY]
    uptime = rt.randint(2, 95) * DAY + rt.randint(0, DAY)
    boot_ts = max(updates[-1] + 600, now - uptime) if rt.chance(0.7) else now - uptime
    boot_ts = min(boot_ts, now - 3600)
    last_up = updates[-1]

    def installed_at(ts: int) -> int:
        """First moment (install or an update) at which something published at ts could be installed."""
        later = [u for u in [install_ts] + updates if u >= ts]
        return min(later) if later else last_up

    # -- kernel and OS strings -------------------------------------------
    os_name = profile.get("name", profile.get("product", profile.get("product_name", fam)))
    rel = latest_dated(releases, last_up, lambda x: date_to_ts(_date(x["date"]))) or (releases[0] if releases else None)
    rel_ts = date_to_ts(_date(rel["date"])) if rel else (ga_ts or now - 700 * DAY)
    point = rel["point"] if rel and "point" in rel else str(profile.get("version_id", ""))
    codename = (rel or {}).get("codename", profile.get("codename", ""))
    kernel_release = kernel_build = kernel_line = ""
    machine = profile.get("machine", "x86_64")
    extra: dict[str, Any] = {}
    if fam == "linux":
        kp = profile["kernel"]
        table = kernel_table(profile, releases)
        # the running kernel is the newest one installed before the last boot
        kcut = max([u for u in updates if u <= boot_ts] + [install_ts])
        cands = [k for k in table if k["_ts"] + 2 * DAY <= kcut]
        kidx = table.index(cands[-1]) if cands else 0
        kent = table[kidx]

        def kfmt(ent: dict) -> tuple:
            f = {k: v for k, v in ent.items() if not k.startswith("_")}
            f["date"] = dt.datetime.fromtimestamp(ent["_ts"], tz=dt.timezone.utc)
            rel_s = kp["release"].format(**f)
            f.setdefault("n", 1 + stable_int(f"{profile['id']}/{rel_s}") % 120)
            return rel_s, kp["build"].format(**f), kp.get("builder", "builder@localhost").format(**f)
        kernel_release, kernel_build, builder = kfmt(kent)
        kernel_line = (f"Linux version {kernel_release} ({builder}) ({kp.get('gcc', 'gcc')}) {kernel_build}")
        extra["kernel_build_ts"] = kent["_ts"]
        if kidx > 0:
            extra["kernel_prev"] = [kfmt(table[kidx - 1])[0], table[kidx - 1]["_ts"]]
        extra["os_release"] = profile.get("os_release", "").format(point=point, codename=codename)
        extra["issue"] = profile.get("issue", "").format(point=point, codename=codename)
        extra["issue_net"] = profile.get("issue_net", "").format(point=point, codename=codename)
        for k in ("debian_version", "redhat_release", "alpine_release"):
            if k in profile:
                extra[k] = profile[k].format(point=point, codename=codename)
        os_pretty = re.search(r'PRETTY_NAME="([^"]+)"', extra["os_release"]).group(1)
        extra["os_update_ts"] = installed_at(rel_ts)
    elif fam == "busybox":
        now_d = now_date
        gens = [g for g in profile["generations"] if _date(g["from"]) <= now_d - dt.timedelta(days=30)]
        gen = rk.pick(gens or profile["generations"][:1])
        g_from = date_to_ts(_date(gen["from"]))
        g_to = min(date_to_ts(_date(gen["to"])), now - 30 * DAY)
        fw_ts = rk.randint(g_from, max(g_from + DAY, g_to))
        # components are only built into firmware after they were released
        bb, bb_ts = dated_choice(rk, gen["busybox"], fw_ts)
        kver, k_ts = dated_choice(rk, gen["kernel"], fw_ts)
        db_ts = date_to_ts(_date(gen["dropbear_date"])) if gen.get("dropbear_date") else 0
        fw_ts = min(max(fw_ts, bb_ts + 14 * DAY, k_ts + 14 * DAY, db_ts + 14 * DAY), now - 30 * DAY)
        fwd = dt.datetime.fromtimestamp(fw_ts, tz=dt.timezone.utc)
        bb_build = fwd - dt.timedelta(days=rk.randint(0, 3), seconds=rk.randint(0, 40000))
        extra.update(busybox=bb, busybox_build=bb_build.strftime("%Y-%m-%d %H:%M:%S UTC"),
                     firmware_ts=fw_ts, libc=gen["libc"], dropbear=gen["dropbear"], gcc=gen["gcc"],
                     model=next((m for m in profile.get("models", []) if m in hostname), rk.pick(profile.get("models", ["X"]))),
                     fw_version=f"V{rk.randint(1, 3)}.{rk.randint(0, 9)}.{rk.randint(0, 30)} Build {fwd:%y%m%d}",
                     flash_mb=rk.pick(profile.get("flash_mb", [16])), busybox_release_ts=bb_ts, kernel_release_ts=k_ts)
        kernel_release = kver
        kernel_build = f"#{rk.randint(1, 9)} {'SMP ' if rk.chance(0.5) else ''}{fwd:%a %b %d %H:%M:%S UTC %Y}"
        kernel_line = (f"Linux version {kver} (builder@buildhost) (gcc version {gen['gcc']} ({gen['libc'].split()[0]} toolchain)) "
                       f"{kernel_build}")
        install_ts = fw_ts + rk.randint(5, 200) * DAY
        install_ts = min(install_ts, now - 20 * DAY)
        updates = [install_ts]
        boot_ts = max(install_ts + DAY, now - rk.randint(3, 120) * DAY)
        os_pretty = f"BusyBox v{bb}"
        os_name = "BusyBox"
        point = bb
        extra["os_update_ts"] = install_ts
    elif fam == "windows":
        anchors = ubr_anchors(profile)
        t = last_up
        if profile.get("end_of_updates"):
            t = min(t, date_to_ts(_date(profile["end_of_updates"])) + DAY)
        if rk.chance(0.2):
            t -= 31 * DAY  # the last session installed the previous month's cumulative update
        pt = max(patch_tuesday_before(t), anchors[0][1])
        ubr = ubr_at(anchors, pt)
        extra.update(build=profile["build"], ubr=ubr, ubr_ts=pt, display_version=profile.get("display_version", ""),
                     product=profile["product"], edition_id=profile.get("edition_id", ""))
        os_pretty = profile["product"]
        point = f"10.0.{profile['build']}.{extra['ubr']}"
        machine = "AMD64"
        extra["os_update_ts"] = installed_at(pt)
    elif fam == "android":
        cands = [b for b in abuilds if b["patch_ts"] + 7 * DAY <= last_up]
        if cands:
            b = cands[-2] if len(cands) > 1 and rk.chance(0.25) else cands[-1]
        else:
            b = abuilds[0]
        os_ts = installed_at(b["patch_ts"] + 7 * DAY)
        bid, inc, patch_s = b["id"], b["inc"], b["patch"]
        kb = profile["kernel_base"][stable_int(amodel["model"]) % len(profile["kernel_base"])]
        kh = stable_int(f"{amodel['model']}/{bid}/{inc}")
        kernel_release = f"{kb}-{profile['kernel_tag']}-{9 + kh % 3}-g{(kh >> 4) & 0xFFFFFFFFFFFF:012x}"
        machine = "aarch64"
        point = profile["release"]
        os_pretty = f"Android {point} ({amodel['manufacturer']} {amodel['model']})"
        boot_ts = min(max(boot_ts, os_ts + 300), now - 3600)
        extra.update(android=amodel, build_id=bid, incremental=inc, patch=patch_s, sdk=profile["sdk"],
                     build_ts=b["build_ts"], patch_ts=b["patch_ts"], os_update_ts=os_ts,
                     fingerprint=f"{amodel['brand']}/{amodel['product']}/{amodel['device']}:{point}/{bid}/{inc}:user/release-keys",
                     serial=rk.chars(12 if amodel["brand"] == "google" else 11, "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ"))
    else:  # macos
        mrels = releases or sorted(profile["releases"], key=lambda x: _date(x["date"]))
        cands = [x for x in mrels if date_to_ts(_date(x["date"])) + DAY <= last_up]
        if cands:
            relm = cands[-2] if len(cands) > 1 and rk.chance(0.2) else cands[-1]
        else:
            relm = mrels[0]
        rel_ts = date_to_ts(_date(relm["date"]))
        os_ts = installed_at(rel_ts + DAY)
        history = []
        for u in [install_ts] + updates:
            if u > os_ts:
                break
            v = latest_dated([x for x in mrels if _date(x["date"]) <= _date(relm["date"])], u - DAY,
                             lambda x: date_to_ts(_date(x["date"])))
            if v and (not history or history[-1][1] != v["version"]):
                history.append([u, v["version"]])
        point = relm["version"]
        extra.update(macos_build=relm["build"], darwin=relm["darwin"], marketing=profile.get("marketing", ""),
                     os_update_ts=os_ts, os_history=history, macos_release_ts=rel_ts)
        kernel_release = relm["darwin"]
        machine = "arm64"
        os_pretty = f"macOS {profile.get('marketing', '')} {point}".replace("  ", " ")
        model = next((m for m in profile.get("models", []) if m[0].replace(" ", "-") in hostname), profile["models"][0])
        extra.update(model_name=model[0], model_id=model[1])

    # -- hardware --------------------------------------------------------
    rw = root.child("hw")
    if fam in ("linux", "windows"):
        vendor, cmodel, cfam, cmid, cstep, mhz, cache = rw.pick(data.CPU_MODELS["x86_64"])
        cores = rw.pick([2, 2, 4, 4, 4, 8, 8, 16]) if fam == "linux" else rw.pick([2, 4, 4, 8])
        mem_gb = rw.pick([2, 4, 4, 8, 8, 16, 16, 32, 64])
        if role in ("database-server", "ci-server"):
            mem_gb = max(mem_gb, 8)
        if not profile.get("server", True) and fam == "windows":
            cmodel = rw.pick(data.DESKTOP_CPUS)
            mem_gb = rw.pick([8, 16, 16, 32])
        disk_gb = rw.pick([20, 32, 40, 50, 64, 80, 100, 128, 200, 256]) if fam == "linux" else rw.pick([80, 127, 200, 256, 512])
        if role in ("file-server", "database-server"):
            disk_gb = max(disk_gb, 100)
    elif fam == "busybox":
        vendor, cmodel, cfam, cmid, cstep, mhz, cache = ("", profile.get("cpu", "MIPS 1004Kc V2.15"), 0, 0, 0, 880.0, 32)
        cores = rw.pick([1, 2, 4])
        mem_gb = 0
        disk_gb = 0
    elif fam == "android":
        vendor, cmodel, cfam, cmid, cstep, mhz, cache = ("", "Google Tensor" if extra["android"]["brand"] == "google" else "Exynos", 0, 0, 0, 0.0, 0)
        cores, mem_gb, disk_gb = 8, rw.pick([6, 8, 8, 12]), rw.pick([128, 128, 256])
    else:
        vendor, cmodel, cfam, cmid, cstep, mhz, cache = ("Apple", rw.pick(["Apple M2", "Apple M3", "Apple M3 Pro", "Apple M2 Pro", "Apple M4"]), 0, 0, 0, 0.0, 0)
        cores = rw.pick([8, 10, 11, 12])
        mem_gb = rw.pick([8, 16, 16, 18, 24, 36])
        disk_gb = rw.pick([256, 512, 512, 1000])
    mem_kb = int(mem_gb * 1024 * 1024 * rw.uniform(0.955, 0.985)) if mem_gb else rw.pick(profile.get("mem_mb", [128])) * 1024 - rw.randint(9000, 30000)
    used_pct = rw.randint(14, 71)
    swap_mb = rw.pick([0, 512, 1024, 2048, 4096]) if fam == "linux" else 0

    # disks and NICs by platform
    if virt == "aws":
        root_dev, nic = "/dev/nvme0n1p1", "ens5"
        product = rw.pick(["t3.medium", "t3.large", "m5.large", "m6i.large", "c5.xlarge", "t3a.medium"])
        mac = "0" + rw.pick("26ae") + ":" + ":".join(rw.hexstr(2) for _ in range(5))
    elif virt == "vmware":
        root_dev, nic, product = "/dev/sda", "ens160" if rw.chance(0.6) else "ens192", "VMware Virtual Platform"
        mac = "00:50:56:" + ":".join([rw.pick(["8a", "9b", "a1", "b4", "bb"]), rw.hexstr(2), rw.hexstr(2)])
    elif virt == "kvm":
        root_dev, nic, product = rw.pick([("/dev/sda", "ens18", "Standard PC (i440FX + PIIX, 1996)"),
                                          ("/dev/vda", "enp1s0", "Standard PC (Q35 + ICH9, 2009)")])
        mac = rw.pick(["52:54:00", "bc:24:11"]) + ":" + ":".join(rw.hexstr(2) for _ in range(3))
    elif virt == "hyperv":
        root_dev, nic, product = "/dev/sda", "eth0", "Virtual Machine"
        mac = "00:15:5d:" + ":".join(rw.hexstr(2) for _ in range(3))
    else:
        root_dev, nic = rw.pick([("/dev/sda", "eno1"), ("/dev/nvme0n1", "eno1np0")])
        product = rw.pick(["PowerEdge R640", "PowerEdge R650", "ProLiant DL360 Gen10", "ThinkSystem SR630"])
        mac = rw.pick(["b0:83:fe", "54:bf:64", "f4:02:70", "94:40:c9"]) + ":" + ":".join(rw.hexstr(2) for _ in range(3))
    if fam == "busybox":
        nic = "eth0" if profile.get("device") == "ipcam" else "br-lan"
        mac = rw.pick(["c0:06:c3", "50:c7:bf", "e4:c3:2a", "28:87:ba", "9c:8e:cd", "bc:ad:28"]) + ":" + ":".join(rw.hexstr(2) for _ in range(3))
        product = extra.get("model", "")
        root_dev = "/dev/mtdblock3"
    if fam == "windows" and virt == "bare":
        product = rw.pick(["OptiPlex 7090", "Latitude 5430", "ThinkPad T14 Gen 3", "EliteBook 840 G9", "Surface Laptop 5"])
    if fam == "macos":
        product = extra.get("model_id", "")
        nic = "en0"
        mac = rw.pick(["3c:22:fb", "a4:83:e7", "f0:18:98", "14:7d:da"]) + ":" + ":".join(rw.hexstr(2) for _ in range(3))
    root_fs = {"rhel": "xfs", "alpine": "ext4", "debian": "ext4"}.get(flav, "ext4")
    if fam == "linux":
        if flav == "rhel":
            root_dev_mapped = "/dev/mapper/rl-root"
        elif profile.get("distro") == "ubuntu" and not cloud and rw.chance(0.7):
            root_dev_mapped = "/dev/mapper/ubuntu--vg-ubuntu--lv"
        elif flav == "alpine":
            root_dev_mapped = root_dev + ("p3" if "nvme" in root_dev else "3")
        else:
            root_dev_mapped = root_dev if root_dev.endswith("p1") else root_dev + ("p1" if "nvme" in root_dev else "1")
        root_dev = root_dev_mapped
    root_uuid = rw.uuid4()
    boot_uuid = rw.uuid4()

    # -- users -----------------------------------------------------------
    ru = root.child("users")
    users: list = []
    groups: list = []
    scheme_hash = profile.get("hash", "sha512")
    stack = choose_stack(role, profile, root.child("stack"))
    uname_style = world.uname_style
    last_change_base = (install_ts // DAY)
    if fam == "linux":
        for line in profile.get("system_users", []):
            n, uid, gid, gecos, home, shell = line.split(":", 5)
            users.append(User(n, int(uid), int(gid), gecos, home, shell, "system", created=install_ts,
                              pw_hash="*" if flav != "alpine" else "!", last_change_days=last_change_base))
        users.insert(0, User("root", 0, 0, "root", "/root", "/bin/ash" if flav == "alpine" else "/bin/bash", "system",
                             created=install_ts, pw_hash=fake_hash(ru, scheme_hash) if ru.chance(0.6) else ("!" if flav != "rhel" else fake_hash(ru, scheme_hash)),
                             last_change_days=last_change_base))
        for line in profile.get("system_groups", []):
            parts = line.split(":")
            groups.append(Group(parts[0], int(parts[1]), parts[2].split(",") if len(parts) > 2 and parts[2] else []))
        groups.insert(0, Group("root", 0, []))
        # package service accounts
        next_sys = int(profile.get("first_system_uid", 110))
        used_uids = {u.uid for u in users}
        used_gids = {g.gid for g in groups}
        for sname in service_accounts(role, stack):
            spec = SERVICE_USERS[sname]
            fixed = spec.get("fixed", {}).get(flav)
            if fixed is not None and fixed not in used_uids:
                uid = fixed
            else:
                uid = next_sys
                step = -1 if flav == "rhel" else 1
                while uid in used_uids or uid in used_gids:
                    uid += step
                next_sys = uid + step
            used_uids.add(uid)
            gid = uid
            while gid in used_gids:
                gid += 1
            used_gids.add(gid)
            created = rt.choice(updates[:3]) if updates else install_ts
            users.append(User(sname, uid, gid, spec["gecos"].get(flav, ""), spec["home"].get(flav, "/nonexistent"),
                              spec["shell"].get(flav, "/usr/sbin/nologin"), "service", created=created,
                              pw_hash="!" if flav != "rhel" else "!!", last_change_days=created // DAY))
            groups.append(Group(sname, gid, []))
        # docker group
        if stack.get("docker"):
            gid = 999 if 999 not in used_gids else max(g.gid for g in groups if g.gid < 1000) + 1
            while gid in used_gids:
                gid -= 1
            used_gids.add(gid)
            groups.append(Group("docker", gid, []))
        # humans
        n_hum = ru.randint(*sz["humans"])
        base_uid = 1000
        names_used: set = set()
        humans_spec = []
        if cloud and profile.get("cloud_user"):
            humans_spec.append(("cloud", profile["cloud_user"], "", "", ""))
        for e in staff_pick[:n_hum]:
            humans_spec.append(("human", e.username, e.first, e.last, e.title))
        uid = base_uid
        for i, (kind, fixed_name, fn, ln, title) in enumerate(humans_spec):
            name = fixed_name or make_username(fn, ln, uname_style)
            while name in names_used or any(u.name == name for u in users):
                name = name + str(ru.randint(2, 9))
            names_used.add(name)
            created = install_ts + (0 if i == 0 else ru.randint(1, max(2, (now - install_ts) // DAY - 20)) * DAY)
            sh = "/bin/ash" if flav == "alpine" else "/bin/bash"
            gecos = f"{fn} {ln}" if fn else ("Ubuntu" if fixed_name == "ubuntu" else "")
            if flav == "debian" and fn:
                gecos = f"{fn} {ln},,,"
            grp = [profile.get("sudo_group", "sudo")] if i <= 1 else []
            if i == 0:
                grp = list(profile.get("admin_groups", [])) or grp
            if stack.get("docker") and (kind == "cloud" or ru.chance(0.7)):
                grp.append("docker")
            u = User(name, uid, uid, gecos, f"/home/{name}", sh, kind, grp, fn, ln, title, created,
                     fake_hash(ru, scheme_hash), created // DAY + ru.randint(0, 200),
                     email=f"{make_username(fn, ln, 'first.last')}@{domain}" if fn else "")
            users.append(u)
            groups.append(Group(name, uid, []))
            uid += 1
        # group memberships
        for u in users:
            for gname in u.groups:
                g = next((g for g in groups if g.name == gname), None)
                if g is not None and u.name not in g.members:
                    g.members.append(u.name)
    elif fam == "busybox":
        users = [User("root", 0, 0, "root", "/root", "/bin/sh", "system", created=install_ts, pw_hash=fake_hash(ru, "md5")),
                 User("daemon", 1, 1, "daemon", "/usr/sbin", "/bin/false", "system", created=install_ts),
                 User("ftp", 55, 55, "ftp", "/home/ftp", "/bin/false", "system", created=install_ts),
                 User("network", 101, 101, "network", "/var", "/bin/false", "system", created=install_ts),
                 User("nobody", 65534, 65534, "nobody", "/var", "/bin/false", "system", created=install_ts)]
        if profile.get("device") == "ipcam":
            users.insert(1, User("admin", 1000, 1000, "admin", "/home/admin", "/bin/sh", "human", created=install_ts,
                                 pw_hash=fake_hash(ru, "md5"), first="", last=""))
        groups = [Group("root", 0), Group("daemon", 1), Group("ftp", 55), Group("network", 101), Group("nogroup", 65534)]
        if profile.get("device") == "ipcam":
            groups.append(Group("admin", 1000))
    else:
        # Windows and macOS: humans only; system principals are rendered by the family
        n_hum = ru.randint(*sz["humans"]) if (fam == "windows" and profile.get("server")) else (1 if fam == "android" else ru.randint(1, 2))
        base_uid = 501 if fam == "macos" else 1001
        people = [(e.first, e.last, e.title, e.username) for e in staff_pick[:n_hum]]
        for _unused in []:
            people.append((ru.pick(data.FIRST_NAMES), ru.pick(data.LAST_NAMES),
                           ru.pick(data.JOB_TITLES[ru.pick(["admin", "dev", "staff"])])))
        names_used = set()
        for i, (fn, ln, title, emp_un) in enumerate(people):
            if fam == "macos":
                name = _slug(fn + ln)
            else:
                name = emp_un
            while name in names_used:
                name += str(ru.randint(2, 9))
            names_used.add(name)
            created = install_ts + (ru.randint(0, 3) * 3600 if i == 0 else ru.randint(1, max(2, (now - install_ts) // DAY - 20)) * DAY)
            home = f"/Users/{name}"
            users.append(User(name, base_uid + i, 20 if fam == "macos" else 513, f"{fn} {ln}", home,
                              "/bin/zsh" if fam == "macos" else "", "human", ["admin"] if i == 0 else [], fn, ln, title,
                              created, "*", email=f"{make_username(fn, ln, 'first.last')}@{domain}"))
        if fam == "macos":
            groups = [Group("wheel", 0, ["root"]), Group("staff", 20, ["root"]), Group("admin", 80, ["root", users[0].name])]

    # -- SSH -------------------------------------------------------------
    rs = root.child("ssh")
    ssh_version = ssh_banner = openssl = ""
    if fam == "linux":
        o = profile["openssh"]
        if o.get("n_dates"):
            # package revision current at the last update
            row = latest_dated(o["n_dates"], last_up, lambda x: when_ts(x[1])) or o["n_dates"][0]
            n = row[0]
        else:
            n_lo, n_hi = o.get("n", [0, 0])
            n = rs.randint(n_lo, n_hi)
        ssh_version = o["version"].format(n=n)
        openssl = o.get("openssl", "")
        if isinstance(openssl, list):
            row = latest_dated(openssl, last_up, lambda x: when_ts(x[1])) or openssl[0]
            openssl = row[0]
        ssh_banner = "SSH-2.0-" + ssh_version.replace(" ", " ", 1)
    elif fam == "busybox":
        ssh_version = f"Dropbear SSH multi-purpose v{extra['dropbear']}"
        ssh_banner = f"SSH-2.0-dropbear_{extra['dropbear']}"
    elif fam == "macos":
        ssh_version = rs.pick(["OpenSSH_9.7p1", "OpenSSH_9.8p1"]) + ", LibreSSL 3.3.6"
        ssh_banner = "SSH-2.0-" + ssh_version.split(",")[0]
    elif fam == "android":
        ssh_version, ssh_banner = "", ""
    else:
        ssh_version = "OpenSSH_for_Windows_9.5p1, LibreSSL 3.8.2" if profile.get("build", 0) >= 20348 else "OpenSSH_for_Windows_8.1p1, LibreSSL 3.0.2"
        ssh_banner = "SSH-2.0-" + ssh_version.split(",")[0]

    extra["site"] = site
    extra["naming_scheme"] = scheme
    extra["uname_style"] = uname_style
    extra["passwords"] = list(world.passwords)
    extra["release_ts"] = rel_ts

    return Persona(
        seed=str(seed), profile_id=profile["id"], family=fam, flavour=flav, role=role,
        role_description=ROLES[role]["description"], os_name=os_name, os_pretty=os_pretty,
        os_version=str(profile.get("version_id", point)), point=point, codename=codename or "",
        kernel_release=kernel_release, kernel_build=kernel_build, kernel_version_line=kernel_line,
        machine=machine, org=org, org_short=org_short, domain=domain, internal_domain=internal,
        hostname=hostname, fqdn=fqdn, region=region, timezone=tzname, tz_fallback=tzoff, locale=locale,
        cloud=cloud, virt=virt, product_name=product, nic=nic, mac=mac.lower(), ip=ip, prefix=prefix,
        gateway=gateway, dns=dns, peers=peers, install_ts=install_ts, now=now, boot_ts=boot_ts,
        updates=updates, cpu_vendor=vendor, cpu_model=cmodel, cpu_family=cfam, cpu_model_id=cmid,
        cpu_stepping=cstep, cpu_mhz=mhz, cpu_cache_kb=cache, cores=cores, mem_kb=mem_kb, disk_gb=disk_gb,
        disk_used_pct=used_pct, root_dev=root_dev, root_fs=root_fs, root_uuid=root_uuid, boot_uuid=boot_uuid,
        swap_mb=swap_mb, users=users, groups=groups, stack=stack, ssh_version=ssh_version,
        ssh_banner=ssh_banner, openssl=openssl, extra=extra, size=size, world=world,
    )


def _password_set(rng: Rng, org_word: str, org_short: str) -> list:
    """Weak but plausible human-chosen passwords for lures and the Cowrie userdb."""
    out = []
    year = rng.pick(["2023", "2024", "2025", "23", "24", "25"])
    forms = [
        lambda: f"{rng.pick(data.PASSWORD_WORDS)}{rng.randint(1, 99)}{rng.pick(['!', '#', '@', '$', ''])}",
        lambda: f"{org_word}{year}{rng.pick(['!', '#', '@', ''])}",
        lambda: f"{rng.pick(data.PASSWORD_WORDS)}{year}{rng.pick(['!', '#', '@'])}",
        lambda: f"{org_short.upper()}{rng.pick(['admin', 'Admin', 'svc', 'Backup'])}{rng.randint(10, 999)}",
        lambda: f"{rng.pick(['Welcome', 'Passw0rd', 'Changeme', 'Letmein'])}{rng.randint(1, 9)}{rng.pick(['!', '@', ''])}",
    ]
    for _ in range(8):
        out.append(rng.pick(forms)())
    seen = []
    for p in out:
        if p not in seen:
            seen.append(p)
    return seen
