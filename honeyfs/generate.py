"""The generation pipeline: persona, rendering, documents, content sources, export."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from honeyfs import exporters
from honeyfs.docs import fill_docs
from honeyfs.llm import Backend, OfflineBackend
from honeyfs.lures import Canaries, LureBook
from honeyfs.org import build_org
from honeyfs.persona import SIZES, build_persona
from honeyfs.profiles import get_profile
from honeyfs.render.common import Ctx
from honeyfs.rng import Rng
from honeyfs.safety import ensure_outside
from honeyfs.sources import db as dbsrc
from honeyfs.sources import gitrepo, intranet, mail as mailsrc, org_hosts
from honeyfs.sources.share import ShareBuilder
from honeyfs.timeline import DAY, Clock
from honeyfs.tree import Tree

ALL_SOURCES = ("share", "db", "mail", "intranet", "git")


@dataclass
class Result:
    persona: object
    tree: Tree
    lures: LureBook
    doc_stats: object
    outputs: dict = field(default_factory=dict)


def build_host(profile_id: str, role: str, seed, now: Optional[int] = None, size: str = "medium",
               backend: Optional[Backend] = None, canaries: Optional[Canaries] = None, depth: int = 3,
               profiles_dir: Optional[str] = None, llm_concurrency: int = 2, llm_max_tokens: int = 400,
               log: Callable[[str], None] = lambda s: None) -> Result:
    profile = get_profile(profile_id, profiles_dir)
    p = build_persona(profile, role, seed, now, size)
    if profile.get("cowrie_arch"):
        p.extra["cowrie_arch"] = profile["cowrie_arch"]
    windows = p.family == "windows"
    tree = Tree(windows=windows, case_insensitive=windows)
    clock = Clock(Rng(seed, "clock"), p.zone, p.install_ts, p.now, p.boot_ts, p.updates)
    book = LureBook(Rng(seed, "lures"), canaries or Canaries())
    ctx = Ctx(p, tree, Rng(seed, "render"), clock, book, depth=depth)
    from honeyfs.render import android, busybox, linux, macos, windows as win
    {"linux": linux.render, "busybox": busybox.render, "windows": win.render, "macos": macos.render,
     "android": android.render}[p.family](ctx, profile)
    host_sources(ctx)
    backend = backend or OfflineBackend()
    specs = [s for s, _ in ctx.docs]
    stats = fill_docs(specs, p, backend, Rng(seed, "docs"), concurrency=llm_concurrency, max_tokens=llm_max_tokens, log=log)
    for spec, meta in ctx.docs:
        tree.add_file(spec.path, spec.text, mode=meta["mode"], own=meta["own"], mtime=spec.mtime, category="doc")
    for e in tree.entries.values():
        if e.mtime > p.now and not e.path.startswith(("/proc", "/sys")):
            e.mtime = p.now - 600 - (e.mtime % 3600)
    exporters.finalise_dir_mtimes(tree, p.now)
    return Result(p, tree, book, stats)


def host_sources(ctx: Ctx) -> None:
    """Organisation content that belongs on this host because of its role."""
    p = ctx.p
    if p.family != "linux":
        return
    hosts = org_hosts(p.world, p.peers)
    r = ctx.rng.child("host-sources")
    if p.role == "file-server" and p.extra.get("share_base"):
        def own(e, dept):
            u = p.user(e.username)
            grp = p.admin().name
            return (u.uid, u.gid, u.name, u.name) if u else (p.admin().uid, p.admin().gid, p.admin().name, grp)
        ShareBuilder(ctx.tree, p.extra["share_base"], p.world, r.child("share"), ctx.lures, hosts, own, ctx.size,
                     start=p.install_ts).build(["Finance", "HR", "IT", "Projects", "Public", "Scans"])
    if p.role == "mail-server":
        vm = p.user("vmail")
        own = (lambda e: (vm.uid, vm.gid, "vmail", "vmail")) if vm else (lambda e: (0, 8, "root", "mail"))
        msgs = mailsrc.threads(p.world, r.child("mail"), {"small": 10, "medium": 30, "large": 90}[p.size])
        mailsrc.write_maildir(ctx.tree, f"/var/vmail/{p.domain}", msgs, p.world, own, p.hostname, r.child("md"))
    if p.role == "database-server":
        ds = dbsrc.dataset(p.world, r.child("db"), ctx.lures, p.size)
        dialect = "postgres" if p.stack.get("db") == "postgresql" else "mysql"
        ctx.file(f"/var/backups/db/{p.extra.get('databases', ['app'])[0]}-schema-and-data.sql", dbsrc.sql_dump(ds, dialect, p.world), 0o640,
                 mtime=ctx.clock.rotation(1, 2, 20), category="doc")


def build_content(seed, out: Path, sources: list, now: Optional[int] = None, size: str = "medium",
                  canaries: Optional[Canaries] = None, persona=None, book: Optional[LureBook] = None) -> dict:
    """Organisation-level content for existing honeypots, written below out/content."""
    org = persona.world if persona is not None else build_org(seed, int(now or 0) or _now(), size)
    book = book or LureBook(Rng(seed, "content-lures"), canaries or Canaries())
    hosts = org_hosts(org, persona.peers if persona is not None else None)
    base = Path(out) / "content"
    base.mkdir(parents=True, exist_ok=True)
    r = Rng(seed, "content")
    szc = SIZES[size]
    results: dict = {}

    def own_emp(e, dept=None):
        return (1000 + e.id, 1000 + e.id, e.username, (dept or e.dept).lower())

    share_docs = []
    if "share" in sources:
        t = Tree()
        sb = ShareBuilder(t, "/", org, r.child("share"), book, hosts, own_emp, szc)
        n = sb.build(["Finance", "HR", "IT", "Projects", "Sales", "Public", "Scans"])
        exporters.finalise_dir_mtimes(t, org.now)
        exporters.export_dir(t, base / "share", base / "share.meta.json", extra_meta={"now": org.now})
        share_docs = [(e.path, e.name.rsplit(".", 1)[0], e.owner, e.mtime) for e in t if e.kind == "file"]
        results["share"] = {"files": n, "path": str(base / "share")}
    if "db" in sources:
        ds = dbsrc.dataset(org, r.child("db"), book, size)
        d = base / "db"
        for sub in ("mysql", "postgres", "mssql", "sqlite", "mongo", "redis"):
            (d / sub).mkdir(parents=True, exist_ok=True)
        (d / "mysql" / "01-schema-and-data.sql").write_text(dbsrc.sql_dump(ds, "mysql", org), encoding="utf-8", newline="\n")
        (d / "postgres" / "01-schema-and-data.sql").write_text(dbsrc.sql_dump(ds, "postgres", org), encoding="utf-8", newline="\n")
        (d / "mssql" / "init.sql").write_text(dbsrc.sql_dump(ds, "mssql", org), encoding="utf-8", newline="\n")
        for dbn in ds:
            (d / "sqlite" / f"{dbn}.db").write_bytes(dbsrc.sqlite_bytes(ds, dbn))
        for rel, text in dbsrc.mongo_export(ds, org).items():
            fp = d / "mongo" / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(text, encoding="utf-8", newline="\n")
        (d / "redis" / "seed.redis").write_text(dbsrc.redis_commands(ds, org, r.child("redis")), encoding="utf-8", newline="\n")
        _stamp_dumps(d, org.now, r.child("db-times"))
        results["db"] = {"databases": list(ds), "rows": sum(len(rows) for tables in ds.values() for _, _, rows in tables), "path": str(d)}
    if "mail" in sources:
        t = Tree()
        msgs = mailsrc.threads(org, r.child("mail"), {"small": 15, "medium": 40, "large": 150}[size])
        n = mailsrc.write_maildir(t, "/Maildir", msgs, org, own_emp, f"mail.{org.internal_domain}", r.child("md"))
        mb = Tree()
        mailsrc.write_mbox(mb, "/mbox", msgs, org, own_emp)
        for e in mb:
            if e.kind == "file":
                t.add_file(e.path, e.data, mode=e.mode, own=(e.uid, e.gid, e.owner, e.group), mtime=e.mtime, category="doc")
        exporters.finalise_dir_mtimes(t, org.now)
        exporters.export_dir(t, base / "mail", base / "mail.meta.json", extra_meta={"now": org.now})
        exporters.export_tar(t, base / "mail.tar.gz", root_name="mail")  # Maildir names contain ':' which Windows cannot store
        results["mail"] = {"messages": n, "path": str(base / "mail")}
    if "intranet" in sources:
        t = Tree()
        n = intranet.build(t, "/", org, r.child("intranet"), lambda e: own_emp(e), share_docs)
        exporters.finalise_dir_mtimes(t, org.now)
        exporters.export_dir(t, base / "intranet", base / "intranet.meta.json", extra_meta={"now": org.now})
        results["intranet"] = {"pages": n, "path": str(base / "intranet")}
    if "git" in sources:
        t = Tree()
        for pr in org.projects[: max(1, szc["projects"])]:
            gitrepo.build(t, f"/{pr.name.lower()}", org, r.child(f"git-{pr.code}"), book, pr, lambda e: own_emp(e), hosts)
        exporters.finalise_dir_mtimes(t, org.now)
        exporters.export_dir(t, base / "git", base / "git.meta.json", extra_meta={"now": org.now})
        results["git"] = {"repos": len(org.projects[: max(1, szc["projects"])]), "path": str(base / "git")}
    # the content folder itself: when its newest source folder was created, not today
    stamps = [os.stat(base / n).st_mtime for n in ALL_SOURCES if (base / n).is_dir()]
    if stamps:
        ts = int(max(stamps))
        os.utime(base, (ts, ts))
    (Path(out) / "org.json").write_text(json.dumps(org.to_json(), indent=1, default=str), encoding="utf-8")
    results["lures"] = book.records
    return results


def _stamp_dumps(root: Path, now: int, r: Rng) -> None:
    """Database exports carry the time of a nightly dump in the world's timeline and folders the time
    of the dump that created them, so nothing shows the generation date or 1970."""
    when = (now - r.randint(1, 6) * DAY) // DAY * DAY + r.randint(1, 4) * 3600 + r.randint(0, 3599)
    for dirpath, dirnames, filenames in sorted(os.walk(root), key=lambda x: -len(x[0])):
        dp = Path(dirpath)
        for n in sorted(filenames):
            ts = when + r.randint(5, 900)
            os.utime(dp / n, (ts, ts))
        times = [int(os.stat(dp / n).st_mtime) for n in filenames + dirnames]
        ts = min(times) if times else when
        os.utime(dp, (ts, ts))


def _now() -> int:
    import time
    return (int(time.time()) // 3600) * 3600


def write_outputs(res: Result, out: Path, exports: list, cowrie_prefix: Optional[str] = None,
                  cowrie_base: Optional[str] = None, stub_mode: str = "header", cache_dir: Optional[Path] = None) -> dict:
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    if cache_dir:
        ensure_outside(cache_dir, out)
    p = res.persona
    outputs: dict = {}
    meta = {"hostname": p.hostname, "profile": p.profile_id, "role": p.role, "seed": p.seed, "now": p.now}
    if "dir" in exports:
        exporters.export_dir(res.tree, out / "tree", out / "tree.meta.json", stub_mode, meta)
        outputs["dir"] = str(out / "tree")
    if "tar" in exports:
        om: list = []
        exporters.export_tar(res.tree, out / f"{p.hostname}.tar.gz", omitted=om)
        outputs["tar"] = str(out / f"{p.hostname}.tar.gz")
        outputs["tar_omitted_large_stubs"] = om
    if "zip" in exports:
        om2: list = []
        exporters.export_zip(res.tree, out / f"{p.hostname}.zip", omitted=om2)
        outputs["zip_omitted_large_stubs"] = om2
        outputs["zip"] = str(out / f"{p.hostname}.zip")
    if "cowrie" in exports:
        if p.family not in ("linux", "busybox"):
            raise ValueError("the cowrie exporter needs a Linux or BusyBox profile")
        from honeyfs.exporters import cowrie
        info = cowrie.export(p, res.tree, out / "cowrie", cowrie_prefix, Path(cowrie_base) if cowrie_base else None)
        outputs["cowrie"] = str(out / "cowrie")
        outputs["cowrie_info"] = info
    pj = p.to_json()
    (out / "persona.json").write_text(json.dumps(pj, indent=1, default=str), encoding="utf-8")
    manifest = {"hostname": p.hostname, "fqdn": p.fqdn, "profile": p.profile_id, "role": p.role, "seed": p.seed,
                "generated_for": p.now, "lures": res.lures.records,
                "userdb_passwords": p.extra.get("passwords", [])[:3],
                "documents": {"llm": res.doc_stats.llm_ok, "offline": res.doc_stats.offline,
                              "llm_rejected": res.doc_stats.llm_rejected, "llm_failed": res.doc_stats.llm_failed,
                              "llm_budget_exhausted": res.doc_stats.llm_budget, "replies_rejected": res.doc_stats.replies_rejected}}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    outputs["manifest"] = str(out / "manifest.json")
    return outputs
