"""Command line interface."""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

from honeyfs import __version__


def _now(value):
    if value is None:
        return None
    if str(value).isdigit():
        return int(value)
    d = dt.datetime.fromisoformat(str(value))
    if d.tzinfo is None:
        d = d.replace(tzinfo=dt.timezone.utc)
    return int(d.timestamp())


def cmd_profiles(args) -> int:
    from honeyfs.profiles import all_profiles
    for pid, prof in sorted(all_profiles(args.profiles_dir).items()):
        print(f"{pid:<22} {prof['family']:<8} {prof.get('description', '')}")
        print(f"{'':<22} roles: {', '.join(prof.get('roles', []))}")
    return 0


def cmd_roles(args) -> int:
    from honeyfs.roles import ROLES
    for rid, r in ROLES.items():
        print(f"{rid:<20} {r['description']}")
    return 0


def cmd_generate(args) -> int:
    from honeyfs.generate import ALL_SOURCES, build_content, build_host, write_outputs
    from honeyfs.llm import default_cache_dir, make_backend
    from honeyfs.lures import Canaries
    out = Path(args.out)
    cache = None if args.no_cache else Path(args.cache_dir) if args.cache_dir else default_cache_dir()
    backend = make_backend(args.llm, args.model, args.base_url, cache, args.llm_max_calls, args.llm_timeout, args.llm_retries)
    canaries = Canaries.load(args.canaries)
    exports = [e.strip() for e in args.export.split(",") if e.strip()]
    res = build_host(args.os, args.role, args.seed, _now(args.now), args.size, backend, canaries, args.depth,
                     args.profiles_dir, args.llm_concurrency, args.llm_max_tokens,
                     log=(lambda s: print("honeyfs:", s, file=sys.stderr)) if args.verbose else (lambda s: None))
    outputs = write_outputs(res, out, exports, args.cowrie_prefix, args.cowrie_base, args.stub_mode, cache)
    if args.sources:
        srcs = list(ALL_SOURCES) if args.sources == "all" else [s.strip() for s in args.sources.split(",")]
        outputs["content"] = build_content(args.seed, out, srcs, res.persona.now, args.size, canaries, res.persona, res.lures)
        m = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
        m["lures"] = res.lures.records
        (out / "manifest.json").write_text(json.dumps(m, indent=1), encoding="utf-8")
    p = res.persona
    print(f"honeyfs: {p.hostname} ({p.os_pretty}, {p.role}) seed {p.seed}: {len(res.tree.entries)} entries, "
          f"{len(res.lures.records)} lures, documents {res.doc_stats.llm_ok} from the model and {res.doc_stats.offline} offline")
    if backend.enabled:
        print(model_summary(backend, res.doc_stats))
    for k, v in outputs.items():
        if k not in ("cowrie_info", "content"):
            print(f"  {k}: {v}")
    return 0


def model_summary(backend, st) -> str:
    """Model use: rejected replies, back end errors and an exhausted call budget, each reported on its own."""
    line = (f"honeyfs: model calls {backend.calls}, cache hits {backend.cache_hits}, rejected replies {st.replies_rejected}"
            f" ({st.llm_rejected} documents with no usable reply), back end errors {st.llm_failed}")
    if st.budget_exhausted:
        line += f"; call budget of {backend.max_calls} used up, {st.llm_budget} documents written offline"
    return line


def cmd_content(args) -> int:
    from honeyfs.generate import ALL_SOURCES, build_content
    from honeyfs.lures import Canaries
    srcs = list(ALL_SOURCES) if args.sources == "all" else [s.strip() for s in args.sources.split(",")]
    res = build_content(args.seed, Path(args.out), srcs, _now(args.now), args.size, Canaries.load(args.canaries))
    lures = res.pop("lures")
    (Path(args.out) / "manifest.json").write_text(json.dumps({"seed": str(args.seed), "lures": lures, "sources": res}, indent=1, default=str), encoding="utf-8")
    for k, v in res.items():
        print(f"  {k}: {v}")
    return 0


def cmd_validate(args) -> int:
    from honeyfs.validate import validate
    rep = validate(Path(args.path), Path(args.compare) if args.compare else None)
    if args.json:
        print(json.dumps(rep.to_json(), indent=1))
    else:
        for e in rep.errors:
            print("ERROR  ", e)
        for w in rep.warnings:
            print("warning", w)
        print(f"{'OK' if rep.ok else 'FAILED'}: {rep.stats.get('entries', 0)} entries, {len(rep.errors)} errors, {len(rep.warnings)} warnings")
    return 0 if rep.ok else 1


def cmd_cfg_merge(args) -> int:
    from honeyfs.exporters.cowrie import merge_cfg
    changed = merge_cfg(Path(args.snippet).read_text(encoding="utf-8"), Path(args.cfg))
    print(f"honeyfs: set {len(changed)} keys in {args.cfg} (backup in {args.cfg}.bak)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="honeyfs", description="Build realistic, consistent fake filesystems and content for honeypots.")
    ap.add_argument("--version", action="version", version=f"honeyfs {__version__}")
    ap.add_argument("--profiles-dir", help="extra directory of profile YAML files")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("profiles", help="list OS profiles").set_defaults(fn=cmd_profiles)
    sub.add_parser("roles", help="list roles").set_defaults(fn=cmd_roles)
    g = sub.add_parser("generate", help="generate a host filesystem")
    g.add_argument("--os", required=True, help="profile id, see 'honeyfs profiles'")
    g.add_argument("--role", required=True)
    g.add_argument("--seed", required=True)
    g.add_argument("--out", required=True)
    g.add_argument("--export", default="dir", help="comma list of dir, tar, cowrie, zip")
    g.add_argument("--size", default="medium", choices=["small", "medium", "large"])
    g.add_argument("--depth", type=int, default=3)
    g.add_argument("--now", help="reference time (ISO date or epoch); default: the current hour")
    g.add_argument("--sources", help="also write organisation content: comma list of share, db, mail, intranet, git, or all")
    g.add_argument("--llm", default="offline", choices=["offline", "ollama", "openai", "vllm", "anthropic"])
    g.add_argument("--model")
    g.add_argument("--base-url")
    g.add_argument("--llm-max-calls", type=int, default=40)
    g.add_argument("--llm-max-tokens", type=int, default=400)
    g.add_argument("--llm-concurrency", type=int, default=2)
    g.add_argument("--llm-timeout", type=float, default=120.0)
    g.add_argument("--llm-retries", type=int, default=2)
    g.add_argument("--cache-dir")
    g.add_argument("--no-cache", action="store_true")
    g.add_argument("--canaries", help="YAML or JSON file of operator canary values")
    g.add_argument("--cowrie-prefix", help="path where the cowrie export will live on the honeypot host")
    g.add_argument("--cowrie-base", help="Cowrie fs.pickle to take library entries from")
    g.add_argument("--stub-mode", default="header", choices=["header", "sparse"], help="dir export: binaries as magic header only, or sparse files of real size")
    g.add_argument("-v", "--verbose", action="store_true")
    g.set_defaults(fn=cmd_generate)
    c = sub.add_parser("content", help="generate organisation content only (shares, databases, mail, intranet, git)")
    c.add_argument("--seed", required=True)
    c.add_argument("--out", required=True)
    c.add_argument("--sources", default="all")
    c.add_argument("--size", default="medium", choices=["small", "medium", "large"])
    c.add_argument("--now")
    c.add_argument("--canaries")
    c.set_defaults(fn=cmd_content)
    v = sub.add_parser("validate", help="check a generated tree or export")
    v.add_argument("path")
    v.add_argument("--compare", help="another tree to check for identical non-stock files")
    v.add_argument("--json", action="store_true")
    v.set_defaults(fn=cmd_validate)
    m = sub.add_parser("cowrie-cfg-merge", help="merge a cowrie.cfg snippet into a cowrie.cfg")
    m.add_argument("snippet")
    m.add_argument("cfg")
    m.set_defaults(fn=cmd_cfg_merge)
    return ap


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except (ValueError, OSError) as e:
        print(f"honeyfs: {e}", file=sys.stderr)
        return 2
