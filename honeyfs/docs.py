"""Free-text documents: notes, runbooks, memos, emails, READMEs.

Each document is described by a DocSpec. With a model configured, a prompt
built from the persona is sent and the reply is cleaned and checked; if the
model fails, is out of budget or is not configured, a built-in offline
generator writes the document from seeded templates instead.
"""
from __future__ import annotations

import datetime as dt
import email.utils
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from honeyfs import data
from honeyfs.llm import Backend, BudgetExhausted, LLMError
from honeyfs.rng import Rng
from honeyfs.sanitise import clean_model_text

SYSTEM_PROMPT = (
    "You write the exact contents of files that exist on a real organisation's computer. "
    "Reply with the file contents only: no Markdown code fences, no introduction, no explanation, "
    "no notes about the content. Use only the names, hosts, addresses and facts given. "
    "Never use placeholders, example domains or filler text."
)


@dataclass
class DocSpec:
    path: str
    kind: str
    owner: Any  # persona User
    mtime: int
    purpose: str
    max_lines: int = 40
    eol: str = "\n"
    facts: dict = field(default_factory=dict)
    llm: bool = True
    text: str = ""
    source: str = ""


@dataclass
class DocStats:
    llm_ok: int = 0
    llm_rejected: int = 0  # documents for which every reply was rejected
    llm_failed: int = 0  # documents lost to back end errors
    llm_budget: int = 0  # documents written offline because the call budget was used up
    replies_rejected: int = 0  # replies rejected by the checks, whatever happened next
    offline: int = 0
    reasons: list = field(default_factory=list)

    @property
    def budget_exhausted(self) -> bool:
        return self.llm_budget > 0


def _fmt_date(ts: int, zone, fmt: str = "%d %B %Y") -> str:
    return zone.local(ts).strftime(fmt).lstrip("0")


def facts_for(persona, spec: DocSpec) -> dict:
    z = persona.zone
    f = {
        "org": persona.org, "domain": persona.domain, "internal": persona.internal_domain,
        "host": persona.hostname, "fqdn": persona.fqdn, "ip": persona.ip, "os": persona.os_pretty,
        "owner": spec.owner.full if spec.owner else persona.admin().full,
        "owner_first": (spec.owner.first if spec.owner and spec.owner.first else persona.admin().first) or persona.admin().name,
        "user": spec.owner.name if spec.owner else persona.admin().name,
        "date": _fmt_date(spec.mtime, z), "site": persona.extra.get("site", "").upper(),
    }
    colleagues = [u for u in persona.staff() if spec.owner is None or u.name != spec.owner.name]
    if colleagues:
        f["colleague"] = colleagues[0].first or colleagues[0].name
        f["colleague_full"] = colleagues[0].full
    else:
        f["colleague"] = "Priya" if persona.admin().first != "Priya" else "Tom"
        f["colleague_full"] = f["colleague"] + " " + Rng(persona.seed, "colleague").pick(data.LAST_NAMES)
    for h in persona.peers:
        f.setdefault(f"peer_{h.key}", h.name)
        f.setdefault(f"ip_{h.key}", h.ip)
    future = spec.mtime + 86400 * (14 + (spec.mtime % 40))
    f["date_future"] = _fmt_date(future, z)
    f["month"] = z.local(spec.mtime).strftime("%B")
    f["year"] = z.local(spec.mtime).strftime("%Y")
    f.update(spec.facts)
    return f


# -- offline generators ------------------------------------------------------
NOTE_LINES = [
    "{peer_db} disk at {pct}%, ask {colleague} about archiving the old partitions",
    "renew the wildcard certificate for *.{domain} before {date_future}",
    "backups to {peer_backup} failing on Sundays since the schedule change, check the retention job",
    "firewall change for {host} approved, raise the change ticket for the weekend window",
    "{colleague} has the vendor support contract number, it is in the shared drive under IT",
    "patch {host} and reboot after hours, users warned by email",
    "monitoring on {peer_monitor} misses the disk check for /var, add it back",
    "move the cron jobs off root and into the service account",
    "SSH keys for the contractors need removing from {host} at the end of {month}",
    "the old VPN profile still works for some staff, disable it after the migration",
    "check log rotation for the app logs, /var/log filled up last month",
    "replace the shared admin password after {colleague} leaves",
    "ask finance for the renewal quote for the backup software",
    "DNS for {fqdn} still points at the old address in the external zone",
    "{peer_git} upgrade planned, freeze merges on the Friday before",
    "test restore from {peer_backup} once a quarter, last done in {month}",
    "time on {host} drifted by four minutes, chrony now points at the gateway",
    "update the asset register with the new serial numbers",
]

RUNBOOK_STEPS = {
    "restart": ["Check the service status first:", "    sudo systemctl status {unit}",
                "Restart it and watch the log for errors:", "    sudo systemctl restart {unit}",
                "    sudo journalctl -u {unit} -n 50 --no-pager"],
    "logs": ["Logs are under {logdir}. They rotate daily and are kept for {keep} days."],
    "disk": ["If the disk fills up, clear old archives first:", "    sudo du -xh --max-depth=1 /var | sort -h | tail",
             "Do not delete anything under {datadir} without checking with {colleague}."],
    "backup": ["Nightly backups run from cron at {bt} and copy to {peer_backup}.",
               "Check the last run with:", "    ls -lt {backupdir} | head"],
    "contacts": ["Escalation: {owner} first, then {colleague_full}."],
}

MEMO_SUBJECTS = [
    ("Planned maintenance on {host}", ["Maintenance on {host} is planned for {date_future} between 19:00 and 22:00.",
                                       "Services hosted on it will be unavailable for up to an hour.",
                                       "Please save your work and log off before 19:00."]),
    ("Password changes", ["As part of the {year} security review, all staff passwords will be reset over the next two weeks.",
                          "You will be prompted to choose a new password at your next login.",
                          "Do not reuse old passwords and do not write them down at your desk."]),
    ("New starter accounts", ["Accounts for new starters are created by IT from the HR form only.",
                              "Managers should send the form at least five working days before the start date.",
                              "Laptops are collected from the IT office on the first morning."]),
    ("File server clean-up", ["The shared drives on {peer_fs} are close to full.",
                              "Please move personal files to your home folder and delete old copies.",
                              "Anything in the Temp share older than 90 days will be removed on {date_future}."]),
]

MEETING_ITEMS = [
    "Review of open incidents, nothing above priority 3 outstanding",
    "Migration of {peer_db} to new storage: {colleague} to confirm dates with the supplier",
    "Backup reports: two failed jobs last week, both re-run successfully",
    "Budget for next year: licence renewals to be listed by the end of {month}",
    "Access review: leavers to be removed from the admin groups",
    "{host} patching moved to the second Tuesday of the month",
    "Monitoring alerts are too noisy, {owner_first} to tune the thresholds",
    "Disaster recovery test pencilled in for {date_future}",
]

README_INTRO = [
    "{app_title} is the internal {app_noun} service used by the {dept} team.",
    "This repository holds the source for {app_title}, which handles {app_noun} for {org}.",
]


def _safe_format(template: str, f: dict) -> Optional[str]:
    try:
        return template.format(**f)
    except (KeyError, IndexError, ValueError):
        return None


def offline_text(spec: DocSpec, persona, rng: Rng) -> str:
    f = facts_for(persona, spec)
    f.setdefault("pct", rng.randint(78, 94))
    kind = spec.kind
    out: list[str] = []
    if kind == "notes":
        lines = [l for l in (_safe_format(t, f) for t in rng.sample(NOTE_LINES, len(NOTE_LINES))) if l]
        n = rng.randint(5, min(11, len(lines)))
        if rng.chance(0.5):
            out.append(f"{f['host']} notes")
            out.append("")
        for l in lines[:n]:
            out.append(("- " if rng.chance(0.6) else "* ") + l)
    elif kind == "runbook":
        f.setdefault("unit", spec.facts.get("unit", "nginx"))
        f.setdefault("logdir", spec.facts.get("logdir", "/var/log"))
        f.setdefault("datadir", spec.facts.get("datadir", "/var/lib"))
        f.setdefault("backupdir", spec.facts.get("backupdir", "/var/backups"))
        f.setdefault("keep", rng.pick([7, 14, 30]))
        f.setdefault("bt", rng.pick(["01:30", "02:15", "23:45", "03:00"]))
        title = spec.facts.get("title", f"{f['unit']} on {f['host']}")
        out += [f"# {title}", "", f"Owner: {f['owner']}", f"Last reviewed: {f['date']}", ""]
        for section in ["restart", "logs", "disk", "backup", "contacts"]:
            if section == "backup" and "peer_backup" not in f:
                continue
            out.append(f"## {section.capitalize()}")
            out.append("")
            for s in RUNBOOK_STEPS[section]:
                v = _safe_format(s, f)
                if v is not None:
                    out.append(v)
            out.append("")
    elif kind == "memo":
        subj, body = rng.pick([m for m in MEMO_SUBJECTS if all(_safe_format(x, f) for x in [m[0]] + m[1])] or MEMO_SUBJECTS[:2])
        out += [f"To: All staff", f"From: {f['owner']}, IT", f"Date: {f['date']}", f"Subject: {subj.format(**f)}", ""]
        out += [b.format(**f) for b in body]
        out += ["", "Thanks,", f["owner_first"]]
    elif kind == "meeting":
        out += [f"IT team meeting, {f['date']}", "", f"Present: {f['owner']}, {f['colleague_full']}", ""]
        items = [x for x in (_safe_format(t, f) for t in rng.sample(MEETING_ITEMS, len(MEETING_ITEMS))) if x]
        for i, it in enumerate(items[: rng.randint(4, 6)], 1):
            out.append(f"{i}. {it}")
        out += ["", f"Next meeting: {f['date_future']}"]
    elif kind == "readme":
        app = spec.facts.get("app", rng.pick(data.APP_NOUNS))
        f.update(app_title=spec.facts.get("app_title", app.capitalize()), app_noun=app,
                 dept=rng.pick(data.DEPARTMENTS))
        out += [f"# {f['app_title']}", "", rng.pick(README_INTRO).format(**f), ""]
        out += ["## Setup", ""]
        for step in spec.facts.get("setup", ["git clone the repository", "copy .env from the team vault", "run the tests before pushing"]):
            out.append(f"- {step}")
        out += ["", "## Deploying", "",
                _safe_format("Merges to main are built by CI and deployed to {peer_web} after the tests pass.", f)
                or "Merges to main are built by CI and deployed after the tests pass.", "",
                f"Questions to {f['owner']} or {f['colleague_full']}."]
    elif kind == "handover":
        out += [f"Handover notes from {f['owner']}", f"{f['date']}", ""]
        lines = [l for l in (_safe_format(t, f) for t in rng.sample(NOTE_LINES, len(NOTE_LINES))) if l]
        for l in lines[:6]:
            out.append(f"- {l}")
        out += ["", f"Passwords are in the team vault, not in this file. Ask {f['colleague']} for access."]
    elif kind == "email":
        out = _email(spec, persona, rng, f)
    else:
        lines = [l for l in (_safe_format(t, f) for t in NOTE_LINES) if l]
        out = lines[:5]
    text = "\n".join(out).rstrip() + "\n"
    if spec.eol != "\n":
        text = text.replace("\n", spec.eol)
    return text


def _email(spec: DocSpec, persona, rng: Rng, f: dict) -> list[str]:
    sender = spec.facts.get("from") or (persona.staff()[-1] if persona.staff() else persona.admin())
    to = spec.owner or persona.admin()
    subj, body = rng.pick([m for m in MEMO_SUBJECTS if all(_safe_format(x, f) for x in [m[0]] + m[1])] or MEMO_SUBJECTS[:2])
    when = dt.datetime.fromtimestamp(spec.mtime - rng.randint(60, 3600), tz=persona.zone.tz or persona.zone.fallback)
    mid = f"<{rng.hexstr(16)}.{rng.hexstr(8)}@{persona.fqdn}>"
    return [f"From {sender.name}@{persona.domain}  {when.strftime('%a %b %d %H:%M:%S %Y')}",
            f"Return-Path: <{sender.email or sender.name + '@' + persona.domain}>",
            f"Message-ID: {mid}",
            f"Date: {email.utils.format_datetime(when)}",
            f"From: {sender.full} <{sender.email or sender.name + '@' + persona.domain}>",
            f"To: {to.full} <{to.email or to.name + '@' + persona.domain}>",
            f"Subject: {subj.format(**f)}",
            "MIME-Version: 1.0",
            "Content-Type: text/plain; charset=UTF-8",
            "", f"Hi {to.first or to.name},", ""] + [b.format(**f) for b in body] + ["", "Thanks", sender.first or sender.name, ""]


# -- prompts -----------------------------------------------------------------
KIND_HINTS = {
    "notes": "short personal admin notes, a plain list of lines",
    "runbook": "an operations runbook in Markdown with short sections and shell commands",
    "memo": "an internal memo with To, From, Date and Subject lines",
    "meeting": "minutes of an IT team meeting with numbered items",
    "readme": "a project README in Markdown",
    "handover": "handover notes for a colleague, plain text list",
    "email": "a single plain text email body (no headers)",
}


def build_prompt(spec: DocSpec, persona) -> str:
    f = facts_for(persona, spec)
    peers = ", ".join(f"{h.name} ({h.ip})" for h in persona.peers[:6]) or "none"
    people = ", ".join(f"{u.full} ({u.title})" for u in persona.staff()[:4] if u.first) or f["owner"]
    extra = "; ".join(f"{k}: {v}" for k, v in spec.facts.items() if isinstance(v, (str, int)))
    return (
        f"File: {spec.path}\n"
        f"Kind: {KIND_HINTS.get(spec.kind, spec.kind)}\n"
        f"Purpose: {spec.purpose}\n"
        f"Machine: {persona.hostname} ({persona.fqdn}, {persona.ip}), {persona.os_pretty}, {persona.role_description}\n"
        f"Organisation: {persona.org}, internal domain {persona.internal_domain}, public domain {persona.domain}\n"
        f"Written by: {f['owner']} on {f['date']}\n"
        f"Colleagues: {people}\n"
        f"Other servers: {peers}\n"
        + (f"Details: {extra}\n" if extra else "")
        + f"Write at most {spec.max_lines} lines. Plain text only."
    )


def fill_docs(specs: list, persona, backend: Backend, rng: Rng, concurrency: int = 2,
              max_tokens: int = 400, temperature: float = 0.7, retries: int = 2,
              log: Callable[[str], None] = lambda s: None) -> DocStats:
    stats = DocStats()
    base_seed = int(Rng(persona.seed, "llm-seed").getrandbits(31))

    def work(i_spec):
        """(status, spec, text, reasons of the replies rejected on the way) for one document."""
        i, spec = i_spec
        rejected: list = []
        if backend.enabled and spec.llm:
            prompt = build_prompt(spec, persona)
            for attempt in range(retries + 1):
                try:
                    comp = backend.complete(SYSTEM_PROMPT, prompt, max_tokens, temperature, base_seed + i * 10 + attempt)
                except BudgetExhausted:
                    return ("budget", spec, "", rejected)
                except LLMError as e:
                    return ("failed", spec, str(e)[:120], rejected)
                v = clean_model_text(comp.text, persona, max_chars=spec.max_lines * 120, truncated=comp.truncated)
                if v.ok:
                    text = v.text if spec.eol == "\n" else v.text.replace("\n", spec.eol)
                    if spec.kind == "email":
                        text = "\n".join(_email(spec, persona, rng.child(f"e{i}"), facts_for(persona, spec))[:11]) + "\n" + text
                    return ("llm", spec, text, rejected)
                log(f"rejected reply for {spec.path}: {v.reason}")
                rejected.append(f"{spec.path}: {v.reason}")
            return ("rejected", spec, "", rejected)
        return ("offline", spec, "", rejected)

    if backend.enabled:
        with ThreadPoolExecutor(max_workers=max(1, concurrency)) as ex:
            results = list(ex.map(work, list(enumerate(specs))))
    else:
        results = [("offline", s, "", []) for s in specs]
    for i, (status, spec, text, rejected) in enumerate(results):
        # counted here, in one thread: every rejected reply counts, even when the
        # document then ran out of call budget or hit a back end error
        stats.replies_rejected += len(rejected)
        stats.reasons.extend(rejected)
        if status == "llm":
            spec.text, spec.source = text, "llm"
            stats.llm_ok += 1
            continue
        if status == "rejected":
            stats.llm_rejected += 1
        elif status == "budget" and backend.enabled:
            stats.llm_budget += 1
        elif status == "failed" and backend.enabled:
            stats.llm_failed += 1
            if text:
                stats.reasons.append(f"{spec.path}: {text}")
        spec.text = offline_text(spec, persona, rng.child(f"doc{i}"))
        spec.source = "offline"
        stats.offline += 1
    return stats
