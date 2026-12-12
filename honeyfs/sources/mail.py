"""Mailboxes: email threads between employees, customers and suppliers.

Threads reference the same projects, documents and people as the shares and
databases. Written as Maildir (cur/new/tmp) per user, which Dovecot and most
mail honeypots read, or as mbox.
"""
from __future__ import annotations

import email.utils
import datetime as dt
from typing import Optional

from honeyfs.rng import Rng
from honeyfs.timeline import DAY
from honeyfs.tree import Tree

THREADS = [
    ("{project} status update", ["Hi {to_first},\n\nQuick update on {project}: the {thing} is done and we are on track for {date}.\nI have put the latest status report in the Projects share.\n\nThanks,\n{from_first}",
                                 "Thanks {from_first}, that's good news. Can we go through the risk register on Thursday?\n\n{to_first}",
                                 "Yes, Thursday at 10 works. I'll send an invite.\n\n{from_first}"]),
    ("Invoice {invoice}", ["Hello,\n\nPlease find attached invoice {invoice} for {amount}. Payment terms are 30 days.\n\nKind regards,\n{from_full}\n{from_org}",
                           "Hi {from_first},\n\nThanks, this has gone to accounts payable for approval.\n\nRegards,\n{to_full}"]),
    ("New starter: {person}", ["Hi IT,\n\n{person} joins {dept} on {date}. Please set up an account, laptop and access to the {dept} share.\n\nThanks,\n{from_first}",
                               "Account created: username {person_user}. The laptop will be ready on the morning. Temporary password sent by text.\n\n{to_first}"]),
    ("Contract renewal - {customer}", ["Hi {to_first},\n\n{customer} want to discuss renewal terms before {date}. I've drafted a proposal in Sales/Customers.\nCould you check the pricing?\n\n{from_first}",
                                        "Looks fine to me, go ahead.\n\n{to_first}"]),
    ("Password reset", ["Hi,\n\nI'm locked out of the VPN again after the password change. Can someone reset it?\n\n{from_first}",
                        "Done, it's reset. Please use a new password of at least 12 characters and set up the authenticator app.\n\n{to_first}"]),
]


def _msgid(r: Rng, domain: str) -> str:
    return f"<{r.hexstr(12)}.{r.hexstr(6)}@{domain}>"


def threads(org, rng: Rng, count: int) -> list:
    """List of messages: dicts with from/to/subject/date/body/msgid/in_reply_to."""
    msgs = []
    for i in range(count):
        r = rng.child(f"t{i}")
        subj_t, bodies = r.pick(THREADS)
        a = r.pick(org.employees)
        b = r.pick([e for e in org.employees if e.id != a.id] or org.employees)
        ext = None
        if "Invoice" in subj_t:
            ext = r.pick(org.suppliers or org.customers)
        if "Password" in subj_t or "New starter" in subj_t:
            b = r.pick(org.by_dept("IT") or org.employees)
        pr = r.pick(org.projects) if org.projects else None
        cust = r.pick(org.customers) if org.customers else None
        person = r.pick(org.employees)
        start = org.now - r.randint(1, 200) * DAY
        f = dict(project=pr.name if pr else "the project", thing=r.pick(["design", "migration plan", "test plan", "supplier contract"]),
                 date=org.zone.local(start + r.randint(7, 60) * DAY).strftime("%d %B"), invoice=f"INV-{r.randint(10000, 99999)}",
                 amount=f"{r.randint(200, 30000):,}.00", person=person.full, person_user=person.username, dept=person.dept,
                 customer=cust.name if cust else "the customer")
        subj = subj_t.format(**f)
        prev: Optional[str] = None
        t = start
        for k, body in enumerate(bodies):
            snd, rcv = (a, b) if k % 2 == 0 else (b, a)
            if ext and k == 0:
                frm = (ext.contact, ext.email, ext.name)
            else:
                frm = (snd.full, snd.email, org.name)
            to = (rcv.full, rcv.email)
            d = org.zone.local(t)
            t = int(d.replace(hour=int(r.triangular(8, 18, 10)), minute=r.randint(0, 59)).timestamp())
            ff = dict(f, to_first=to[0].split()[0], from_first=frm[0].split()[0], from_full=frm[0], to_full=to[0], from_org=frm[2])
            mid = _msgid(r, frm[1].split("@")[1])
            msgs.append({"from": frm, "to": to, "subject": ("Re: " if k else "") + subj, "date": t, "body": body.format(**ff),
                         "msgid": mid, "in_reply_to": prev, "recipient": rcv if not (ext and k == 0) else b, "sender": snd})
            prev = mid
            t += r.randint(900, 2 * DAY)
            if t > org.now - 3600:
                break
    return msgs


def render_message(m: dict, zone) -> str:
    d = dt.datetime.fromtimestamp(m["date"], tz=zone.tz or zone.fallback)
    hdr = [f"Return-Path: <{m['from'][1]}>", f"Message-ID: {m['msgid']}", f"Date: {email.utils.format_datetime(d)}",
           f"From: {m['from'][0]} <{m['from'][1]}>", f"To: {m['to'][0]} <{m['to'][1]}>", f"Subject: {m['subject']}"]
    if m.get("in_reply_to"):
        hdr += [f"In-Reply-To: {m['in_reply_to']}", f"References: {m['in_reply_to']}"]
    hdr += ["MIME-Version: 1.0", "Content-Type: text/plain; charset=UTF-8", "Content-Transfer-Encoding: 8bit"]
    return "\n".join(hdr) + "\n\n" + m["body"] + "\n"


def write_maildir(tree: Tree, base: str, msgs: list, org, own_for, host: str, rng: Rng) -> int:
    """Deliver each message into the recipient's Maildir under base/<username>/Maildir."""
    n = 0
    for m in sorted(msgs, key=lambda x: x["date"]):
        u = m["to"][1].split("@")[0]
        emp = next((e for e in org.employees if e.email == m["to"][1]), None)
        if not emp:
            continue
        text = render_message(m, org.zone)
        seen = m["date"] < org.now - 2 * DAY
        name = f"{m['date']}.M{rng.randint(100000, 999999)}P{rng.randint(1000, 99999)}.{host},S={len(text.encode())}" + (":2,S" if seen else "")
        box = f"{base}/{emp.username}/Maildir"
        for sub in ("cur", "new", "tmp"):
            tree.mkdirs(f"{box}/{sub}", mode=0o700, own=own_for(emp), mtime=m["date"])
        tree.add_file(f"{box}/{'cur' if seen else 'new'}/{name}", text, mode=0o600, own=own_for(emp),
                      mtime=m["date"] + rng.randint(1, 30), category="doc")
        n += 1
    return n


def write_mbox(tree: Tree, base: str, msgs: list, org, own_for) -> int:
    boxes: dict = {}
    for m in sorted(msgs, key=lambda x: x["date"]):
        emp = next((e for e in org.employees if e.email == m["to"][1]), None)
        if not emp:
            continue
        d = dt.datetime.fromtimestamp(m["date"], tz=dt.timezone.utc)
        body = render_message(m, org.zone).replace("\nFrom ", "\n>From ")
        boxes.setdefault(emp.username, (emp, []))[1].append((m["date"], f"From {m['from'][1]}  {d:%a %b %d %H:%M:%S %Y}\n{body}\n"))
    for un, (emp, items) in boxes.items():
        tree.add_file(f"{base}/{un}", "".join(t for _, t in items), mode=0o660, own=own_for(emp), mtime=items[-1][0] + 5, category="doc")
    return len(boxes)
