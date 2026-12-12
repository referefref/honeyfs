"""A SharePoint/Confluence-style intranet: sites, libraries, news, wiki pages and lists.

Writes metadata (JSON and CSV) and a static HTML export a web honeypot or any
static file server can serve.
"""
from __future__ import annotations

import csv
import io
import json
from html import escape

from honeyfs.rng import Rng
from honeyfs.timeline import DAY
from honeyfs.tree import Tree

CSS = ("body{font-family:Segoe UI,Arial,sans-serif;margin:0;color:#222}header{background:#0b4f6c;color:#fff;padding:12px 24px}"
       "header a{color:#fff;margin-right:16px;text-decoration:none}main{padding:16px 24px;max-width:960px}"
       "table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px;text-align:left}.meta{color:#666;font-size:90%}")


def _page(org, title: str, body: str, depth: int) -> str:
    up = "../" * depth
    nav = "".join(f'<a href="{up}sites/{d.lower()}/index.html">{d}</a>' for d in org.departments if d != "Executive")
    return (f"<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>{escape(title)} - {escape(org.short_name)} Intranet</title>"
            f"<link rel=\"stylesheet\" href=\"{up}assets/site.css\"></head><body><header><a href=\"{up}index.html\"><b>{escape(org.short_name)}</b></a>{nav}</header>"
            f"<main>{body}</main></body></html>\n")


def build(tree: Tree, base: str, org, rng: Rng, own, documents: list) -> int:
    """documents: list of (path, title, author, modified_ts) from the share, linked from libraries."""
    r = rng
    n = 0
    z = org.zone
    news = []
    for i in range(r.randint(6, 12)):
        ts = org.now - r.randint(1, 300) * DAY
        a = r.pick(org.employees)
        pr = r.pick(org.projects) if org.projects else None
        cust = r.pick(org.customers) if org.customers else None
        title, text = r.pick([
            (f"Welcome to our new starters", f"Please welcome {', '.join(e.full for e in r.subset(org.employees, 3))} who joined this month."),
            (f"{pr.name if pr else 'Project'} reaches its next milestone", f"The {pr.name if pr else ''} team led by {a.full} has completed the design phase."),
            (f"New contract with {cust.name if cust else 'a customer'}", f"We have signed a new agreement with {cust.name if cust else ''}. Thanks to the Sales team."),
            ("IT maintenance this weekend", "Email and the VPN will be unavailable on Saturday between 18:00 and 22:00."),
            ("Office move update", f"The {org.site.upper()} office refurbishment finishes next month. Desks will be allocated by team."),
            ("Phishing reminder", f"Do not open unexpected attachments. Report suspicious email to it-support@{org.domain}."),
        ])
        slug = f"{z.local(ts):%Y-%m-%d}-{''.join(c if c.isalnum() else '-' for c in title.lower())[:40].strip('-')}"
        news.append({"slug": slug, "title": title, "author": a.full, "published": z.local(ts).isoformat(timespec="seconds"), "text": text})
        tree.add_file(f"{base}/news/{slug}.html", _page(org, title, f"<h1>{escape(title)}</h1><p class=meta>{escape(a.full)}, {z.local(ts):%d %B %Y}</p><p>{escape(text)}</p>", 1),
                      mode=0o644, own=own(a), mtime=ts, category="doc")
        n += 1
    news.sort(key=lambda x: x["published"], reverse=True)
    sites = []
    for d in org.departments:
        if d == "Executive":
            continue
        owner = (org.by_dept(d) or org.employees)[0]
        docs = [x for x in documents if f"/{d}/" in x[0] or (d == "Engineering" and "/Projects/" in x[0])][:40]
        rows = "".join(f"<tr><td>{escape(t)}</td><td>{escape(a)}</td><td>{z.local(m):%d/%m/%Y %H:%M}</td></tr>" for _, t, a, m in docs)
        members = "".join(f"<li>{escape(e.full)}, {escape(e.title)}</li>" for e in org.by_dept(d))
        wiki = f"<h2>How we work</h2><p>Requests for the {d} team go to {escape(owner.full)}. Shared files are on the {d} share.</p>"
        body = f"<h1>{d}</h1><p class=meta>Site owner: {escape(owner.full)}</p>{wiki}<h2>Documents</h2><table><tr><th>Name</th><th>Modified by</th><th>Modified</th></tr>{rows}</table><h2>Team</h2><ul>{members}</ul>"
        ts = org.now - r.randint(1, 60) * DAY
        tree.add_file(f"{base}/sites/{d.lower()}/index.html", _page(org, d, body, 2), mode=0o644, own=own(owner), mtime=ts, category="doc")
        sites.append({"title": d, "url": f"/sites/{d.lower()}/", "owner": owner.email, "documents": len(docs)})
        n += 1
    contacts = io.StringIO()
    w = csv.writer(contacts)
    w.writerow(["Title", "Department", "JobTitle", "Email", "WorkPhone", "Manager"])
    for e in org.employees:
        m = org.emp(e.manager_id)
        w.writerow([e.full, e.dept, e.title, e.email, e.phone, m.email if m else ""])
    tree.add_file(f"{base}/lists/staff-directory.csv", contents_bytes(contacts.getvalue()), mode=0o644, own=own(org.employees[0]), mtime=org.now - 3 * DAY, category="doc")
    tree.add_file(f"{base}/lists/documents.csv", contents_bytes("Path,Title,ModifiedBy,Modified\n" + "".join(f"\"{p}\",\"{t}\",\"{a}\",{z.local(m).isoformat(timespec='seconds')}\n" for p, t, a, m in documents)),
                  mode=0o644, own=own(org.employees[0]), mtime=org.now - DAY, category="doc")
    tree.add_file(f"{base}/site.json", json.dumps({"title": f"{org.short_name} Intranet", "sites": sites, "news": news}, indent=2) + "\n",
                  mode=0o644, own=own(org.employees[0]), mtime=org.now - DAY, category="doc")
    items = "".join(f'<li><a href="news/{x["slug"]}.html">{escape(x["title"])}</a> <span class=meta>{x["published"][:10]}</span></li>' for x in news[:8])
    tree.add_file(f"{base}/index.html", _page(org, "Home", f"<h1>{escape(org.name)} intranet</h1><h2>News</h2><ul>{items}</ul>", 0),
                  mode=0o644, own=own(org.employees[0]), mtime=org.now - DAY, category="doc")
    tree.add_file(f"{base}/assets/site.css", CSS + "\n", mode=0o644, own=own(org.employees[0]), mtime=org.now - 200 * DAY, category="doc")
    return n + 5


def contents_bytes(s: str) -> bytes:
    return s.encode("utf-8")
