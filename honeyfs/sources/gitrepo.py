"""Git repositories with a plausible, dated commit history written as loose objects.

Authors come from the world model. One commit adds a configuration file with
credentials and a later commit removes it again, so the secret is only in the
history: a classic finding for an intruder who runs git log -p.
"""
from __future__ import annotations

import hashlib
import zlib

from honeyfs import lures as L
from honeyfs.rng import Rng
from honeyfs.timeline import DAY
from honeyfs.tree import Tree


def _obj(kind: str, data: bytes) -> tuple:
    raw = f"{kind} {len(data)}\0".encode() + data
    return hashlib.sha1(raw).hexdigest(), zlib.compress(raw)


def _tree_obj(entries: dict, store: dict) -> str:
    """entries: {name: bytes or dict}; returns tree sha and fills store."""
    body = b""
    for name in sorted(entries, key=lambda n: n + ("/" if isinstance(entries[n], dict) else "")):
        v = entries[name]
        if isinstance(v, dict):
            sha = _tree_obj(v, store)
            body += b"40000 " + name.encode() + b"\0" + bytes.fromhex(sha)
        else:
            sha, z = _obj("blob", v)
            store[sha] = z
            body += b"100644 " + name.encode() + b"\0" + bytes.fromhex(sha)
    sha, z = _obj("tree", body)
    store[sha] = z
    return sha


def _nest(files: dict) -> dict:
    root: dict = {}
    for path, data in files.items():
        parts = path.split("/")
        cur = root
        for p in parts[:-1]:
            cur = cur.setdefault(p, {})
        cur[parts[-1]] = data
    return root


def build(tree: Tree, base: str, org, rng: Rng, lures: L.LureBook, project, own, hosts: list) -> str:
    r = rng
    team = org.by_dept("Engineering") or org.employees
    name = project.name.lower()
    db = next((h for h in hosts if h.key == "db"), hosts[0] if hosts else None)
    dbhost = db.fqdn if db else f"db.{org.internal_domain}"
    files = {"README.md": f"# {project.name}\n\nInternal service for {org.short_name} ({project.code}).\n".encode(),
             ".gitignore": b".env\n__pycache__/\n*.log\n"}
    commits = []
    t = max(project.start_ts, org.now - 500 * DAY)
    steps = [("Initial commit", {}), ("Add service skeleton", {"app/main.py": b"from flask import Flask\n\napp = Flask(__name__)\n\n\n@app.route('/health')\ndef health():\n    return 'ok'\n"}),
             ("Add database settings", "secret"), ("Add requirements", {"requirements.txt": b"flask==3.0.3\npsycopg2-binary==2.9.9\ngunicorn==22.0.0\n"}),
             ("Remove credentials from repo, use environment", "remove"),
             ("Add report endpoint", {"app/reports.py": b"def monthly(cursor):\n    cursor.execute('SELECT customer_id, sum(amount) FROM invoices GROUP BY customer_id')\n    return cursor.fetchall()\n"}),
             ("Fix timezone handling", {"app/util.py": f"TZ = '{org.timezone}'\n".encode()}),
             ("Bump dependencies", {"requirements.txt": b"flask==3.0.3\npsycopg2-binary==2.9.10\ngunicorn==23.0.0\n"})]
    store: dict = {}
    born: dict = {}
    parent = None
    pw = r.pick(org.passwords)
    for msg, change in steps[: r.randint(5, len(steps))]:
        a = r.pick(team)
        t += r.randint(1, 40) * DAY // 2 + r.randint(0, 20000)
        t = min(t, org.now - 3600)
        if change == "secret":
            files["config/settings.ini"] = f"[database]\nhost = {dbhost}\nname = {name}\nuser = {name}_app\npassword = {pw}\n".encode()
            lures.record(f"{base}/.git (history: config/settings.ini)", "git-history-secret", {"db_host": dbhost, "password": pw})
        elif change == "remove":
            files.pop("config/settings.ini", None)
        else:
            files.update(change)
        before = set(store)
        tsha = _tree_obj(_nest(files), store)
        off = org.zone.offset_str(t)
        body = f"tree {tsha}\n" + (f"parent {parent}\n" if parent else "") + f"author {a.full} <{a.email}> {t} {off}\ncommitter {a.full} <{a.email}> {t} {off}\n\n{msg}\n"
        csha, z = _obj("commit", body.encode())
        store[csha] = z
        for k in set(store) - before:
            born[k] = t + r.randint(0, 3)
        commits.append((csha, a, t, msg))
        parent = csha
    lead = org.emp(project.lead_id) or team[0]
    for path, data in files.items():
        tree.add_file(f"{base}/{path}", data, mode=0o644, own=own(lead), mtime=commits[-1][2], category="doc")
    g = f"{base}/.git"
    for sha, z in store.items():
        tree.add_file(f"{g}/objects/{sha[:2]}/{sha[2:]}", z, mode=0o444, own=own(lead), mtime=born.get(sha, commits[-1][2]), category="doc")
    tree.add_file(f"{g}/HEAD", "ref: refs/heads/main\n", mode=0o644, own=own(lead), mtime=commits[0][2], category="doc")
    tree.add_file(f"{g}/refs/heads/main", parent + "\n", mode=0o644, own=own(lead), mtime=commits[-1][2], category="doc")
    git_host = next((h.fqdn for h in hosts if h.key == "git"), f"git.{org.internal_domain}")
    tree.add_file(f"{g}/config", f"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n[remote \"origin\"]\n\turl = git@{git_host}:{org.org_short}/{name}.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n",
                  mode=0o644, own=own(lead), mtime=commits[0][2], category="doc")
    tree.add_file(f"{g}/description", "Unnamed repository; edit this file 'description' to name the repository.\n", mode=0o644, own=own(lead), mtime=commits[0][2], category="stock")
    log = ""
    prev = "0" * 40
    for sha, a, t, msg in commits:
        log += f"{prev} {sha} {a.full} <{a.email}> {t} {org.zone.offset_str(t)}\tcommit{' (initial)' if prev == '0' * 40 else ''}: {msg}\n"
        prev = sha
    tree.add_file(f"{g}/logs/HEAD", log, mode=0o644, own=own(lead), mtime=commits[-1][2], category="doc")
    return parent
