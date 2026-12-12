"""Home directories on Linux: dotfiles, shell histories, SSH config, documents and lures."""
from __future__ import annotations

from honeyfs import lures as L
from honeyfs.render.common import (DEBIAN_SKEL_BASHRC, DEBIAN_SKEL_LOGOUT, DEBIAN_SKEL_PROFILE, RHEL_BASH_LOGOUT,
                                   RHEL_BASH_PROFILE, RHEL_BASHRC, Ctx)
from honeyfs.timeline import DAY


def history_for(ctx: Ctx, user, root: bool = False) -> list:
    p, r = ctx.p, ctx.rng.child(f"hist-{user.name}")
    peers = p.peers or []
    pick_peer = (lambda: r.pick(peers)) if peers else (lambda: None)
    st = p.stack
    pkg = {"debian": "apt", "rhel": "dnf", "alpine": "apk"}[p.flavour]
    sudo = "" if root else "sudo "
    cmds = ["ls -la", "df -h", "free -m", "uptime", "top", "cd /var/log", f"{sudo}tail -f /var/log/{'syslog' if p.flavour == 'debian' else 'messages'}",
            f"{sudo}{pkg} update" if pkg != "apk" else f"{sudo}apk update", f"{sudo}{pkg} upgrade" if pkg != "apk" else f"{sudo}apk upgrade",
            "history | tail", "ip a", "ss -tlnp", "who", "last | head", f"{sudo}systemctl status sshd", "exit"]
    h = pick_peer()
    if h:
        cmds += [f"ssh {r.pick([user.name, 'admin', 'root'])}@{h.name}", f"ping -c 3 {h.fqdn}", f"scp backup.tar.gz {user.name}@{h.name}:/tmp/"]
    if p.role == "web-server":
        web = "nginx" if st.get("web") == "nginx" else ("apache2" if p.flavour == "debian" else "httpd")
        app = p.extra.get("app", "app")
        cmds += [f"{sudo}nginx -t" if web == "nginx" else f"{sudo}apachectl configtest", f"{sudo}systemctl reload {web}",
                 f"tail -n 200 {p.extra.get('web_logdir', '/var/log/nginx')}/access.log", f"cd /var/www/{app}" if st.get("php") else f"cd /srv/{app}",
                 f"{sudo}certbot renew --dry-run" if st.get("certbot") else "curl -I http://localhost/", "git pull", f"{sudo}chown -R www-data:www-data ." if p.flavour == "debian" else "ls -l"]
    if p.role == "database-server":
        dbs = p.extra.get("databases", ["app"])
        if st.get("db") == "postgresql":
            cmds += ["sudo -u postgres psql", f"sudo -u postgres pg_dump {dbs[0]} | gzip > /var/backups/db/{dbs[0]}-manual.sql.gz", "sudo systemctl restart postgresql",
                     f"psql -h localhost -U {p.extra.get('app', 'app')}_app {dbs[0]}"]
        else:
            cmds += ["mysql -u root -p", f"mysqldump --single-transaction {dbs[0]} | gzip > /var/backups/db/{dbs[0]}-manual.sql.gz", "sudo systemctl restart mysql", "mysqladmin status"]
    if p.role == "file-server":
        base = p.extra.get("share_base", "/srv/samba")
        cmds += ["sudo smbstatus", "testparm -s", f"sudo smbpasswd -a {r.pick(p.world.employees).username}", f"du -sh {base}/*", "sudo systemctl restart smbd"]
    if p.role == "mail-server":
        cmds += ["mailq", "sudo postqueue -f", "sudo tail -f /var/log/mail.log", "sudo postmap /etc/postfix/sasl_passwd", "doveadm who"]
    if p.role == "ci-server":
        cmds += ["sudo systemctl status jenkins" if st.get("ci") == "jenkins" else "sudo gitlab-runner list", "docker ps", "docker system prune -f", "df -h /var/lib/docker"]
    if p.role == "dev-workstation":
        cmds += ["git status", "git pull --rebase", "git log --oneline | head", "docker compose up -d", "docker ps", "make test",
                 "python3 -m venv .venv", "source .venv/bin/activate", "pip install -r requirements.txt", "npm install", "code ."]
        g = p.peer("git")
        if g:
            cmds.append(f"git clone git@{g.fqdn}:{p.org_short}/{r.pick(['api', 'portal', 'infra', 'web'])}.git")
    if p.extra.get("backup_cron"):
        cmds += [f"{sudo}/usr/local/bin/backup.sh", "tail /var/log/backup.log"]
    out = []
    n = {"small": 40, "medium": 120, "large": 400}[p.size]
    for _ in range(n):
        out.append(r.pick(cmds))
    # a few revealing one-offs
    if p.role in ("database-server", "web-server") and r.chance(0.6):
        pw = ctx.lures.password(p)
        db = p.peer_or_any("db")
        cmd = f"mysql -h {db.fqdn} -u {p.extra.get('app', 'app')}_app -p'{pw}'" if st.get("appdb", st.get("db")) == "mysql" else f"PGPASSWORD='{pw}' psql -h {db.fqdn} -U {p.extra.get('app', 'app')}_app"
        out.insert(r.randint(0, len(out)), cmd)
        ctx.lures.record(f"{user.home}/.bash_history", "shell-history-password", {"command": cmd, "password": pw})
    return out


def render(ctx: Ctx, profile: dict) -> None:
    p = ctx.p
    flav = p.flavour
    r = ctx.rng.child("homes")
    for u in p.humans():
        home = u.home
        ctx.dir(home, 0o750 if "ID=ubuntu" in p.extra.get("os_release", "") else 0o755 if flav == "alpine" else 0o700,
                u.name, None, mtime=ctx.clock.recent(2 * DAY))
        own = dict(user=u.name)
        mt = u.created + r.randint(5, 50)
        if flav == "debian":
            ctx.file(f"{home}/.bashrc", DEBIAN_SKEL_BASHRC, 0o644, mtime=mt, category="stock", **own)
            ctx.file(f"{home}/.profile", DEBIAN_SKEL_PROFILE, 0o644, mtime=mt, category="stock", **own)
            ctx.file(f"{home}/.bash_logout", DEBIAN_SKEL_LOGOUT, 0o644, mtime=mt, category="stock", **own)
            if "ID=ubuntu" in p.extra.get("os_release", ""):
                ctx.file(f"{home}/.sudo_as_admin_successful", "", 0o644, mtime=u.created + r.randint(300, 9000), category="user", **own)
                ctx.dir(f"{home}/.cache", 0o700, u.name, mtime=u.created + 400)
                ctx.file(f"{home}/.cache/motd.legal-displayed", "", 0o644, mtime=u.created + 300, category="user", **own)
        elif flav == "rhel":
            ctx.file(f"{home}/.bashrc", RHEL_BASHRC, 0o644, mtime=mt, category="stock", **own)
            ctx.file(f"{home}/.bash_profile", RHEL_BASH_PROFILE, 0o644, mtime=mt, category="stock", **own)
            ctx.file(f"{home}/.bash_logout", RHEL_BASH_LOGOUT, 0o644, mtime=mt, category="stock", **own)
        hist = "\n".join(history_for(ctx, u)) + "\n"
        ctx.file(f"{home}/.bash_history" if flav != "alpine" else f"{home}/.ash_history", hist, 0o600, mtime=ctx.clock.recent(3 * DAY), category="user", **own)
        ctx.dir(f"{home}/.ssh", 0o700, u.name, mtime=u.created + 600)
        keys = []
        for other in p.humans()[:3]:
            _, pub = L.ed25519_keypair(r.child(f"ak-{other.name}"), f"{other.name}@{r.pick(['laptop', 'LT-' + other.name.upper()[:6], 'workstation', 'mbp'])}")
            keys.append(pub)
        ctx.file(f"{home}/.ssh/authorized_keys", keys[0] if u.kind != "cloud" else "".join(keys), 0o600, mtime=u.created + 700, category="user", **own)
        kh = "".join(f"|1|{L.base64.b64encode(r.bytes_(20)).decode()}|{L.base64.b64encode(r.bytes_(20)).decode()} ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{r.chars(43, L.ALNUM + '+/')}\n" for _ in range(r.randint(2, 6)))
        ctx.file(f"{home}/.ssh/known_hosts", kh, 0o644, mtime=ctx.clock.recent(20 * DAY), category="user", **own)
        if u.kind == "cloud":
            continue
        if p.peers and r.chance(0.7):
            sshcfg = ""
            for h in p.peers[:4]:
                hn, can = ctx.lures.dns("ssh-config", h.fqdn)
                sshcfg += f"Host {h.name}\n    HostName {hn}\n    User {u.name}\n" + ("    IdentityFile ~/.ssh/id_ed25519\n" if r.chance(0.5) else "") + "\n"
                if can:
                    ctx.lures.record(f"{home}/.ssh/config", "canary-dns", {"host": hn}, True)
            ctx.file(f"{home}/.ssh/config", sshcfg, 0o600, category="user", mtime=ctx.clock.working(u.created), **own)
        if u is p.admin() or r.chance(0.4):
            if r.chance(0.5):
                priv, pub = L.ed25519_keypair(r.child(f"id-{u.name}"), f"{u.name}@{p.hostname}")
                kn = "id_ed25519"
            else:
                priv, pub = L.rsa_keypair(r.child(f"idrsa-{u.name}"), f"{u.name}@{p.hostname}", 2048)
                kn = "id_rsa"
            m = ctx.clock.working(u.created, u.created + 30 * DAY)
            ctx.lure(f"{home}/.ssh/{kn}", priv, "ssh-private-key", {"owner": u.name, "public": pub.split()[1]}, mode=0o600, user=u.name, mtime=m)
            ctx.file(f"{home}/.ssh/{kn}.pub", pub, 0o644, mtime=m, category="user", **own)
        g = p.peer("git")
        ctx.file(f"{home}/.gitconfig", f"[user]\n\tname = {u.full}\n\temail = {u.email}\n[pull]\n\trebase = true\n" + (f"[url \"git@{g.fqdn}:\"]\n\tinsteadOf = https://{g.fqdn}/\n" if g and r.chance(0.5) else ""),
                 0o644, mtime=ctx.clock.working(u.created), category="user", **own)
        if p.role in ("dev-workstation", "ci-server", "web-server") and (u is p.admin() or r.chance(0.5)):
            aws_lure(ctx, u)
        if p.role == "dev-workstation" and g:
            tok, can = ctx.lures.token("git-credentials", L.gitlab_token(r) if "lab" in g.name else L.github_token(r))
            ctx.lure(f"{home}/.git-credentials", f"https://{u.name}:{tok}@{g.fqdn}\n", "git-credentials", {"host": g.fqdn, "user": u.name, "token": tok}, canary=can, user=u.name)
            dev_projects(ctx, u)
        # documents
        docs_dir = home
        n_docs = max(1, ctx.size["docs"] // max(1, len(p.staff())))
        kinds = ["notes", "runbook", "handover", "meeting", "memo"]
        for i in range(min(n_docs, 5)):
            kind = kinds[i % len(kinds)]
            name = {"notes": r.pick(["notes.txt", "todo-list.txt".replace("todo-", "jobs-"), "scratch.txt", "notes.md"]),
                    "runbook": f"{r.pick(['runbook', 'howto', 'ops'])}-{p.hostname}.md",
                    "handover": "handover.txt", "meeting": f"meeting-{p.zone.local(ctx.clock.recent(60 * DAY)):%Y-%m-%d}.txt",
                    "memo": "draft-memo.txt"}[kind]
            unit = {"web-server": p.stack.get("web", "nginx"), "database-server": p.stack.get("db", "postgresql"),
                    "mail-server": "postfix", "file-server": "smbd", "ci-server": p.stack.get("ci", "jenkins")}.get(p.role, "ssh")
            ctx.doc(f"{docs_dir}/{name}", kind, u, f"{kind} kept by {u.full} about {p.hostname}", facts={"unit": unit, "logdir": "/var/log"})
    # root
    root = p.user("root")
    ctx.file("/root/.bashrc", DEBIAN_SKEL_BASHRC if flav == "debian" else RHEL_BASHRC if flav == "rhel" else "", 0o644, mtime=p.install_ts, category="stock")
    ctx.file("/root/.profile" if flav != "rhel" else "/root/.bash_profile", DEBIAN_SKEL_PROFILE if flav == "debian" else RHEL_BASH_PROFILE if flav == "rhel" else "", 0o644, mtime=p.install_ts, category="stock")
    ctx.file("/root/.bash_history" if flav != "alpine" else "/root/.ash_history", "\n".join(history_for(ctx, root, True)) + "\n", 0o600, mtime=ctx.clock.recent(5 * DAY), category="user")
    ctx.dir("/root/.ssh", 0o700, mtime=p.install_ts + 3600)
    if p.cloud:
        _, pub = L.ed25519_keypair(r.child("rootak"), "deploy")
        ctx.file("/root/.ssh/authorized_keys", 'no-port-forwarding,no-agent-forwarding,no-X11-forwarding,command="echo \'Please login as the user \\"' + (p.humans()[0].name if p.humans() else "admin") + '\\" rather than the user \\"root\\".\';echo;sleep 10;exit 142" ' + pub, 0o600, category="system", mtime=p.install_ts + 60)


def aws_lure(ctx: Ctx, u) -> None:
    p, r = ctx.p, ctx.rng.child(f"aws-{u.name}")
    ak, sk, can = ctx.lures.aws("aws-credentials")
    region = r.pick(["eu-west-2", "us-east-1", "ap-southeast-2", "eu-west-1", "us-west-2", "ca-central-1"])
    creds = f"[default]\naws_access_key_id = {ak}\naws_secret_access_key = {sk}\n"
    if r.chance(0.5):
        ak2, sk2 = L.aws_key_id(r), L.aws_secret(r)
        creds += f"\n[{p.org_short}-prod]\naws_access_key_id = {ak2}\naws_secret_access_key = {sk2}\n"
    m = ctx.clock.working(u.created)
    ctx.lure(f"{u.home}/.aws/credentials", creds, "aws-credentials", {"aws_access_key_id": ak, "aws_secret_access_key": sk}, canary=can, user=u.name, mtime=m)
    ctx.file(f"{u.home}/.aws/config", f"[default]\nregion = {region}\noutput = json\n", 0o600, u.name, mtime=m, category="user")


def dev_projects(ctx: Ctx, u) -> None:
    p, r = ctx.p, ctx.rng.child(f"proj-{u.name}")
    g = p.peer("git")
    projs = r.subset([pr.name.lower() for pr in p.world.projects] or ["api"], ctx.size["projects"])
    base = f"{u.home}/{r.pick(['projects', 'src', 'code', 'work'])}"
    for name in projs:
        root = f"{base}/{name}"
        created = ctx.clock.working(u.created)
        ctx.dir(root, 0o755, u.name, mtime=ctx.clock.recent(10 * DAY))
        ctx.file(f"{root}/.git/HEAD", "ref: refs/heads/main\n", user=u.name, mtime=created, category="user")
        ctx.file(f"{root}/.git/config", f"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n[remote \"origin\"]\n\turl = git@{g.fqdn}:{p.org_short}/{name}.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n",
                 user=u.name, mtime=created, category="user")
        ctx.file(f"{root}/.git/refs/heads/main", r.hexstr(40) + "\n", user=u.name, mtime=ctx.clock.recent(10 * DAY), category="user")
        ctx.file(f"{root}/.gitignore", ".env\n.venv/\nnode_modules/\n__pycache__/\n*.log\ndist/\n", user=u.name, mtime=created, category="user")
        lang = r.pick(p.stack.get("languages", ["python"]))
        db = p.peer_or_any("db")
        if lang == "python":
            ctx.file(f"{root}/requirements.txt", "fastapi==0.111.0\nuvicorn==0.30.1\nsqlalchemy==2.0.31\npsycopg2-binary==2.9.9\npydantic==2.8.2\n", user=u.name, category="user")
            ctx.file(f"{root}/app/main.py", f"from fastapi import FastAPI\n\nfrom app.db import session\n\napp = FastAPI(title=\"{name}\")\n\n\n@app.get(\"/health\")\ndef health():\n    return {{\"status\": \"ok\"}}\n", user=u.name, category="user")
        elif lang == "node":
            ctx.file(f"{root}/package.json", f'{{\n  "name": "{name}",\n  "version": "0.{r.randint(1, 30)}.0",\n  "scripts": {{"start": "node index.js", "test": "jest"}}\n}}\n', user=u.name, category="user")
            ctx.file(f"{root}/index.js", "const express = require('express');\nconst app = express();\napp.get('/health', (req, res) => res.send('ok'));\napp.listen(process.env.PORT || 8080);\n", user=u.name, category="user")
        elif lang == "go":
            ctx.file(f"{root}/go.mod", f"module {g.fqdn}/{p.org_short}/{name}\n\ngo 1.22\n", user=u.name, category="user")
            ctx.file(f"{root}/main.go", "package main\n\nimport (\n\t\"log\"\n\t\"net/http\"\n)\n\nfunc main() {\n\thttp.HandleFunc(\"/health\", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(\"ok\")) })\n\tlog.Fatal(http.ListenAndServe(\":8080\", nil))\n}\n", user=u.name, category="user")
        else:
            ctx.file(f"{root}/pom.xml", f"<project>\n  <modelVersion>4.0.0</modelVersion>\n  <groupId>{'.'.join(reversed(p.domain.split('.')))}</groupId>\n  <artifactId>{name}</artifactId>\n  <version>1.{r.randint(0, 9)}.0-SNAPSHOT</version>\n</project>\n", user=u.name, category="user")
        pw = ctx.lures.password(p)
        env = f"DATABASE_URL=postgresql://{name}:{pw}@{db.fqdn}:5432/{name}\nSECRET_KEY={r.chars(40)}\n"
        ctx.lure(f"{root}/.env", env, "project-env", {"database_url": f"postgresql://{name}:{pw}@{db.fqdn}:5432/{name}"}, user=u.name)
        ctx.doc(f"{root}/README.md", "readme", u, f"README for the {name} project", facts={"app": name, "app_title": name.capitalize()})
