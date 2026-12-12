"""System logs with history: rotations, logins, cron, sudo and service noise."""
from __future__ import annotations

from honeyfs.render.common import Ctx, fingerprint, gz, public_ip, syslog_ts
from honeyfs.timeline import DAY


def _pid(ctx: Ctx, ts: int) -> int:
    return 700 + int((ts - ctx.p.install_ts) // 23) % 3990000 + ctx.rng.randint(0, 19)


def events(ctx: Ctx, start: int, end: int, kind: str) -> list:
    """(ts, proc_with_pid, message) for one log between start and end."""
    p, r = ctx.p, ctx.rng.child(f"log-{kind}-{start}")
    out: list = []
    ubuntu = "ID=ubuntu" in p.extra.get("os_release", "")
    new_style = p.os_version in ("24.04", "12", "9") or p.flavour == "rhel"
    scale = ctx.size["log_lines"] / 300.0
    internet = p.role in ("web-server", "mail-server")
    jump = (p.peer("jump") or p.peer("monitor") or (p.peers[0] if p.peers else None))
    src_ip = jump.ip if jump else p.gateway
    day = start - start % DAY
    cron_open = (f"pam_unix({'crond' if p.flavour == 'rhel' else 'cron'}:session): session opened for user root(uid=0) by (uid=0)"
                 if ubuntu or new_style else "pam_unix(cron:session): session opened for user root by (uid=0)")
    cron_close = f"pam_unix({'crond' if p.flavour == 'rhel' else 'cron'}:session): session closed for user root"
    while day < end:
        if kind in ("auth", "secure") and p.flavour != "alpine":
            # every cron run opens a PAM session, so auth.log always has these
            for hour in range(24):
                ts = day + hour * 3600 + 17 * 60 + r.randint(0, 1)
                if start <= ts < end and r.random() < min(1.0, 0.3 + scale):
                    proc = f"{'crond' if p.flavour == 'rhel' else 'CRON'}[{_pid(ctx, ts)}]"
                    out.append((ts, proc, cron_open))
                    out.append((ts + r.randint(0, 2), proc, cron_close))
        if kind == "kern":
            for _ in range(r.randint(1, 3)):
                ts = day + r.randint(0, DAY - 1)
                if start <= ts < end:
                    out.append((ts, "kernel", kernel_noise(ctx, r, ts, internet)))
        if kind in ("auth", "secure"):
            for u in p.humans():
                if r.random() < 0.45 * min(1.0, scale * 2):
                    ts = ctx.clock.working(max(start, day), min(end, day + DAY))
                    if not (start <= ts < end):
                        continue
                    pid = _pid(ctx, ts)
                    port = r.randint(40000, 65000)
                    out.append((ts, f"sshd[{pid}]", f"Accepted publickey for {u.name} from {src_ip} port {port} ssh2: ED25519 {fingerprint(r)}"))
                    out.append((ts, f"sshd[{pid}]", f"pam_unix(sshd:session): session opened for user {u.name}(uid={u.uid}) by (uid=0)" if ubuntu or new_style else f"pam_unix(sshd:session): session opened for user {u.name} by (uid=0)"))
                    sess = r.randint(100, 9000)
                    out.append((ts + 1, "systemd-logind[" + str(700 + r.randint(0, 200)) + "]", f"New session {sess} of user {u.name}."))
                    for k in range(r.randint(0, 3)):
                        t2 = ts + r.randint(20, 1800)
                        cmd = r.pick(["/usr/bin/systemctl restart " + r.pick(["nginx", "ssh", "cron", "postgresql", "smbd", "postfix"]),
                                      "/usr/bin/apt update" if p.flavour == "debian" else "/usr/bin/dnf check-update",
                                      "/usr/bin/tail -f /var/log/syslog" if p.flavour == "debian" else "/usr/bin/tail -f /var/log/messages",
                                      "/usr/bin/journalctl -xe", "/usr/local/bin/backup.sh", "/bin/bash"])
                        out.append((t2, "sudo", f"{u.name} : TTY=pts/{r.randint(0, 3)} ; PWD=/home/{u.name} ; USER=root ; COMMAND={cmd}"))
                        out.append((t2, "sudo", f"pam_unix(sudo:session): session opened for user root(uid=0) by {u.name}(uid={u.uid})"))
                    t3 = ts + r.randint(600, 9000)
                    out.append((t3, f"sshd[{pid}]", f"Received disconnect from {src_ip} port {port}:11: disconnected by user"))
                    out.append((t3, f"sshd[{pid}]", f"Disconnected from user {u.name} {src_ip} port {port}"))
                    out.append((t3, f"sshd[{pid}]", f"pam_unix(sshd:session): session closed for user {u.name}"))
            if internet:
                for _ in range(int(r.randint(2, 30) * scale)):
                    ts = day + r.randint(0, DAY - 1)
                    if not (start <= ts < end):
                        continue
                    ip = public_ip(r)
                    pid = _pid(ctx, ts)
                    bad = r.pick(["admin", "test", "oracle", "ubuntu", "user", "postgres", "git", "ftpuser", "deploy", "guest", "support"])
                    port = r.randint(30000, 65000)
                    out.append((ts, f"sshd[{pid}]", f"Invalid user {bad} from {ip} port {port}"))
                    out.append((ts + 1, f"sshd[{pid}]", f"Connection closed by invalid user {bad} {ip} port {port} [preauth]"))
        if kind in ("syslog", "messages"):
            for hour in range(24):
                ts = day + hour * 3600 + 17 * 60 + r.randint(0, 2)
                if start <= ts < end and r.random() < 0.5 * scale:
                    out.append((ts, f"CRON[{_pid(ctx, ts)}]", "(root) CMD (   cd / && run-parts --report /etc/cron.hourly)" if p.flavour == "debian" else "(root) CMD (run-parts /etc/cron.hourly)"))
            ts = day + r.randint(6 * 3600, 7 * 3600)
            if start <= ts < end:
                if p.flavour == "debian":
                    for unit, desc in [("apt-daily.service", "Daily apt download activities"), ("man-db.service", "Daily man-db regeneration"),
                                       ("logrotate.service", "Rotate log files")]:
                        t = ts + r.randint(0, 600)
                        label = f"{unit} - {desc}" if new_style else desc
                        out.append((t, "systemd[1]", f"Starting {label}..."))
                        out.append((t + r.randint(1, 30), "systemd[1]", f"{unit}: Deactivated successfully."))
                        out.append((t + r.randint(31, 40), "systemd[1]", f"Finished {label}."))
                else:
                    out.append((ts, "systemd[1]", "Starting dnf makecache --timer..."))
                    out.append((ts + 8, "dnf[" + str(_pid(ctx, ts)) + "]", "Metadata cache refreshed recently."))
                    out.append((ts + 9, "systemd[1]", "dnf-makecache.service: Deactivated successfully."))
            if p.extra.get("backup_cron"):
                h, m = p.extra["backup_cron"]
                ts = ctx.zone_ts(day, h, m) if hasattr(ctx, "zone_ts") else day + h * 3600 + m * 60
                if start <= ts < end:
                    out.append((ts, f"CRON[{_pid(ctx, ts)}]", "(root) CMD (/usr/local/bin/backup.sh)"))
            if p.role == "web-server" and r.random() < 0.3:
                ts = day + r.randint(0, DAY - 1)
                if start <= ts < end:
                    out.append((ts, "systemd[1]", f"Reloading {'nginx.service - A high performance web server and a reverse proxy server' if p.stack.get('web') == 'nginx' else 'apache2.service - The Apache HTTP Server'}..."))
        day += DAY
    if kind in ("syslog", "messages", "kern") and start <= p.boot_ts < end:
        b = p.boot_ts
        out.append((b, "kernel", f"[    0.000000] {p.kernel_version_line}"))
        out.append((b, "kernel", f"[    0.000000] Command line: BOOT_IMAGE=/boot/vmlinuz-{p.kernel_release} ro"))
        out.append((b + 4, "systemd[1]", f"Hostname set to <{p.hostname}>."))
        out.append((b + 9, "systemd[1]", "Reached target multi-user.target - Multi-User System." if new_style else "Reached target Multi-User System."))
    out.sort(key=lambda e: e[0])
    return out


def kernel_noise(ctx: Ctx, r, ts: int, internet: bool) -> str:
    """One routine kernel message: firewall drops, perf throttling, link and audit notices."""
    p = ctx.p
    up = ts - p.boot_ts if ts >= p.boot_ts else ts - max(p.install_ts, p.boot_ts - 40 * DAY)
    ubuntu = "ID=ubuntu" in p.extra.get("os_release", "")
    if ubuntu and (internet or r.random() < 0.5):
        src = public_ip(r) if internet else p.peer_or_any("monitor").ip if p.peers else p.gateway
        port = r.pick([23, 445, 3389, 8080, 5900, 1433, 6379, 2323, 81, 8443])
        msg = (f"[UFW BLOCK] IN={p.nic} OUT= MAC={p.mac}:{r.hexstr(2)}:{r.hexstr(2)}:{r.hexstr(2)}:{r.hexstr(2)}:{r.hexstr(2)}:{r.hexstr(2)}:08:00 "
               f"SRC={src} DST={p.ip} LEN=44 TOS=0x00 PREC=0x00 TTL={r.randint(40, 250)} ID={r.randint(1, 65535)} PROTO=TCP "
               f"SPT={r.randint(1024, 65535)} DPT={port} WINDOW=1024 RES=0x00 SYN URGP=0")
    else:
        prog = r.pick(["cupsd", "tcpdump", "chronyd"])
        msg = r.pick([
            f"perf: interrupt took too long ({r.randint(2501, 3900)} > 2500), lowering kernel.perf_event_max_sample_rate to {r.randint(50, 79) * 1000}",
            f"kauditd_printk_skb: {r.randint(2, 40)} callbacks suppressed",
            f"audit: type=1400 audit({ts}.{r.randint(100, 999)}:{r.randint(100, 9000)}): apparmor=\"DENIED\" operation=\"open\" class=\"file\" profile=\"/usr/sbin/{prog}\" name=\"/proc/{r.randint(300, 9000)}/status\" pid={r.randint(300, 9000)} comm=\"{prog}\" requested_mask=\"r\" denied_mask=\"r\" fsuid=0 ouid=0",
            f"TCP: request_sock_TCP: Possible SYN flooding on port {r.pick([80, 443] if internet else [22])}. Sending cookies.  Check SNMP counters.",
            f"{p.nic}: renamed from eth0" if up < 30 else f"workqueue: drm_fb_helper_damage_work hogged CPU for >10000us {r.randint(4, 16)} times, consider switching to WQ_UNBOUND",
        ])
    if p.os_version in ("24.04", "12", "9") or p.flavour == "rhel":
        return msg
    return f"[{max(1, up):>6}.{r.randint(0, 999999):06d}] {msg}"


def top_up(ctx: Ctx, start: int, end: int, kind: str, need: int) -> list:
    """Entries a live log always has at any size: an admin login, cron runs or kernel notices near now."""
    p, r = ctx.p, ctx.rng.child(f"log-topup-{kind}-{start}")
    out: list = []
    span = max(600, end - start)
    if kind in ("auth", "secure"):
        u = p.admin()
        jump = (p.peer("jump") or p.peer("monitor") or (p.peers[0] if p.peers else None))
        src_ip = jump.ip if jump else p.gateway
        while len(out) < need:
            ts = end - r.randint(300, span - 60) if span > 600 else end - 300
            pid = _pid(ctx, ts)
            port = r.randint(40000, 65000)
            out.append((ts, f"sshd[{pid}]", f"Accepted publickey for {u.name} from {src_ip} port {port} ssh2: ED25519 {fingerprint(r)}"))
            out.append((ts, f"sshd[{pid}]", f"pam_unix(sshd:session): session opened for user {u.name}(uid={u.uid}) by (uid=0)"))
            t3 = min(end - 1, ts + r.randint(120, 1800))
            out.append((t3, f"sshd[{pid}]", f"Received disconnect from {src_ip} port {port}:11: disconnected by user"))
            out.append((t3, f"sshd[{pid}]", f"pam_unix(sshd:session): session closed for user {u.name}"))
    elif kind == "kern":
        for _ in range(need):
            ts = end - r.randint(60, span - 1)
            out.append((ts, "kernel", kernel_noise(ctx, r, ts, p.role in ("web-server", "mail-server"))))
    else:
        hour0 = end - end % 3600
        for k in range(need):
            ts = hour0 - k * 3600 + 17 * 60
            if ts >= end:
                ts -= 3600 * need
            if ts > start:
                out.append((ts, f"CRON[{_pid(ctx, ts)}]", "(root) CMD (   cd / && run-parts --report /etc/cron.hourly)" if p.flavour == "debian" else "(root) CMD (run-parts /etc/cron.hourly)"))
    return out


LIVE_MIN = 6


def render_lines(ctx: Ctx, evs: list, style: str) -> str:
    p = ctx.p
    z = p.zone
    lines = []
    for ts, proc, msg in evs:
        if style == "busybox":
            lines.append(f"{syslog_ts(z, ts, 'classic')} {p.hostname} {'authpriv.info' if 'sshd' in proc or 'sudo' in proc else 'cron.info' if 'CRON' in proc else 'daemon.info'} {proc}: {msg}")
        else:
            lines.append(f"{syslog_ts(z, ts, style)} {p.hostname} {proc}: {msg}")
    return "\n".join(lines) + ("\n" if lines else "")


def render(ctx: Ctx, profile: dict) -> None:
    p = ctx.p
    flav = p.flavour
    fmt = profile.get("log_format", "classic")
    style = "iso" if fmt == "iso" else "busybox" if fmt == "busybox" else "classic"
    if flav == "debian":
        files = [("syslog", "syslog"), ("auth.log", "auth"), ("kern.log", "kern")]
        owner, grp = ("syslog" if p.user("syslog") else "root"), "adm"
    elif flav == "rhel":
        files = [("messages", "messages"), ("secure", "secure"), ("cron", "cron")]
        owner, grp = "root", "root"
    else:
        files = [("messages", "messages"), ("auth.log", "auth")]
        owner, grp = "root", "root"
    if not p.group(grp):
        grp = "root"
    rot_hour, rot_min = (0, 0)
    for fname, kind in files:
        periods = 4 if flav != "alpine" else 2
        week = 7 * DAY
        # current file: since last rotation; older ones: one week each
        last_rot = ctx.clock.rotation(((p.now // DAY) - (p.now // DAY) // 7 * 7) or 7, rot_hour, rot_min)
        bounds = [(last_rot, p.now)]
        t = last_rot
        for i in range(periods):
            if t - week < p.install_ts:
                break
            bounds.append((t - week, t))
            t -= week
        for i, (a, b) in enumerate(bounds):
            evs = events(ctx, a, b, kind if kind != "cron" else "syslog")
            if i == 0 and len(evs) < LIVE_MIN:
                # a live log is never empty: smaller sizes only mean fewer lines
                evs = sorted(evs + top_up(ctx, a, b, kind if kind != "cron" else "syslog", LIVE_MIN - len(evs)), key=lambda e: e[0])
            text = render_lines(ctx, evs, style)
            mtime = (evs[-1][0] if evs else b - 60) if i == 0 else b - ctx.rng.randint(1, 30)
            if i == 0:
                path = f"/var/log/{fname}"
                ctx.file(path, text, 0o640, owner, grp, mtime=mtime, category="log")
            elif i == 1:
                ctx.file(f"/var/log/{fname}.1", text, 0o640, owner, grp, mtime=mtime, category="log")
            else:
                ctx.file(f"/var/log/{fname}.{i}.gz", gz(text, mtime), 0o640, owner, grp, mtime=mtime, category="log")
    # binary login records and other noise
    ctx.stub("/var/log/wtmp", 384 * ctx.rng.randint(40, 900), 0o664, "zero", "root", "utmp" if p.group("utmp") else "root", ctx.clock.recent(DAY), "log")
    ctx.stub("/var/log/btmp", 384 * ctx.rng.randint(0, 400), 0o660, "zero", "root", "utmp" if p.group("utmp") else "root", ctx.clock.recent(DAY), "log")
    ctx.stub("/var/log/lastlog", 292 * (max(u.uid for u in p.users if u.uid < 65000) + 1), 0o664, "zero", "root", "utmp" if p.group("utmp") else "root", ctx.clock.recent(DAY), "log")
    if flav == "debian":
        apt_history(ctx)
        ctx.dir("/var/log/journal/" + (ctx.tree.text("/etc/machine-id") or "0").strip(), 0o2755, "root", "systemd-journal" if p.group("systemd-journal") else "root")
        mid = (ctx.tree.text("/etc/machine-id") or "0").strip()
        ctx.stub(f"/var/log/journal/{mid}/system.journal", 8388608 * ctx.rng.randint(1, 8), 0o640, "zero", "root", "systemd-journal" if p.group("systemd-journal") else "root", ctx.clock.recent(300), "log")
        if p.cloud:
            ctx.file("/var/log/cloud-init.log", f"{p.zone.local(p.install_ts):%Y-%m-%d %H:%M:%S},123 - util.py[DEBUG]: Cloud-init v. 24.1.3 running 'init-local' at {p.zone.local(p.install_ts):%a, %d %b %Y %H:%M:%S} +0000. Up 5.12 seconds.\n"
                     f"{p.zone.local(p.install_ts + 20):%Y-%m-%d %H:%M:%S},532 - cc_set_hostname.py[DEBUG]: Setting the hostname to {p.hostname} ({p.hostname})\n", 0o640, "syslog" if p.user("syslog") else "root", "adm", p.install_ts + 60, "log")
    elif flav == "rhel":
        dnf_log(ctx)
    web_logs(ctx)
    mail_logs(ctx)


def apt_history(ctx: Ctx) -> None:
    p, r = ctx.p, ctx.rng.child("apt")
    z = p.zone
    pk = [n for n, _ in p.extra.get("packages", [])] + ["openssl", "libssl3", "tzdata", "curl", "libc6", "sudo", "vim", "linux-image-" + p.kernel_release]
    hist, term, dpkg = [], [], []
    for ts in p.updates:
        start = ts
        end = ts + r.randint(30, 400)
        user = r.pick(p.humans()).name if p.humans() else "root"
        up = r.subset(pk, r.randint(2, 8))
        hist.append(f"\nStart-Date: {z.local(start):%Y-%m-%d  %H:%M:%S}\nCommandline: apt upgrade -y\nRequested-By: {user} ({p.user(user).uid if p.user(user) else 0})\n"
                    f"Upgrade: {', '.join(f'{n}:amd64 ({r.randint(1, 9)}.{r.randint(0, 20)}-{r.randint(1, 5)}, {r.randint(1, 9)}.{r.randint(0, 20)}-{r.randint(1, 5)}ubuntu0.{r.randint(1, 4)})' for n in up)}\nEnd-Date: {z.local(end):%Y-%m-%d  %H:%M:%S}\n")
        for n in up:
            dpkg.append(f"{z.local(start + r.randint(5, 200)):%Y-%m-%d %H:%M:%S} upgrade {n}:amd64")
            dpkg.append(f"{z.local(start + r.randint(200, 300)):%Y-%m-%d %H:%M:%S} status installed {n}:amd64")
    recent = [u for u in p.updates if u > p.now - 35 * DAY]
    ctx.file("/var/log/apt/history.log", "".join(hist[-len(recent):] if recent else hist[-1:]), 0o644, mtime=max(p.updates[-1] + 400, p.install_ts), category="log")
    ctx.file("/var/log/dpkg.log", "\n".join(dpkg[-60:]) + "\n", 0o644, mtime=p.updates[-1] + 400, category="log")
    if len(hist) > 2:
        ctx.file("/var/log/apt/history.log.1.gz", gz("".join(hist[:-1]), p.updates[-2] + 600), 0o644, mtime=p.updates[-2] + 600, category="log")


def dnf_log(ctx: Ctx) -> None:
    p, r = ctx.p, ctx.rng.child("dnf")
    z = p.zone
    lines = []
    for ts in p.updates[-10:]:
        lines.append(f"{z.local(ts):%Y-%m-%dT%H:%M:%S%z} INFO --- logging initialized ---")
        lines.append(f"{z.local(ts + 2):%Y-%m-%dT%H:%M:%S%z} DDEBUG Command: dnf -y update ")
        lines.append(f"{z.local(ts + 40):%Y-%m-%dT%H:%M:%S%z} INFO Complete!")
    ctx.file("/var/log/dnf.log", "\n".join(lines) + "\n", 0o644, mtime=p.updates[-1] + 60, category="log")


def web_logs(ctx: Ctx) -> None:
    from honeyfs.data import USER_AGENTS
    p, r = ctx.p, ctx.rng.child("access")
    if p.role != "web-server":
        return
    logdir = p.extra.get("web_logdir", "/var/log/nginx")
    app = p.extra.get("app", "app")
    paths = ["/", "/login", "/favicon.ico", "/robots.txt", f"/api/{app}", "/static/css/site.css", "/static/js/app.js", "/dashboard",
             "/wp-login.php" if p.stack.get("app") == "wordpress" else "/account", "/health"]
    scans = ["/.env", "/wp-admin/setup-config.php", "/phpmyadmin/", "/.git/config", "/cgi-bin/luci/;stok=/locale", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "/actuator/health", "/server-status"]
    for idx, (a, b) in enumerate([(p.now - DAY, p.now), (p.now - 2 * DAY, p.now - DAY)]):
        lines = []
        for _ in range(ctx.size["log_lines"]):
            ts = r.randint(a, b)
            scan = r.random() < 0.12
            path = r.pick(scans) if scan else r.pick(paths)
            status = (404 if scan else r.pick([200, 200, 200, 304, 302, 200, 404]))
            ua = r.pick(USER_AGENTS).format(chrome=r.randint(118, 131), saf=r.randint(0, 6), ff=r.randint(115, 132), ios=r.randint(0, 6))
            if scan:
                ua = r.pick(["Mozilla/5.0 zgrab/0.x", "python-requests/2.31.0", "curl/8.4.0", "Go-http-client/1.1"])
            lines.append((ts, f"{public_ip(r)} - - [{p.zone.local(ts):%d/%b/%Y:%H:%M:%S %z}] \"GET {path} HTTP/1.1\" {status} {r.randint(150, 48000) if status == 200 else r.randint(0, 600)} \"-\" \"{ua}\""))
        lines.sort()
        text = "\n".join(l for _, l in lines) + "\n"
        own = ("www-data", "adm") if p.flavour == "debian" else ("root", "root")
        name = "access.log" if "nginx" in logdir or p.flavour == "debian" else "access_log"
        if idx == 0:
            ctx.file(f"{logdir}/{name}", text, 0o640, own[0], own[1] if p.group(own[1]) else "root", mtime=lines[-1][0], category="log")
        else:
            ctx.file(f"{logdir}/{name}.1", text, 0o640, own[0], own[1] if p.group(own[1]) else "root", mtime=lines[-1][0], category="log")
    err = "".join(f"{p.zone.local(t):%Y/%m/%d %H:%M:%S} [error] {r.randint(1000, 9000)}#0: *{r.randint(1, 99999)} open() \"/var/www/html{r.pick(scans)}\" failed (2: No such file or directory), client: {public_ip(r)}, server: {p.extra.get('site', p.fqdn)}\n"
                  for t in sorted(r.randint(p.now - DAY, p.now) for _ in range(12)))
    ctx.file(f"{logdir}/error.log" if "nginx" in logdir or p.flavour == "debian" else f"{logdir}/error_log", err, 0o640, mtime=p.now - r.randint(60, 3600), category="log")


def mail_logs(ctx: Ctx) -> None:
    p, r = ctx.p, ctx.rng.child("maillog")
    if p.role != "mail-server":
        return
    lines = []
    for _ in range(ctx.size["log_lines"]):
        ts = r.randint(p.now - 2 * DAY, p.now)
        qid = r.chars(10, "0123456789ABCDEF")
        e = r.pick(p.world.employees)
        ext = r.pick(p.world.customers + p.world.suppliers)
        lines.append((ts, f"postfix/smtpd[{_pid(ctx, ts)}]", f"{qid}: client={r.pick(['mail-' + public_ip(r).replace('.', '-') + '.outbound.protection.outlook.com', 'unknown'])}[{public_ip(r)}]"))
        lines.append((ts + 1, f"postfix/qmgr[{_pid(ctx, ts) // 7}]", f"{qid}: from=<{ext.email}>, size={r.randint(2000, 900000)}, nrcpt=1 (queue active)"))
        lines.append((ts + 2, f"postfix/local[{_pid(ctx, ts) + 3}]", f"{qid}: to=<{e.email}>, relay=local, delay=0.{r.randint(10, 99)}, status=sent (delivered to maildir)"))
    lines.sort()
    style = "iso" if p.os_version in ("24.04", "12") else "classic"
    text = "\n".join(f"{syslog_ts(p.zone, t, style)} {p.hostname} {proc}: {m}" for t, proc, m in lines) + "\n"
    ctx.file("/var/log/mail.log" if p.flavour == "debian" else "/var/log/maillog", text, 0o640, "syslog" if p.user("syslog") else "root", "adm" if p.group("adm") else "root", lines[-1][0], "log")
