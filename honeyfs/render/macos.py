"""macOS 14/15 laptops: /Applications, /Library, /System, /Users and /private/etc with plists."""
from __future__ import annotations

from xml.sax.saxutils import escape

from honeyfs import lures as L
from honeyfs.render.common import Ctx, stable_size
from honeyfs.timeline import DAY

APPS = [("Safari", "com.apple.Safari", "18.1", True), ("Slack", "com.tinyspeck.slackmacgap", "4.41.97", False),
        ("Visual Studio Code", "com.microsoft.VSCode", "1.95.3", False), ("iTerm", "com.googlecode.iterm2", "3.5.10", False),
        ("Docker", "com.docker.docker", "4.36.0", False), ("Google Chrome", "com.google.Chrome", "131.0.6778.86", False),
        ("Microsoft Outlook", "com.microsoft.Outlook", "16.91", False), ("1Password", "com.1password.1password", "8.10.54", False),
        ("zoom.us", "us.zoom.xos", "6.2.11", False), ("Postman", "com.postmanlabs.mac", "11.20.0", False)]

SYSTEM_USERS = [("nobody", -2, -2, "Unprivileged User", "/var/empty", "/usr/bin/false"), ("root", 0, 0, "System Administrator", "/var/root", "/bin/sh"),
                ("daemon", 1, 1, "System Services", "/var/root", "/usr/bin/false"), ("_uucp", 4, 4, "Unix to Unix Copy Protocol", "/var/spool/uucp", "/usr/sbin/uucico"),
                ("_taskgated", 13, 13, "Task Gate Daemon", "/var/empty", "/usr/bin/false"), ("_networkd", 24, 24, "Network Services", "/var/networkd", "/usr/bin/false"),
                ("_installassistant", 25, 25, "Install Assistant", "/var/empty", "/usr/bin/false"), ("_lp", 26, 26, "Printing Services", "/var/spool/cups", "/usr/bin/false"),
                ("_postfix", 27, 27, "Postfix Mail Server", "/var/spool/postfix", "/usr/bin/false"), ("_www", 70, 70, "World Wide Web Server", "/Library/WebServer", "/usr/bin/false"),
                ("_sshd", 75, 75, "sshd Privilege separation", "/var/empty", "/usr/bin/false"), ("_spotlight", 89, 89, "Spotlight", "/var/empty", "/usr/bin/false"),
                ("_softwareupdate", 200, 200, "Software Update Service", "/var/db/softwareupdate", "/usr/bin/false")]


def plist(d: dict) -> str:
    def val(v):
        if isinstance(v, bool):
            return "<true/>" if v else "<false/>"
        if isinstance(v, int):
            return f"<integer>{v}</integer>"
        if isinstance(v, dict):
            return "<dict>\n" + "".join(f"\t<key>{escape(k)}</key>\n\t{val(x)}\n" for k, x in v.items()) + "</dict>"
        if isinstance(v, list):
            return "<array>\n" + "".join(f"\t{val(x)}\n" for x in v) + "</array>"
        return f"<string>{escape(str(v))}</string>"
    return ('<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
            f'<plist version="1.0">\n{val(d)}\n</plist>\n')


def render(ctx: Ctx, profile: dict) -> None:
    p, r, t = ctx.p, ctx.rng.child("mac"), ctx.tree
    ins = ctx.clock.at_install
    root_o = (0, 0, "root", "wheel")
    admin_o = (0, 80, "root", "admin")
    for d in ["/Applications", "/Library", "/System/Library/CoreServices", "/Users", "/Users/Shared", "/Volumes", "/private/etc", "/private/var", "/private/tmp",
              "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/local", "/bin", "/sbin", "/opt", "/cores", "/Library/Preferences/SystemConfiguration"]:
        t.mkdirs(d, mode=0o755, own=root_o, mtime=ins())
    t.get("/Applications").gid, t.get("/Applications").group = 80, "admin"
    t.get("/private/tmp").mode = 0o1777
    for name, tgt in [("etc", "private/etc"), ("var", "private/var"), ("tmp", "private/tmp")]:
        t.add_link(f"/{name}", tgt, own=root_o, mtime=ins())
    t.add_file("/System/Library/CoreServices/SystemVersion.plist", plist({"BuildID": r.hexstr(8).upper() + "-" + r.hexstr(4).upper(), "ProductBuildVersion": p.extra["macos_build"],
               "ProductCopyright": "1983-2024 Apple Inc.", "ProductName": "macOS", "ProductUserVisibleVersion": p.point, "ProductVersion": p.point,
               "iOSSupportVersion": "18.1" if p.point.startswith("15") else "17.6"}), mode=0o644, own=root_o, mtime=p.extra["os_update_ts"] + r.randint(60, 1800), category="stock")
    admin = p.admin()
    computer = f"{admin.first}'s {p.extra['model_name']}"
    local = p.hostname
    t.add_file("/Library/Preferences/SystemConfiguration/preferences.plist", plist({"System": {"Network": {"HostNames": {"LocalHostName": local}},
               "System": {"ComputerName": computer, "HostName": f"{local}.{p.internal_domain}" if r.chance(0.3) else local}}}),
               mode=0o644, own=root_o, mtime=ctx.clock.config_edit(), category="system")
    passwd = "##\n# User Database\n#\n# Note that this file is consulted directly only when the system is running\n# in single-user mode.  At other times this information is provided by\n# Open Directory.\n#\n# See the opendirectoryd(8) man page for additional information about\n# Open Directory.\n##\n"
    passwd += "".join(f"{n}:*:{u}:{g}::0:0:{gc}:{h}:{s}\n" for n, u, g, gc, h, s in SYSTEM_USERS)
    t.add_file("/private/etc/passwd", passwd, mode=0o644, own=root_o, mtime=ctx.clock.package_build(p.install_ts), category="stock")
    t.add_file("/private/etc/hosts", "##\n# Host Database\n#\n# localhost is used to configure the loopback interface\n# when the system is booting.  Do not change this entry.\n##\n127.0.0.1\tlocalhost\n255.255.255.255\tbroadcasthost\n::1             localhost\n",
               mode=0o644, own=root_o, mtime=ctx.clock.package_build(p.install_ts), category="stock")
    t.add_file("/private/etc/shells", "# List of acceptable shells for chpass(1).\n# Ftpd will not allow users to connect who are not using\n# one of these shells.\n\n/bin/bash\n/bin/csh\n/bin/dash\n/bin/ksh\n/bin/sh\n/bin/tcsh\n/bin/zsh\n",
               mode=0o644, own=root_o, mtime=ctx.clock.package_build(p.install_ts), category="stock")
    t.add_file("/private/etc/ssh/sshd_config", "# This is the sshd server system-wide configuration file.  See\n# sshd_config(5) for more information.\n\nInclude /etc/ssh/sshd_config.d/*\n\n#PermitRootLogin prohibit-password\n#PasswordAuthentication yes\nKbdInteractiveAuthentication no\nUsePAM yes\nAcceptEnv LANG LC_*\nSubsystem\tsftp\t/usr/libexec/sftp-server\n",
               mode=0o644, own=root_o, mtime=ctx.clock.package_build(p.install_ts), category="stock")
    for n in ["zsh", "bash", "sh", "ls", "cat", "cp", "mv", "ps", "date", "chmod", "pwd"]:
        t.add_stub(f"/bin/{n}", stable_size(p.profile_id, n, 150000), mode=0o755, magic="macho", own=root_o, mtime=ctx.clock.package_build(), category="binary")
    for n in ["ssh", "git", "python3", "curl", "sudo", "uname", "sw_vers", "defaults", "security", "open"]:
        t.add_stub(f"/usr/bin/{n}", stable_size(p.profile_id, n, 170000), mode=0o4755 if n == "sudo" else 0o755, magic="macho", own=root_o, mtime=ctx.clock.package_build(), category="binary")
    for name, bid, ver, system in APPS:
        if not system and r.random() < 0.3:
            continue
        base = f"/Applications/{name}.app/Contents"
        o = root_o if system else (0, 80, "root", "admin")
        m = ctx.clock.update() if system else ctx.clock.working(admin.created)
        t.add_file(f"{base}/Info.plist", plist({"CFBundleExecutable": name, "CFBundleIdentifier": bid, "CFBundleName": name, "CFBundlePackageType": "APPL",
                   "CFBundleShortVersionString": ver, "CFBundleVersion": ver, "LSMinimumSystemVersion": "11.0"}), mode=0o644, own=o, mtime=m, category="stock")
        t.add_stub(f"{base}/MacOS/{name}", stable_size(p.profile_id, bid, 2500000), mode=0o755, magic="macho", own=o, mtime=m, category="binary")
    for u in p.humans():
        o = (u.uid, 20, u.name, "staff")
        home = u.home
        t.mkdirs(home, mode=0o750, own=o, mtime=u.created)
        for d in ["Desktop", "Documents", "Downloads", "Movies", "Music", "Pictures", "Public", "Library/Preferences", "Library/Application Support", "Library/Keychains", ".ssh"]:
            t.mkdirs(f"{home}/{d}", mode=0o700 if d in (".ssh", "Library/Keychains") else 0o755 if d == "Public" else 0o700, own=o, mtime=u.created + r.randint(10, 900))
        t.add_file(f"{home}/.zshrc", 'export PATH="/opt/homebrew/bin:$PATH"\neval "$(/opt/homebrew/bin/brew shellenv)"\nalias ll="ls -la"\n', mode=0o644, own=o, mtime=ctx.clock.working(u.created), category="user")
        hist = []
        peers = p.peers
        cmds = ["git status", "git pull", "brew update", "brew upgrade", "docker compose up -d", "code .", "ls -la", "cd ~/Projects", "npm run dev", "python3 -m pytest"]
        cmds += [f"ssh {u.name}@{h.fqdn}" for h in peers[:3]]
        for i in range({"small": 30, "medium": 100, "large": 300}[p.size]):
            ts = ctx.clock.working(u.created)
            hist.append((ts, r.pick(cmds)))
        hist.sort()
        t.add_file(f"{home}/.zsh_history", "".join(f": {ts}:0;{c}\n" for ts, c in hist), mode=0o600, own=o, mtime=hist[-1][0], category="user")
        t.add_file(f"{home}/.gitconfig", f"[user]\n\tname = {u.full}\n\temail = {u.email}\n[init]\n\tdefaultBranch = main\n", mode=0o644, own=o, mtime=ctx.clock.working(u.created), category="user")
        t.add_stub(f"{home}/Library/Keychains/login.keychain-db", r.randint(40000, 400000), mode=0o600, magic="zero", own=o, mtime=ctx.clock.recent(DAY), category="runtime")
        priv, pub = L.ed25519_keypair(r.child(f"k-{u.name}"), u.email)
        m = ctx.clock.working(u.created)
        ctx.lure(f"{home}/.ssh/id_ed25519", priv, "ssh-private-key", {"owner": u.name, "public": pub.split()[1]}, mode=0o600, user="root", mtime=m)
        e = t.get(f"{home}/.ssh/id_ed25519")
        e.uid, e.gid, e.owner, e.group = o
        t.add_file(f"{home}/.ssh/id_ed25519.pub", pub, mode=0o644, own=o, mtime=m, category="user")
        ak, sk, can = ctx.lures.aws("aws-credentials")
        t.add_file(f"{home}/.aws/credentials", f"[default]\naws_access_key_id = {ak}\naws_secret_access_key = {sk}\n", mode=0o600, own=o, mtime=ctx.clock.working(u.created), category="lure")
        ctx.lures.record(f"{home}/.aws/credentials", "aws-credentials", {"aws_access_key_id": ak, "aws_secret_access_key": sk}, can)
        from honeyfs.sources import gitrepo, org_hosts
        for pr in r.subset(p.world.projects, ctx.size["projects"]):
            gitrepo.build(t, f"{home}/Projects/{pr.name.lower()}", p.world, r.child(f"g-{pr.code}"), ctx.lures, pr, lambda e, o=o: o, org_hosts(p.world, p.peers))
        for kind, name in [("notes", "Notes.md"), ("meeting", "1-1 notes.txt")]:
            spec = ctx.doc(f"{home}/Documents/{name}", kind, u, f"{kind} kept by {u.full}")
            ctx.docs[-1][1]["own"] = o
        for i in range(r.randint(3, 10)):
            ts = ctx.clock.working(u.created)
            nm = r.pick([f"Screenshot {p.zone.local(ts):%Y-%m-%d at %H.%M.%S}.png", f"IMG_{r.randint(1000, 9999)}.HEIC", f"invoice-{r.randint(1000, 9999)}.pdf", "Docker.dmg", f"{r.pick(p.world.projects).name} diagram.png" if p.world.projects else "diagram.png"])
            t.add_stub(f"{home}/{'Desktop' if nm.startswith('Screenshot') else 'Downloads'}/{nm}", r.randint(80000, 9000000), mode=0o644, magic="zero", own=o, mtime=ts, category="user")
    t.mkdirs("/private/var/log", mode=0o755, own=root_o, mtime=ins())
    t.add_file("/private/var/log/install.log", "".join(f"{p.zone.local(ts):%Y-%m-%d %H:%M:%S%z} {p.hostname} softwareupdated[{r.randint(300, 900)}]: SUOSUServiceDaemon: Install of macOS {ver} completed\n" for ts, ver in p.extra["os_history"][-3:]),
               mode=0o640, own=admin_o, mtime=p.extra["os_history"][-1][0] + 900 if p.extra["os_history"] else p.extra["os_update_ts"], category="log")
