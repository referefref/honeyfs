"""Android 13/14 phones: system partitions, app sandboxes with SQLite databases, and shared storage.

Layout follows a real device: /system, /vendor, /data/data/<package> with
databases and shared_prefs owned by per-app uids (10xxx), /data/media/0 as the
storage behind /sdcard and /storage/emulated/0.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import sqlite3
import tempfile

from honeyfs import lures as L
from honeyfs.render.common import Ctx, stable_size
from honeyfs.sources import mail as mailsrc
from honeyfs.timeline import DAY

APPS = [
    ("com.android.providers.contacts", "system"), ("com.android.providers.telephony", "system"),
    ("com.google.android.apps.messaging", "messaging"), ("com.google.android.gm", "email"),
    ("com.android.chrome", "browser"), ("com.whatsapp", "chat"), ("org.telegram.messenger", "chat"),
    ("com.microsoft.office.outlook", "email"), ("com.microsoft.teams", "chat"), ("com.azure.authenticator", "mfa"),
    ("com.google.android.apps.authenticator2", "mfa"), ("com.microsoft.windowsintune.companyportal", "mdm"),
    ("com.slack", "chat"), ("com.google.android.apps.maps", "maps"), ("com.spotify.music", "media"),
]


def _sqlite(statements: list) -> bytes:
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    try:
        con = sqlite3.connect(path)
        for sql, rows in statements:
            if rows is None:
                con.execute(sql)
            else:
                con.executemany(sql, rows)
        con.commit()
        con.close()
        with open(path, "rb") as f:
            return f.read()
    finally:
        os.remove(path)


def render(ctx: Ctx, profile: dict) -> None:
    p, r, t = ctx.p, ctx.rng.child("android"), ctx.tree
    a = p.extra["android"]
    org = p.world
    owner_emp = org.by_username(p.admin().name) or org.employees[0]
    ins = ctx.clock.at_install
    root = (0, 0, "root", "root")
    system = (1000, 1000, "system", "system")
    shell = (2000, 2000, "shell", "shell")
    media_rw = (1023, 1023, "media_rw", "media_rw")
    build_ts = p.install_ts - r.randint(20, 90) * DAY
    for d in ["/system/app", "/system/priv-app", "/system/bin", "/system/lib64", "/system/framework", "/system/etc",
              "/vendor/bin", "/vendor/etc", "/vendor/lib64", "/product/app", "/apex", "/odm", "/proc", "/sys", "/dev", "/mnt", "/storage"]:
        t.mkdirs(d, mode=0o755, own=root, mtime=build_ts)
    t.mkdirs("/data", mode=0o771, own=system, mtime=ins())
    for d in ["/data/app", "/data/data", "/data/system", "/data/misc/wifi", "/data/media/0", "/data/user", "/data/local/tmp"]:
        t.mkdirs(d, mode=0o771, own=system if d != "/data/local/tmp" else shell, mtime=ins())
    t.add_link("/sdcard", "/storage/self/primary", own=root, mtime=build_ts)
    t.add_link("/storage/emulated/0", "/data/media/0", own=root, mtime=p.boot_ts)
    t.add_link("/storage/self/primary", "/storage/emulated/0", own=root, mtime=p.boot_ts)
    t.add_link("/data/user/0", "/data/data", own=root, mtime=ins())
    for n, size in [("app_process64", 28000), ("sh", 300000), ("toybox", 2200000), ("toolbox", 180000), ("linker64", 1700000),
                    ("servicemanager", 120000), ("surfaceflinger", 3400000), ("adbd", 900000), ("logcat", 160000), ("pm", 1200), ("am", 1200)]:
        t.add_stub(f"/system/bin/{n}", stable_size(p.profile_id, n, size), mode=0o755, magic="elf", own=(0, 2000, "root", "shell"), mtime=build_ts, category="binary")
    for n in ["ls", "cat", "ps", "id", "uname", "getprop", "ifconfig", "netstat", "df", "mount", "ping"]:
        t.add_link(f"/system/bin/{n}", "toybox", own=root, mtime=build_ts)
    fp = p.extra["fingerprint"]
    bd = dt.datetime.fromtimestamp(build_ts, tz=dt.timezone.utc)
    prop = (f"# begin common build properties\nro.system.build.date={bd:%a %b %d %H:%M:%S UTC %Y}\nro.system.build.date.utc={build_ts}\n"
            f"ro.system.build.fingerprint={fp}\nro.system.build.id={p.extra['build_id']}\nro.system.build.tags=release-keys\nro.system.build.type=user\n"
            f"ro.system.build.version.incremental={p.extra['incremental']}\nro.system.build.version.release={p.point}\nro.system.build.version.sdk={p.extra['sdk']}\n"
            f"# end common build properties\nro.build.id={p.extra['build_id']}\nro.build.display.id={p.extra['build_id']}\nro.build.version.incremental={p.extra['incremental']}\n"
            f"ro.build.version.sdk={p.extra['sdk']}\nro.build.version.release={p.point}\nro.build.version.release_or_codename={p.point}\n"
            f"ro.build.version.security_patch={p.extra['patch']}\nro.build.date={bd:%a %b %d %H:%M:%S UTC %Y}\nro.build.date.utc={build_ts}\n"
            f"ro.build.type=user\nro.build.user=android-build\nro.build.host={r.pick(['abfarm-release-2004-0153', 'abfarm-release-rbe-64-00035', 'SWDK6807'])}\nro.build.tags=release-keys\n"
            f"ro.build.flavor={a['product']}-user\nro.product.system.brand={a['brand']}\nro.product.system.device={a['device']}\nro.product.system.manufacturer={a['manufacturer']}\n"
            f"ro.product.system.model={a['model']}\nro.product.system.name={a['product']}\nro.build.fingerprint={fp}\nro.product.cpu.abilist=arm64-v8a\n")
    t.add_file("/system/build.prop", prop, mode=0o600, own=root, mtime=build_ts, category="stock")
    t.add_file("/vendor/build.prop", f"ro.vendor.build.fingerprint={fp}\nro.product.vendor.brand={a['brand']}\nro.product.vendor.device={a['device']}\nro.product.vendor.manufacturer={a['manufacturer']}\nro.product.vendor.model={a['model']}\nro.vendor.build.security_patch={p.extra['patch']}\n",
               mode=0o600, own=root, mtime=build_ts, category="stock")
    t.add_file("/system/etc/hosts", "127.0.0.1       localhost\n::1             ip6-localhost\n", mode=0o644, own=root, mtime=build_ts, category="stock")
    e = t.add_file("/proc/version", p.kernel_version_line or f"Linux version {p.kernel_release} (build-user@build-host) (Android (8508608, based on r450784e) clang version 14.0.7) #1 SMP PREEMPT {bd:%a %b %d %H:%M:%S UTC %Y}\n", mode=0o444, own=root, mtime=p.now, category="proc")
    e.size = 0
    # packages ------------------------------------------------------------
    chosen = [x for x in APPS if x[1] == "system" or r.chance(0.75)]
    pkgs_list = ""
    uid = 10100
    app_uid = {}
    for pkg, kind in chosen:
        if kind == "system":
            u = 10000 + r.randint(10, 90)
        else:
            u = uid
            uid += r.randint(1, 9)
        app_uid[pkg] = u
        pkgs_list += f"{pkg} {u} 0 /data/user/0/{pkg} {'platform:privapp' if kind == 'system' else 'default'}:targetSdkVersion={p.extra['sdk']} 3003 0 {r.randint(100, 9999)} 1 com.android.vending\n"
        o = (u, u, f"u0_a{u - 10000}", f"u0_a{u - 10000}")
        inst = ins() if kind == "system" else ctx.clock.working(p.install_ts, p.now - 5 * DAY)
        t.mkdirs(f"/data/data/{pkg}", mode=0o700, own=o, mtime=inst)
        for sub in ["databases", "shared_prefs", "files", "cache"]:
            t.mkdirs(f"/data/data/{pkg}/{sub}", mode=0o771, own=o, mtime=ctx.clock.recent(10 * DAY))
        if kind != "system":
            t.add_stub(f"/data/app/~~{r.chars(22, L.ALNUM + '_-')}==/{pkg}-{r.chars(22, L.ALNUM + '_-')}==/base.apk", r.randint(15, 180) * 1048576, mode=0o644, magic="zip", own=system, mtime=inst, category="binary")
    t.add_file("/data/system/packages.list", pkgs_list, mode=0o640, own=(1000, 1032, "system", "package_info"), mtime=ctx.clock.recent(3 * DAY), category="system")
    p.extra["android_app_uid"] = app_uid

    def own_app(pkg):
        u = app_uid[pkg]
        return (u, u, f"u0_a{u - 10000}", f"u0_a{u - 10000}")

    colleagues = r.subset([e for e in org.employees if e.id != owner_emp.id], min(30, len(org.employees) - 1))
    # contacts
    contacts_rows = [(i + 1, e.full, e.mobile, e.email, org.name) for i, e in enumerate(colleagues)]
    contacts_rows += [(len(contacts_rows) + i + 1, c.contact, c.phone, c.email, c.name) for i, c in enumerate(r.subset(org.customers, 5))]
    db = _sqlite([("CREATE TABLE raw_contacts (_id INTEGER PRIMARY KEY, display_name TEXT, phone TEXT, email TEXT, company TEXT)", None),
                  ("INSERT INTO raw_contacts VALUES (?,?,?,?,?)", contacts_rows)])
    t.add_file("/data/data/com.android.providers.contacts/databases/contacts2.db", db, mode=0o660, own=own_app("com.android.providers.contacts"), mtime=ctx.clock.recent(2 * DAY), category="user")
    calls = []
    for i in range(r.randint(20, 80)):
        c = r.pick(colleagues)
        ts = ctx.clock.working(p.now - 60 * DAY)
        calls.append((i + 1, c.mobile, ts * 1000, r.randint(0, 1800), r.pick([1, 2, 3]), c.full))
    calls.sort(key=lambda x: x[2])
    t.add_file("/data/data/com.android.providers.contacts/databases/calllog.db",
               _sqlite([("CREATE TABLE calls (_id INTEGER PRIMARY KEY, number TEXT, date INTEGER, duration INTEGER, type INTEGER, name TEXT)", None),
                        ("INSERT INTO calls VALUES (?,?,?,?,?,?)", calls)]), mode=0o660, own=own_app("com.android.providers.contacts"), mtime=calls[-1][2] // 1000, category="user")
    sms = []
    lines = ["Running 10 mins late", "Can you send me the {project} status report?", "Call me when you're out of the meeting",
             "Is the VPN down for you too?", "Thanks, got it", "Meeting moved to 2pm", "{customer} called, can you ring them back?", "Your verification code is {code}"]
    for i in range(r.randint(25, 90)):
        c = r.pick(colleagues)
        ts = ctx.clock.working(p.now - 90 * DAY)
        body = r.pick(lines).format(project=r.pick(org.projects).name if org.projects else "project", customer=r.pick(org.customers).name if org.customers else "the customer", code=r.randint(100000, 999999))
        sms.append((i + 1, r.randint(1, 30), c.mobile, ts * 1000, r.pick([1, 2]), body, 1))
    sms.sort(key=lambda x: x[3])
    t.add_file("/data/data/com.android.providers.telephony/databases/mmssms.db",
               _sqlite([("CREATE TABLE sms (_id INTEGER PRIMARY KEY, thread_id INTEGER, address TEXT, date INTEGER, type INTEGER, body TEXT, read INTEGER)", None),
                        ("INSERT INTO sms VALUES (?,?,?,?,?,?,?)", sms)]), mode=0o660, own=own_app("com.android.providers.telephony"), mtime=sms[-1][3] // 1000, category="user")
    if "com.android.chrome" in app_uid:
        hist = []
        urls = [f"https://intranet.{org.domain}/", f"https://{org.domain}/", "https://outlook.office.com/mail/", f"https://vpn.{org.domain}/",
                "https://www.bbc.co.uk/news" if p.region == "uk" else "https://www.abc.net.au/news" if p.region == "au" else "https://www.nytimes.com/",
                "https://github.com/", "https://www.google.com/search?q=" + r.pick(["train+times", "weather", "reset+authenticator+app", "expense+policy"])]
        for i in range(r.randint(30, 120)):
            ts = ctx.clock.working(p.now - 45 * DAY)
            u = r.pick(urls)
            hist.append((i + 1, u, u.split("/")[2], (ts + 11644473600) * 1000000, r.randint(1, 20)))
        t.add_file("/data/data/com.android.chrome/app_chrome/Default/History",
                   _sqlite([("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, last_visit_time INTEGER, visit_count INTEGER)", None),
                            ("INSERT INTO urls VALUES (?,?,?,?,?)", hist)]), mode=0o600, own=own_app("com.android.chrome"), mtime=ctx.clock.recent(DAY), category="user")
    for chat in [x for x in ("com.whatsapp", "org.telegram.messenger", "com.microsoft.teams", "com.slack") if x in app_uid][:2]:
        msgs = []
        for i in range(r.randint(40, 200)):
            c = r.pick(colleagues[:8])
            ts = ctx.clock.working(p.now - 120 * DAY)
            pr = r.pick(org.projects) if org.projects else None
            body = r.pick([f"Have you seen the latest on {pr.name if pr else 'the project'}?", "I've put it on the share", "Can we move our 1:1?",
                           f"{r.pick(org.customers).name if org.customers else 'They'} signed!", "Lunch?", "On my way", "Who has the admin password for the router?",
                           f"Check the {pr.code if pr else ''} folder on the Projects share"])
            msgs.append((i + 1, c.mobile.replace(" ", ""), c.full, ts * 1000, r.pick([0, 1]), body))
        msgs.sort(key=lambda x: x[3])
        name = {"com.whatsapp": "msgstore.db", "org.telegram.messenger": "cache4.db", "com.microsoft.teams": "SkypeTeams.db", "com.slack": "org_messages.db"}[chat]
        t.add_file(f"/data/data/{chat}/databases/{name}", _sqlite([("CREATE TABLE messages (_id INTEGER PRIMARY KEY, remote_jid TEXT, sender TEXT, timestamp INTEGER, from_me INTEGER, data TEXT)", None),
                                                                     ("INSERT INTO messages VALUES (?,?,?,?,?,?)", msgs)]), mode=0o660, own=own_app(chat), mtime=msgs[-1][3] // 1000, category="user")
    # email account config (lure)
    mail_pkg = next((x for x in ("com.microsoft.office.outlook", "com.google.android.gm") if x in app_uid), None)
    if mail_pkg:
        host = p.peer_or_any("mail").fqdn if p.peers else f"mail.{org.domain}"
        pw = ctx.lures.password(p)
        xml = (f"<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n<map>\n    <string name=\"account_email\">{owner_emp.email}</string>\n"
               f"    <string name=\"imap_host\">{host}</string>\n    <int name=\"imap_port\" value=\"993\" />\n    <string name=\"smtp_host\">{host}</string>\n"
               f"    <string name=\"imap_password\">{pw}</string>\n    <boolean name=\"sync_enabled\" value=\"true\" />\n</map>\n")
        t.add_file(f"/data/data/{mail_pkg}/shared_prefs/accounts.xml", xml, mode=0o660, own=own_app(mail_pkg), mtime=ctx.clock.working(p.install_ts), category="lure")
        ctx.lures.record(f"/data/data/{mail_pkg}/shared_prefs/accounts.xml", "email-account", {"email": owner_emp.email, "host": host, "password": pw})
    mfa_pkg = next((x for x in ("com.google.android.apps.authenticator2", "com.azure.authenticator") if x in app_uid), None)
    if mfa_pkg:
        rows = []
        for i, (issuer, acct) in enumerate([(org.short_name + " VPN", owner_emp.email), ("Microsoft", owner_emp.email), ("GitHub", owner_emp.username), ("AWS", f"{owner_emp.username}@{org.org_short}-prod")]):
            secret = r.chars(32, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
            rows.append((i + 1, f"{issuer}:{acct}", secret, 0, issuer))
            ctx.lures.record(f"/data/data/{mfa_pkg}/databases/databases", "totp-secret", {"issuer": issuer, "account": acct, "secret": secret})
        t.add_file(f"/data/data/{mfa_pkg}/databases/databases", _sqlite([("CREATE TABLE accounts (_id INTEGER PRIMARY KEY, email TEXT, secret TEXT, counter INTEGER, issuer TEXT)", None),
                                                                           ("INSERT INTO accounts VALUES (?,?,?,?,?)", rows)]), mode=0o660, own=own_app(mfa_pkg), mtime=ctx.clock.working(p.install_ts), category="lure")
    if "com.microsoft.windowsintune.companyportal" in app_uid:
        t.add_file("/data/data/com.microsoft.windowsintune.companyportal/shared_prefs/enrollment.xml",
                   f"<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n<map>\n    <string name=\"tenant\">{org.domain}</string>\n    <string name=\"upn\">{owner_emp.email}</string>\n    <string name=\"device_id\">{r.uuid4()}</string>\n    <long name=\"enrolled_at\" value=\"{p.install_ts * 1000}\" />\n</map>\n",
                   mode=0o660, own=own_app("com.microsoft.windowsintune.companyportal"), mtime=p.install_ts + 3600, category="user")
    # Wi-Fi (lure)
    ssid = f"{org.short_name.split()[0]}-Staff"
    psk = r.pick(org.passwords) + str(r.randint(10, 99))
    home_ssid = r.pick(["VM" + str(r.randint(1000000, 9999999)), "BT-" + r.chars(6, "ABCDEFGHJKLMNPQRSTUVWXYZ"), "TP-Link_" + r.hexstr(4).upper(), "NETGEAR" + str(r.randint(10, 99))])
    wifi = (f"<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n<WifiConfigStoreData>\n<int name=\"Version\" value=\"3\" />\n<NetworkList>\n"
            + "".join(f"<Network>\n<WifiConfiguration>\n<string name=\"ConfigKey\">&quot;{s}&quot;WPA_PSK</string>\n<string name=\"SSID\">&quot;{s}&quot;</string>\n<string name=\"PreSharedKey\">&quot;{k}&quot;</string>\n</WifiConfiguration>\n</Network>\n"
                      for s, k in [(ssid, psk), (home_ssid, r.chars(12, "abcdefghjkmnpqrstuvwxyz23456789"))])
            + "</NetworkList>\n</WifiConfigStoreData>\n")
    t.add_file("/data/misc/apexdata/com.android.wifi/WifiConfigStore.xml", wifi, mode=0o600, own=system, mtime=ctx.clock.working(p.install_ts), category="lure")
    ctx.lures.record("/data/misc/apexdata/com.android.wifi/WifiConfigStore.xml", "wifi-psk", {"ssid": ssid, "psk": psk})
    t.add_file("/data/system/users/0/settings_secure.xml", f"<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>\n<settings version=\"{p.extra['sdk']}\">\n  <setting id=\"1\" name=\"android_id\" value=\"{r.hexstr(16)}\" package=\"android\" />\n  <setting id=\"2\" name=\"bluetooth_name\" value=\"{a['model']}\" package=\"android\" />\n</settings>\n",
               mode=0o600, own=system, mtime=ctx.clock.recent(5 * DAY), category="system")
    # shared storage ------------------------------------------------------
    sd = "/data/media/0"
    for d in ["DCIM/Camera", "Download", "Documents", "Pictures/Screenshots", "Music", "Movies", "Android/data", "Android/media/com.whatsapp/WhatsApp/Media/WhatsApp Images", "Android/media/com.whatsapp/WhatsApp/Media/WhatsApp Documents"]:
        t.mkdirs(f"{sd}/{d}", mode=0o2770, own=media_rw, mtime=ctx.clock.recent(10 * DAY))
    for i in range(r.randint(10, 40)):
        ts = ctx.clock.working(p.install_ts) if r.chance(0.7) else r.randint(p.install_ts, p.now)
        dname = p.zone.local(ts)
        t.add_stub(f"{sd}/DCIM/Camera/PXL_{dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc):%Y%m%d_%H%M%S}{r.randint(100, 999)}.jpg" if a["brand"] == "google" else f"{sd}/DCIM/Camera/{dname:%Y%m%d_%H%M%S}.jpg",
                   r.randint(1500000, 6500000), mode=0o660, magic="jpeg", own=media_rw, mtime=ts, category="user")
    for i in range(r.randint(2, 8)):
        ts = ctx.clock.working(p.install_ts)
        t.add_stub(f"{sd}/Pictures/Screenshots/Screenshot_{p.zone.local(ts):%Y%m%d-%H%M%S}.png", r.randint(200000, 1500000), mode=0o660, magic="png", own=media_rw, mtime=ts, category="user")
    from honeyfs.sources import office
    for pr in r.subset(org.projects, 2):
        ts = ctx.clock.working(pr.start_ts)
        lead = org.emp(pr.lead_id) or owner_emp
        data = office.pdf(f"{pr.name} status report", office.wrap(f"{pr.name} status report\n\nPrepared by {lead.full}\nStatus: {r.pick(['Green', 'Amber'])}"), lead.full, "Microsoft Word for Microsoft 365", ts, ts + 300)
        t.add_file(f"{sd}/Download/{pr.name} status report.pdf", data, mode=0o660, own=media_rw, mtime=ts + 400, category="doc")
    data = office.docx("Expenses", [("Title", "Expenses claim"), ("", owner_emp.full), ("", f"Department: {owner_emp.dept}")], owner_emp.full, owner_emp.full, org.name, ctx.clock.working(p.install_ts), ctx.clock.recent(30 * DAY))
    t.add_file(f"{sd}/Documents/Expenses claim.docx", data, mode=0o660, own=media_rw, mtime=ctx.clock.recent(30 * DAY), category="doc")
    t.mkdirs("/data/local/tmp", mode=0o771, own=shell, mtime=ctx.clock.recent(60 * DAY))
