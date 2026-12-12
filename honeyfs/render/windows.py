"""Windows Server 2019/2022 and Windows 10/11: a plausible C:\\ drive without a registry."""
from __future__ import annotations

from honeyfs import lures as L
from honeyfs.render.common import Ctx, stable_size
from honeyfs.sources import org_hosts
from honeyfs.sources.share import ShareBuilder
from honeyfs.timeline import DAY

SYSTEM = (0, 0, "NT AUTHORITY\\SYSTEM", "NT AUTHORITY\\SYSTEM")
TI = (0, 0, "NT SERVICE\\TrustedInstaller", "NT SERVICE\\TrustedInstaller")
ADMINS = (0, 0, "BUILTIN\\Administrators", "BUILTIN\\Administrators")

SYS32 = [("ntoskrnl.exe", 11534672), ("kernel32.dll", 774480), ("kernelbase.dll", 3965552), ("ntdll.dll", 2168024),
         ("cmd.exe", 323584), ("conhost.exe", 1053696), ("svchost.exe", 57344), ("lsass.exe", 89432), ("services.exe", 744448),
         ("winlogon.exe", 908800), ("explorer.exe", 5488640), ("notepad.exe", 201216), ("net.exe", 57344), ("net1.exe", 175104),
         ("ipconfig.exe", 35328), ("whoami.exe", 77824), ("tasklist.exe", 106496), ("schtasks.exe", 248320), ("reg.exe", 81920),
         ("certutil.exe", 1653760), ("wbem\\WMIC.exe", 571392), ("mstsc.exe", 1404928), ("taskmgr.exe", 1458176),
         ("user32.dll", 1876408), ("advapi32.dll", 725208), ("ws2_32.dll", 435728), ("crypt32.dll", 1557280),
         ("WindowsPowerShell\\v1.0\\powershell.exe", 452608), ("OpenSSH\\ssh.exe", 1110016), ("robocopy.exe", 136192)]


def _crlf(s: str) -> str:
    return s.replace("\r\n", "\n").replace("\n", "\r\n")


def render(ctx: Ctx, profile: dict) -> None:
    p, r = ctx.p, ctx.rng.child("win")
    t = ctx.tree
    domain_joined = bool(profile.get("server")) or r.chance(0.7)
    nb_domain = p.org_short.upper() + ("CORP" if r.chance(0.4) else "")
    p.extra["ad_domain"] = p.internal_domain
    p.extra["netbios_domain"] = nb_domain
    p.extra["domain_joined"] = domain_joined
    ins = ctx.clock.at_install
    build_ts = p.install_ts - r.randint(30, 200) * DAY

    def own_user(u):
        dom = nb_domain if domain_joined else p.hostname
        return (0, 0, f"{dom}\\{u.name}", f"{dom}\\Domain Users" if domain_joined else f"{p.hostname}\\None")

    def tf(path, text, owner=ADMINS, mtime=None, cat="config", attrs=None, raw=False):
        data = text if raw or isinstance(text, bytes) else _crlf(text)
        return t.add_file(path, data, mode=0o644, own=owner, mtime=mtime if mtime is not None else ins(), category=cat, attrs=attrs or [])

    def td(path, owner=SYSTEM, mtime=None, attrs=None):
        return t.mkdirs(path, mode=0o755, own=owner, mtime=mtime if mtime is not None else ins(), attrs=attrs or [])

    for d in ["/Windows", "/Windows/System32", "/Windows/SysWOW64", "/Windows/Temp", "/Windows/Logs", "/Windows/Fonts",
              "/Windows/WinSxS", "/Windows/servicing", "/Windows/Panther", "/Windows/debug", "/Windows/INF",
              "/Program Files", "/Program Files/Common Files", "/Program Files/Windows Defender", "/Program Files/WindowsPowerShell",
              "/Program Files/Internet Explorer", "/Program Files (x86)", "/Program Files (x86)/Common Files",
              "/ProgramData", "/ProgramData/Microsoft/Windows/Start Menu/Programs", "/Users", "/Users/Public", "/PerfLogs"]:
        td(d, TI if d.startswith(("/Windows", "/Program Files")) else SYSTEM)
    t.get("/ProgramData").attrs = ["hidden"]
    td("/Users/Default", SYSTEM, attrs=["hidden"])
    td("/Users/Default/AppData/Local", SYSTEM, attrs=[])
    t.add_stub("/Users/Default/NTUSER.DAT", 262144, mode=0o644, magic="regf", own=SYSTEM, mtime=build_ts, category="system")
    t.get("/Users/Default/NTUSER.DAT").attrs = ["hidden"]
    for d in ["Desktop", "Documents", "Downloads", "Music", "Pictures", "Videos"]:
        td(f"/Users/Public/{d}", SYSTEM, attrs=["readonly"])
        tf(f"/Users/Public/{d}/desktop.ini", f"[.ShellClassInfo]\nLocalizedResourceName=@%SystemRoot%\\system32\\shell32.dll,-{21800 + len(d)}\n", SYSTEM, build_ts, "stock", ["hidden", "system"])
    for name, size in SYS32:
        t.add_stub(f"/Windows/System32/{name.replace(chr(92), '/')}", stable_size(p.profile_id, name, size), mode=0o755, magic="pe", own=TI, mtime=ctx.clock.package_build(), category="binary")
    for name in ["explorer.exe", "notepad.exe", "regedit.exe", "HelpPane.exe"]:
        t.add_stub(f"/Windows/{name}", stable_size(p.profile_id, "w" + name, 400000), mode=0o755, magic="pe", own=TI, mtime=ctx.clock.package_build(), category="binary")
    tf("/Windows/win.ini", "; for 16-bit app support\n[fonts]\n[extensions]\n[mci extensions]\n[files]\n[Mail]\nMAPI=1\n", TI, build_ts, "stock")
    tf("/Windows/system.ini", "; for 16-bit app support\n[386Enh]\nwoafont=dosapp.fon\nEGA80WOA.FON=EGA80WOA.FON\nEGA40WOA.FON=EGA40WOA.FON\nCGA80WOA.FON=CGA80WOA.FON\nCGA40WOA.FON=CGA40WOA.FON\n\n[drivers]\nwave=mmdrv.dll\ntimer=timer.drv\n\n[mci]\n", TI, build_ts, "stock")
    hosts = ("# Copyright (c) 1993-2009 Microsoft Corp.\n#\n# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.\n#\n"
             "# This file contains the mappings of IP addresses to host names. Each\n# entry should be kept on an individual line. The IP address should\n"
             "# be placed in the first column followed by the corresponding host name.\n# The IP address and the host name should be separated by at least one\n# space.\n#\n"
             "# Additionally, comments (such as these) may be inserted on individual\n# lines or following the machine name denoted by a '#' symbol.\n#\n# For example:\n#\n"
             "#      102.54.94.97     rhino.acme.com          # source server\n#       38.25.63.10     x.acme.com              # x client host\n\n"
             "# localhost name resolution is handled within DNS itself.\n#\t127.0.0.1       localhost\n#\t::1             localhost\n")
    edited = False
    if p.peers and r.chance(0.4):
        h = r.pick(p.peers)
        hosts += f"{h.ip}\t{h.fqdn}\n"
        edited = True
    tf("/Windows/System32/drivers/etc/hosts", hosts, ADMINS if edited else TI, ctx.clock.config_edit() if edited else build_ts, "config" if edited else "stock")
    for f in ["networks", "protocol", "services", "lmhosts.sam"]:
        tf(f"/Windows/System32/drivers/etc/{f}", f"# Copyright (c) 1993-1999 Microsoft Corp.\n#\n# This file contains {f} definitions for TCP/IP.\n", TI, build_ts, "stock")
    z = p.zone
    tf("/Windows/Panther/setupact.log", "".join(f"{z.local(ins()):%Y-%m-%d %H:%M:%S}, Info                  {m}\n" for m in
                                               [f"[setup.exe] Setup version: 10.0.{p.extra['build']}.1", "[setup.exe] Running Setup in OOBE mode",
                                                f"[Shell] Computer name set to {p.hostname}", "[setup.exe] Setup completed successfully"]), SYSTEM, ins(), "system")
    if domain_joined:
        dc = p.peer_or_any("dc")
        tf("/Windows/debug/netsetup.log", f"{z.local(p.install_ts + 3600):%m/%d/%Y %H:%M:%S}:{r.randint(100, 999)} -----------------------------------------------------------------\n"
                                          f"{z.local(p.install_ts + 3600):%m/%d/%Y %H:%M:%S}:{r.randint(100, 999)} NetpDoDomainJoin\n"
                                          f"{z.local(p.install_ts + 3601):%m/%d/%Y %H:%M:%S}:{r.randint(100, 999)} NetpDoDomainJoin: using new computer names\n"
                                          f"{z.local(p.install_ts + 3601):%m/%d/%Y %H:%M:%S}:{r.randint(100, 999)} NetpGetNewMachineName: NetBios Name: {p.hostname.upper()}\n"
                                          f"{z.local(p.install_ts + 3602):%m/%d/%Y %H:%M:%S}:{r.randint(100, 999)} NetpJoinDomainOnDs: NetpGetDcName returned: 0x0, DC: \\\\{dc.fqdn}\n"
                                          f"{z.local(p.install_ts + 3605):%m/%d/%Y %H:%M:%S}:{r.randint(100, 999)} NetpJoinDomainOnDs: Domain: {p.internal_domain}\n"
                                          f"{z.local(p.install_ts + 3610):%m/%d/%Y %H:%M:%S}:{r.randint(100, 999)} NetpDoDomainJoin: status: 0x0\n", SYSTEM, p.install_ts + 3610, "system")
    tf("/Windows/WindowsUpdate.log", "Windows Update logs are now generated using ETW (Event Tracing for Windows).\nPlease run the Get-WindowsUpdateLog PowerShell command to convert ETW traces into a readable WindowsUpdate.log.\n\nFor more information, please visit https://go.microsoft.com/fwlink/?LinkId=518345\n", SYSTEM, ctx.clock.update(), "stock")
    for i in range(r.randint(2, 6)):
        t.add_stub(f"/Windows/Logs/CBS/CbsPersist_{z.local(p.updates[min(i, len(p.updates) - 1)]):%Y%m%d%H%M%S}.cab", r.randint(900000, 9000000), mode=0o644, magic="zero", own=TI, mtime=p.updates[min(i, len(p.updates) - 1)], category="log")
    t.add_stub("/Windows/Logs/CBS/CBS.log", r.randint(2000000, 40000000), mode=0o644, magic="zero", own=TI, mtime=ctx.clock.recent(DAY), category="log")
    t.add_stub("/pagefile.sys", (p.mem_kb // 1024 // 1024 + 1) * 1073741824 // 2, mode=0o644, magic="zero", own=SYSTEM, mtime=p.boot_ts, category="runtime")
    t.get("/pagefile.sys").attrs = ["hidden", "system"]
    t.add_stub("/DumpStack.log.tmp", 8192, mode=0o644, magic="zero", own=SYSTEM, mtime=p.boot_ts, category="runtime")
    t.get("/DumpStack.log.tmp").attrs = ["hidden", "system"]
    # applications
    apps = [("Program Files/7-Zip/7z.exe", 545280), ("Program Files/Notepad++/notepad++.exe", 8146944)]
    if not profile.get("server"):
        apps += [("Program Files/Google/Chrome/Application/chrome.exe", 3121152), ("Program Files/Microsoft Office/root/Office16/WINWORD.EXE", 1638320),
                 ("Program Files/Microsoft Office/root/Office16/EXCEL.EXE", 66001840), ("Program Files/Microsoft Office/root/Office16/OUTLOOK.EXE", 43260864)]
    else:
        apps += [("Program Files/VMware/VMware Tools/vmtoolsd.exe", 98088)] if p.virt == "vmware" else []
    for path, size in apps:
        if r.chance(0.85):
            t.add_stub("/" + path, stable_size(p.profile_id, path, size), mode=0o755, magic="pe", own=ADMINS, mtime=ctx.clock.update(), category="binary")
    # users
    if profile.get("server"):
        admin_prof = "Administrator"
        td(f"/Users/{admin_prof}", (0, 0, f"{p.hostname}\\Administrator", f"{p.hostname}\\None"), ins())
        profile_dirs(ctx, f"/Users/{admin_prof}", (0, 0, f"{p.hostname}\\Administrator", f"{p.hostname}\\None"), p.install_ts)
        hist = "\n".join(r.sample(["Get-Service | Where-Object Status -eq 'Running'", "Install-WindowsFeature -Name Web-Server -IncludeManagementTools",
                                   "Get-NetIPAddress", f"Test-NetConnection {p.peer_or_any('dc').fqdn} -Port 389", "Restart-Computer",
                                   "Get-EventLog -LogName System -Newest 50", "ipconfig /all", "sconfig"], 5)) + "\n"
        tf(f"/Users/{admin_prof}/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt", hist,
           (0, 0, f"{p.hostname}\\Administrator", f"{p.hostname}\\None"), ctx.clock.working(p.install_ts, p.install_ts + 20 * DAY), "user")
    for u in p.humans():
        o = own_user(u)
        home = f"/Users/{u.name}"
        td(home, o, u.created)
        profile_dirs(ctx, home, o, u.created)
        hist = powershell_history(ctx, u)
        e = tf(f"{home}/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt", hist, o, ctx.clock.recent(6 * DAY), "lure" if "-Password" in hist or "ConvertTo-SecureString" in hist else "user")
        if e.category == "lure":
            ctx.lures.record(e.path, "powershell-history", {"user": u.name})
        tf(f"{home}/.gitconfig", f"[user]\n\tname = {u.full}\n\temail = {u.email}\n[core]\n\tautocrlf = true\n", o, ctx.clock.working(u.created), "user") if r.chance(0.6) else None
        for i, kind in enumerate(["notes", "meeting", "handover"][: max(1, ctx.size["docs"] // 6)]):
            name = {"notes": "Notes.txt", "meeting": f"Meeting notes {z.local(ctx.clock.recent(40 * DAY)):%d-%m-%Y}.txt", "handover": "Handover.txt"}[kind]
            ctx.doc(f"{home}/Documents/{name}", kind, u, f"{kind} kept by {u.full}", eol="\r\n", facts={"unit": "service"})
            ctx.docs[-1][1]["own"] = o
        for i in range(r.randint(2, 6)):
            ts = ctx.clock.working(u.created)
            nm = r.pick(["Teams_windows_x64.exe", "AcroRdrDC2400220759_en_US.exe", f"invoice_{r.randint(1000, 9999)}.pdf", "putty-64bit-0.81-installer.msi",
                         f"export_{z.local(ts):%Y%m%d}.csv", "VSCodeUserSetup-x64-1.92.2.exe", f"{p.org.split()[0]} org chart.pdf"])
            t.add_stub(f"{home}/Downloads/{nm}", r.randint(20000, 120000000), mode=0o644, magic="pe" if nm.endswith((".exe", ".msi")) else "zero", own=o, mtime=ts, category="user")
        if p.role == "dev-workstation":
            from honeyfs.sources import gitrepo
            for pr in r.subset(p.world.projects, ctx.size["projects"]):
                gitrepo.build(t, f"{home}/source/repos/{pr.name}", p.world, r.child(f"git-{pr.code}"), ctx.lures, pr, lambda e, o=o: o, org_hosts(p.world, p.peers))
            ak, sk, can = ctx.lures.aws("aws-credentials")
            tf(f"{home}/.aws/credentials", f"[default]\naws_access_key_id = {ak}\naws_secret_access_key = {sk}\n", o, ctx.clock.working(u.created), "lure")
            ctx.lures.record(f"{home}/.aws/credentials", "aws-credentials", {"aws_access_key_id": ak, "aws_secret_access_key": sk}, can)
            priv, pub = L.ed25519_keypair(r.child(f"k-{u.name}"), f"{u.name}@{p.hostname}")
            tf(f"{home}/.ssh/id_ed25519", priv, o, ctx.clock.working(u.created), "lure", raw=True)
            tf(f"{home}/.ssh/id_ed25519.pub", pub, o, ctx.clock.working(u.created), "user", raw=True)
            ctx.lures.record(f"{home}/.ssh/id_ed25519", "ssh-private-key", {"owner": u.name, "public": pub.split()[1]})
    role_files(ctx, profile, tf, td, own_user, nb_domain)


def profile_dirs(ctx: Ctx, home: str, o: tuple, created: int) -> None:
    t = ctx.tree
    for d in ["Desktop", "Documents", "Downloads", "Music", "Pictures", "Videos", "Favorites", "Links", "Contacts", "Saved Games", "Searches",
              "AppData/Local/Temp", "AppData/Local/Microsoft/Windows", "AppData/LocalLow", "AppData/Roaming/Microsoft/Windows/Recent"]:
        t.mkdirs(f"{home}/{d}", mode=0o755, own=o, mtime=created + ctx.rng.randint(5, 600))
    t.get(f"{home}/AppData").attrs = ["hidden"]
    for d in ["Desktop", "Documents", "Downloads", "Music", "Pictures", "Videos"]:
        t.add_file(f"{home}/{d}/desktop.ini", _crlf(f"[.ShellClassInfo]\nLocalizedResourceName=@%SystemRoot%\\system32\\shell32.dll,-{21769 + len(d)}\nIconResource=%SystemRoot%\\system32\\imageres.dll,-{100 + len(d)}\n").encode("utf-16"),
                   mode=0o644, own=o, mtime=created + 30, category="stock", attrs=["hidden", "system"])
    t.add_stub(f"{home}/NTUSER.DAT", 262144 * ctx.rng.randint(4, 24), mode=0o644, magic="regf", own=o, mtime=ctx.clock.recent(DAY), category="runtime")
    t.get(f"{home}/NTUSER.DAT").attrs = ["hidden"]


def powershell_history(ctx: Ctx, u) -> str:
    p, r = ctx.p, ctx.rng.child(f"ps-{u.name}")
    peers = p.peers or []
    cmds = ["Get-ChildItem", "ipconfig /all", "Get-Process | Sort-Object CPU -Descending | Select-Object -First 10", "whoami /groups",
            "Get-ADUser -Filter * | Measure-Object", "gpupdate /force", "Get-Service | Where-Object Status -eq 'Stopped'", "Get-Volume", "Clear-Host"]
    if peers:
        h = r.pick(peers)
        cmds += [f"Enter-PSSession -ComputerName {h.fqdn}", f"Test-NetConnection {h.name} -Port 3389", f"mstsc /v:{h.name}", f"ping {h.fqdn}"]
    out = [r.pick(cmds) for _ in range({"small": 20, "medium": 60, "large": 200}[p.size])]
    if r.chance(0.6) and peers:
        pw = ctx.lures.password(p)
        h = r.pick(peers)
        line = f"$cred = New-Object System.Management.Automation.PSCredential('{p.extra.get('netbios_domain', p.hostname)}\\svc_{h.key}', (ConvertTo-SecureString '{pw}' -AsPlainText -Force))"
        out.insert(r.randint(0, len(out)), line)
        out.insert(min(len(out), out.index(line) + 1), f"Invoke-Command -ComputerName {h.fqdn} -Credential $cred -ScriptBlock {{ Get-Service }}")
    return "\n".join(out) + "\n"


def role_files(ctx: Ctx, profile: dict, tf, td, own_user, nb_domain: str) -> None:
    p, r, t = ctx.p, ctx.rng.child("winrole"), ctx.tree
    z = p.zone
    pw = ctx.lures.password(p)
    if profile.get("server") and r.chance(0.6):
        enc = L.unattend_password(pw)
        xml = (f'<?xml version="1.0" encoding="utf-8"?>\n<unattend xmlns="urn:schemas-microsoft-com:unattend">\n  <settings pass="oobeSystem">\n'
               f'    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">\n'
               f'      <UserAccounts>\n        <AdministratorPassword>\n          <Value>{enc}</Value>\n          <PlainText>false</PlainText>\n        </AdministratorPassword>\n      </UserAccounts>\n'
               f'      <ComputerName>{p.hostname}</ComputerName>\n      <TimeZone>{"GMT Standard Time" if p.region == "uk" else "AUS Eastern Standard Time" if p.region == "au" else "Eastern Standard Time"}</TimeZone>\n'
               f'      <RegisteredOrganization>{p.org}</RegisteredOrganization>\n    </component>\n  </settings>\n</unattend>\n')
        tf("/Windows/Panther/unattend.xml", xml, SYSTEM, p.install_ts, "lure")
        ctx.lures.record("/Windows/Panther/unattend.xml", "unattend-admin-password", {"password": pw, "encoded": enc})
    if p.role == "web-server":
        app = p.extra.setdefault("app", r.pick(["portal", "intranet", "booking", "orders"]))
        for d in ["/inetpub/wwwroot", "/inetpub/logs/LogFiles/W3SVC1", "/inetpub/custerr/en-US", "/inetpub/temp", "/inetpub/history"]:
            td(d, SYSTEM)
        tf("/inetpub/wwwroot/iisstart.htm", "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\">\n<html xmlns=\"http://www.w3.org/1999/xhtml\">\n<head>\n<meta http-equiv=\"Content-Type\" content=\"text/html; charset=iso-8859-1\" />\n<title>IIS Windows Server</title>\n</head>\n<body>\n<div id=\"container\">\n<a href=\"http://go.microsoft.com/fwlink/?linkid=66138&amp;clcid=0x409\"><img src=\"iisstart.png\" alt=\"IIS\" width=\"960\" height=\"600\" /></a>\n</div>\n</body>\n</html>\n", TI, p.install_ts, "stock")
        site = f"/inetpub/{app}"
        db = p.peer_or_any("db")
        dbuser = f"{app}_app"
        cs = f"Server={db.fqdn};Database={app.capitalize()}Prod;User Id={dbuser};Password={pw};TrustServerCertificate=True"
        wc = (f'<?xml version="1.0" encoding="utf-8"?>\n<configuration>\n  <connectionStrings>\n    <add name="DefaultConnection" connectionString="{cs}" providerName="System.Data.SqlClient" />\n  </connectionStrings>\n'
              f'  <appSettings>\n    <add key="SmtpServer" value="{p.peer_or_any("mail").fqdn}" />\n    <add key="Environment" value="Production" />\n  </appSettings>\n'
              f'  <system.web>\n    <compilation targetFramework="4.8" />\n    <customErrors mode="RemoteOnly" />\n  </system.web>\n</configuration>\n')
        tf(f"{site}/web.config", wc, ADMINS, ctx.clock.config_edit(), "lure")
        ctx.lures.record(f"{site}/web.config", "connection-string", {"connection_string": cs, "password": pw})
        t.add_stub(f"{site}/bin/{app.capitalize()}.Web.dll", r.randint(200000, 4000000), mode=0o644, magic="pe", own=ADMINS, mtime=ctx.clock.recent(20 * DAY), category="user")
        tf(f"{site}/Default.aspx", f"<%@ Page Language=\"C#\" AutoEventWireup=\"true\" CodeBehind=\"Default.aspx.cs\" Inherits=\"{app.capitalize()}.Web._Default\" %>\n", ADMINS, ctx.clock.recent(60 * DAY), "user")
        for i in range(3):
            ts = p.now - i * DAY
            d = z.local(ts)
            lines = ["#Software: Microsoft Internet Information Services 10.0", "#Version: 1.0", f"#Date: {d:%Y-%m-%d} 00:00:00",
                     "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken"]
            from honeyfs.render.common import public_ip
            for _ in range(ctx.size["log_lines"] // 3):
                tt = r.randint(ts - DAY, ts)
                lines.append(f"{z.local(tt):%Y-%m-%d %H:%M:%S} {p.ip} GET {r.pick(['/', '/Account/Login', '/api/orders', '/Content/site.css', '/favicon.ico'])} - 443 - {public_ip(r)} Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64) - {r.pick([200, 200, 302, 404])} 0 0 {r.randint(5, 900)}")
            tf(f"/inetpub/logs/LogFiles/W3SVC1/u_ex{d:%y%m%d}.log", "\n".join(sorted(lines[4:], key=lambda l: l[:19]) and lines[:4] + sorted(lines[4:])) + "\n", SYSTEM, ts, "log")
    if p.role == "database-server":
        inst = profile.get("sql_instance", "MSSQL15.MSSQLSERVER")
        base = f"/Program Files/Microsoft SQL Server/{inst}/MSSQL"
        for d in ["DATA", "Log", "Backup", "Binn"]:
            td(f"{base}/{d}", ADMINS)
        t.add_stub(f"{base}/Binn/sqlservr.exe", stable_size(p.profile_id, "sqlservr", 450000), mode=0o755, magic="pe", own=ADMINS, mtime=ctx.clock.update(), category="binary")
        dbs = [f"{r.pick(['CRM', 'Finance', 'HR', 'Orders', 'Reporting'])}Prod", "ReportServer", "ReportServerTempDB"]
        for db in ["master", "model", "msdb", "tempdb"] + dbs:
            t.add_stub(f"{base}/DATA/{db}.mdf", r.randint(8, 4000) * 1048576, mode=0o644, magic="zero", own=(0, 0, "NT SERVICE\\MSSQLSERVER", "NT SERVICE\\MSSQLSERVER"), mtime=ctx.clock.recent(DAY), category="runtime")
            t.add_stub(f"{base}/DATA/{db}_log.ldf", r.randint(1, 900) * 1048576, mode=0o644, magic="zero", own=(0, 0, "NT SERVICE\\MSSQLSERVER", "NT SERVICE\\MSSQLSERVER"), mtime=ctx.clock.recent(DAY), category="runtime")
        for i in range(r.randint(3, 7)):
            ts = ctx.clock.rotation(i + 1, 1, 30)
            t.add_stub(f"{base}/Backup/{dbs[0]}_{z.local(ts):%Y%m%d}.bak", r.randint(100, 9000) * 1048576, mode=0o644, magic="zero", own=(0, 0, "NT SERVICE\\MSSQLSERVER", "NT SERVICE\\MSSQLSERVER"), mtime=ts, category="runtime")
        sapw = ctx.lures.password(p)
        bk = p.peer_or_any("backup").name
        script = (f"# Nightly copy of SQL backups to {bk}\n$ErrorActionPreference = 'Stop'\n"
                  f"sqlcmd -S localhost -U sa -P '{sapw}' -Q \"BACKUP DATABASE [{dbs[0]}] TO DISK = N'D:\\Backup\\{dbs[0]}.bak' WITH COMPRESSION\"\n"
                  f"robocopy 'C:\\Program Files\\Microsoft SQL Server\\{inst}\\MSSQL\\Backup' \\\\{bk}\\sql$ /MIR /R:2\n")
        tf("/Scripts/Backup-Databases.ps1", script, ADMINS, ctx.clock.config_edit(), "lure")
        ctx.lures.record("/Scripts/Backup-Databases.ps1", "sql-sa-password", {"user": "sa", "password": sapw})
        tf(f"{base}/Log/ERRORLOG", f"{z.local(p.boot_ts):%Y-%m-%d %H:%M:%S}.{r.randint(10, 99)} Server      Microsoft {profile.get('sql_product', 'SQL Server 2019')} (RTM-CU{r.randint(10, 28)}) (KB{r.randint(5000000, 5040000)}) - 15.0.{r.randint(4000, 4400)}.{r.randint(1, 9)} (X64)\n"
                                    f"{z.local(p.boot_ts + 2):%Y-%m-%d %H:%M:%S}.{r.randint(10, 99)} Server      Server process ID is {r.randint(1000, 9000)}.\n"
                                    f"{z.local(p.boot_ts + 3):%Y-%m-%d %H:%M:%S}.{r.randint(10, 99)} Server      The service account is 'NT Service\\MSSQLSERVER'.\n"
                                    + "".join(f"{z.local(ts):%Y-%m-%d %H:%M:%S}.{r.randint(10, 99)} Logon       Login failed for user 'sa'. Reason: Password did not match that for the login provided. [CLIENT: {r.pick([h.ip for h in p.peers] or [p.gateway])}]\n" for ts in sorted(ctx.clock.recent(5 * DAY) for _ in range(6))),
           (0, 0, "NT SERVICE\\MSSQLSERVER", "NT SERVICE\\MSSQLSERVER"), ctx.clock.recent(3600), "log")
    if p.role == "file-server":
        def own_emp(e, dept):
            return (0, 0, f"{nb_domain}\\{e.username}", f"{nb_domain}\\{dept}")
        sb = ShareBuilder(t, "/Shares", p.world, r.child("share"), ctx.lures, org_hosts(p.world, p.peers), own_emp, ctx.size, windows=True,
                          start=p.install_ts)
        sb.build()
    if p.role == "domain-controller":
        dom = p.internal_domain
        for f, size in [("ntds.dit", r.randint(30, 400) * 1048576), ("edb.log", 10485760), ("edb.chk", 8192), ("temp.edb", 2162688)]:
            t.add_stub(f"/Windows/NTDS/{f}", size, mode=0o644, magic="zero", own=SYSTEM, mtime=ctx.clock.recent(600), category="runtime")
        gpos = ["{31B2F340-016D-11D2-945F-00C04FB984F9}", "{6AC1786C-016F-11D2-945F-00C04FB984F9}"] + ["{" + r.uuid4().upper() + "}" for _ in range(r.randint(2, 5))]
        for g in gpos:
            base = f"/Windows/SYSVOL/domain/Policies/{g}"
            tf(f"{base}/GPT.INI", f"[General]\nVersion={r.randint(1, 90)}\ndisplayName=New Group Policy Object\n", SYSTEM, ctx.clock.config_edit(), "system")
            td(f"{base}/Machine", SYSTEM)
            td(f"{base}/User", SYSTEM)
        fs = p.peer_or_any("fs")
        logon = f"@echo off\nREM Drive mappings for {p.org}\nnet use H: \\\\{fs.name}\\home\\%USERNAME% /persistent:no\nnet use S: \\\\{fs.name}\\Shares /persistent:no\nnet use P: \\\\{fs.name}\\Projects /persistent:no\n"
        if r.chance(0.5):
            logon += f"REM printer install account\nnet use \\\\{fs.name}\\print$ /user:{nb_domain}\\svc_print {pw}\n"
            ctx.lures.record("/Windows/SYSVOL/domain/scripts/logon.bat", "logon-script-password", {"user": f"{nb_domain}\\svc_print", "password": pw})
        tf("/Windows/SYSVOL/domain/scripts/logon.bat", logon, ADMINS, ctx.clock.config_edit(), "config")
        t.add_link("/Windows/SYSVOL/sysvol/" + dom, "/Windows/SYSVOL/domain", own=SYSTEM, mtime=p.install_ts)
        tf("/Windows/debug/dcpromo.log", f"{z.local(p.install_ts + 7200):%m/%d/%Y %H:%M:%S} [INFO] Promotion request for domain controller of new forest\n{z.local(p.install_ts + 7201):%m/%d/%Y %H:%M:%S} [INFO] DnsDomainName  {dom}\n{z.local(p.install_ts + 7201):%m/%d/%Y %H:%M:%S} [INFO] FlatDomainName  {nb_domain}\n{z.local(p.install_ts + 7900):%m/%d/%Y %H:%M:%S} [INFO] The attempted domain controller operation has completed\n", SYSTEM, p.install_ts + 7900, "system")
    if p.role == "ci-server":
        home = "/ProgramData/Jenkins/.jenkins"
        tf(f"{home}/config.xml", f"<?xml version='1.1' encoding='UTF-8'?>\n<hudson>\n  <version>2.462.3</version>\n  <numExecutors>{p.cores}</numExecutors>\n  <useSecurity>true</useSecurity>\n</hudson>\n", SYSTEM, ctx.clock.config_edit())
        tf(f"{home}/secrets/initialAdminPassword", r.hexstr(32) + "\n", SYSTEM, p.install_ts + 3600, "lure")
        ctx.lures.record(f"{home}/secrets/initialAdminPassword", "jenkins-initial-admin", {})
        for job in r.sample(["build-web", "build-api", "deploy-uat", "nightly-tests"], 3):
            tf(f"{home}/jobs/{job}/config.xml", f"<?xml version='1.1' encoding='UTF-8'?>\n<project>\n  <description>{job}</description>\n  <builders>\n    <hudson.tasks.BatchFile>\n      <command>msbuild {p.extra.get('app', 'App')}.sln /p:Configuration=Release\r\nrobocopy bin\\Release \\\\{p.peer_or_any('web').name}\\deploy$ /MIR</command>\n    </hudson.tasks.BatchFile>\n  </builders>\n</project>\n", SYSTEM, ctx.clock.recent(30 * DAY))
