"""Embedded BusyBox devices: SOHO routers and IP cameras."""
from __future__ import annotations

from honeyfs import lures as L
from honeyfs.render import sysinfo
from honeyfs.render.binaries import BUSYBOX_APPLETS, BUSYBOX_SBIN, BUSYBOX_USR_BIN
from honeyfs.render.common import Ctx, public_ip, stable_size
from honeyfs.timeline import DAY


def render(ctx: Ctx, profile: dict) -> None:
    p, r = ctx.p, ctx.rng.child("bb")
    fw = p.extra["firmware_ts"]
    router = profile.get("device") == "router"
    for d in ["/bin", "/sbin", "/usr/bin", "/usr/sbin", "/lib", "/etc", "/dev", "/proc", "/sys", "/tmp", "/var", "/mnt", "/root", "/www" if router else "/var/www"]:
        ctx.dir(d, mtime=fw + r.randint(0, 600))
    ctx.dir("/tmp", 0o1777, mtime=ctx.clock.recent(600))
    ctx.link("/var/run", "/tmp/run" if router else "/tmp")
    ctx.link("/var/log", "/tmp/log" if router else "/tmp/log")
    ctx.dir("/tmp/log", mtime=ctx.clock.recent(300))
    ctx.dir("/tmp/run", mtime=p.boot_ts)
    bb = p.extra["busybox"]
    pid = f"{p.profile_id}-{bb}"
    ctx.stub("/bin/busybox", stable_size(pid, "busybox", 380000 if router else 520000), 0o755, "elf", mtime=fw)
    for a in BUSYBOX_APPLETS:
        ctx.link(f"/bin/{a}", "busybox", mtime=fw)
    for a in BUSYBOX_USR_BIN:
        ctx.link(f"/usr/bin/{a}", "../../bin/busybox", mtime=fw)
    for a in BUSYBOX_SBIN:
        ctx.link(f"/sbin/{a}", "../bin/busybox", mtime=fw)
    libc = p.extra["libc"]
    if "musl" in libc:
        ctx.stub("/lib/libc.so", stable_size(pid, "musl", 600000), 0o755, "elf", mtime=fw)
        ctx.link(f"/lib/ld-musl-{'mipsel' if 'mips' in p.machine else 'armhf'}.so.1", "libc.so", mtime=fw)
    else:
        ctx.stub(f"/lib/libuClibc-{libc.split()[1]}.so", stable_size(pid, "uclibc", 330000), 0o755, "elf", mtime=fw)
        ctx.link("/lib/libc.so.0", f"libuClibc-{libc.split()[1]}.so", mtime=fw)
    ctx.stub("/usr/sbin/dropbear", stable_size(pid, "dropbear", 260000), 0o755, "elf", mtime=fw)
    for name in ["dbclient", "dropbearkey"]:
        ctx.link(f"/usr/bin/{name}", "../sbin/dropbear", mtime=fw)
    ctx.stub("/usr/sbin/httpd" if router else "/usr/sbin/httpd", stable_size(pid, "httpd", 90000), 0o755, "elf", mtime=fw)
    banner = (f"\n\nBusyBox v{bb} ({p.extra['busybox_build']}) built-in shell (ash)\n\n")
    ctx.file("/etc/banner", banner, mtime=fw, category="stock")
    ctx.file("/etc/hostname", p.hostname + "\n", mtime=p.install_ts, category="system")
    ctx.file("/etc/hosts", f"127.0.0.1 localhost\n{p.ip} {p.hostname}\n", mtime=p.install_ts, category="system")
    ctx.file("/etc/passwd", "".join(f"{u.name}:x:{u.uid}:{u.gid}:{u.gecos}:{u.home}:{u.shell}\n" for u in p.users), mtime=p.install_ts, category="system")
    ctx.file("/etc/shadow", "".join(f"{u.name}:{u.pw_hash}:{p.install_ts // DAY}:0:99999:7:::\n" for u in p.users), 0o600, mtime=p.install_ts, category="system")
    ctx.file("/etc/group", "".join(f"{g.name}:x:{g.gid}:{','.join(g.members)}\n" for g in p.groups), mtime=fw, category="system")
    ctx.file("/etc/shells", "/bin/ash\n/bin/sh\n", mtime=fw, category="stock")
    ctx.file("/etc/profile", f"[ -f /etc/banner ] && cat /etc/banner\nexport PATH=/usr/sbin:/usr/bin:/sbin:/bin\nexport HOME=$(grep -e \"^${{USER:-root}}:\" /etc/passwd | cut -d \":\" -f 6)\nexport PS1='\\u@\\h:\\w\\$ '\n", mtime=fw, category="stock")
    ctx.file("/etc/inittab", "::sysinit:/etc/init.d/rcS S boot\n::shutdown:/etc/init.d/rcS K shutdown\nttyS0::askfirst:/bin/ash --login\n", mtime=fw, category="stock")
    ctx.file("/etc/init.d/rcS", "#!/bin/sh\n# Copyright (C) 2006 OpenWrt.org\n\nrun_scripts() {\n\tfor i in /etc/rc.d/$1*; do\n\t\t[ -x $i ] && $i $2 2>&1\n\tdone\n}\n\nLOGGER=\"cat\"\n[ -x /usr/bin/logger ] && LOGGER=\"logger -s -p 6 -t sysinit\"\n\nrun_scripts \"$1\" \"$2\" | $LOGGER\n", 0o755, mtime=fw, category="stock")
    ctx.file("/etc/resolv.conf", "".join(f"nameserver {d}\n" for d in p.dns), mtime=p.boot_ts + 20, category="runtime")
    ctx.file("/etc/TZ", "GMT0BST,M3.5.0/1,M10.5.0\n" if p.region == "uk" else "UTC0\n", mtime=p.install_ts, category="config")
    ctx.file("/etc/version", f"{p.extra['fw_version']}\n", mtime=fw, category="stock")
    if router:
        wan = public_ip(r)
        ssid = f"{p.org_short.upper()}-{r.pick(['Office', 'Staff', 'WiFi', 'Corp'])}" if r.chance(0.5) else f"{p.extra.get('model', 'Router')}-{p.mac[-5:].replace(':', '').upper()}"
        psk = r.pick(p.extra["passwords"]) + str(r.randint(10, 99))
        admin_pw = r.pick(p.extra["passwords"])
        ctx.file("/etc/config/network", f"\nconfig interface 'loopback'\n\toption device 'lo'\n\toption proto 'static'\n\toption ipaddr '127.0.0.1'\n\toption netmask '255.0.0.0'\n\nconfig interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '{p.ip}'\n\toption netmask '255.255.255.0'\n\nconfig interface 'wan'\n\toption device 'eth0.2'\n\toption proto '{r.pick(['dhcp', 'pppoe'])}'\n",
                 mtime=ctx.clock.config_edit(), category="config")
        ctx.lure("/etc/config/wireless", f"\nconfig wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption network 'lan'\n\toption mode 'ap'\n\toption ssid '{ssid}'\n\toption encryption 'psk2'\n\toption key '{psk}'\n",
                 "wifi-psk", {"ssid": ssid, "psk": psk}, mode=0o600, mtime=ctx.clock.config_edit())
        ctx.lure("/etc/config/httpd", f"config httpd\n\toption port '80'\n\toption admin_user 'admin'\n\toption admin_password '{admin_pw}'\n\toption remote_mgmt '0'\n",
                 "router-admin", {"user": "admin", "password": admin_pw}, mode=0o600, mtime=ctx.clock.config_edit())
        leases = "".join(f"{p.now + r.randint(3600, 40000)} {r.pick(['a4:83:e7', '3c:22:fb', 'f0:18:98', 'dc:a6:32'])}:{r.hexstr(2)}:{r.hexstr(2)}:{r.hexstr(2)} {'.'.join(p.ip.split('.')[:3])}.{r.randint(100, 200)} {r.pick([e.first + 's-iPhone' for e in p.world.employees[:5]] + ['LAPTOP-' + r.chars(7, 'ABCDEFGHJKLMNPQRSTUVWXYZ0123456789'), 'android-' + r.hexstr(16), '*'])} *\n" for _ in range(r.randint(4, 12)))
        ctx.file("/tmp/dhcp.leases", leases, mtime=ctx.clock.recent(1200), category="runtime")
        ctx.file("/www/index.html", f"<!DOCTYPE html><html><head><title>{p.extra.get('model', 'Router')}</title></head><body><form action=\"/cgi-bin/login\" method=\"post\">User <input name=\"username\"> Password <input type=\"password\" name=\"password\"><input type=\"submit\" value=\"Login\"></form></body></html>\n", mtime=fw, category="stock")
        log = "".join(f"{p.zone.local(t):%b %e %H:%M:%S} {p.hostname} daemon.info dnsmasq-dhcp[{r.randint(900, 2000)}]: DHCPACK(br-lan) {'.'.join(p.ip.split('.')[:3])}.{r.randint(100, 200)} {r.hexstr(2)}:{r.hexstr(2)}:{r.hexstr(2)}:{r.hexstr(2)}:{r.hexstr(2)}:{r.hexstr(2)}\n" for t in sorted(r.randint(p.now - DAY, p.now) for _ in range(30)))
        ctx.file("/tmp/log/messages", log, mtime=p.now - 30, category="log")
        p.extra["wan_ip"] = wan
    else:
        admin_pw = r.pick(p.extra["passwords"])
        ctx.dir("/mnt/mtd/Config", mtime=p.install_ts)
        ctx.file("/mnt/mtd/Config/network.ini", f"[network]\nhostname={p.hostname}\ndhcp=0\nip={p.ip}\nnetmask=255.255.255.0\ngateway={p.gateway}\ndns1={p.dns[0]}\nmac={p.mac}\n", mtime=ctx.clock.config_edit(), category="config")
        ctx.lure("/mnt/mtd/Config/users.ini", f"[user0]\nname=admin\npassword={admin_pw}\nlevel=administrator\n[user1]\nname=viewer\npassword={r.pick(p.extra['passwords'])}\nlevel=viewer\n",
                 "camera-users", {"user": "admin", "password": admin_pw}, mode=0o600, mtime=ctx.clock.config_edit())
        ctx.file("/mnt/mtd/Config/rtsp.ini", f"[rtsp]\nport=554\nauth=digest\nmain=/stream1\nsub=/stream2\n", mtime=ctx.clock.config_edit(), category="config")
        ftp = r.pick(p.world.by_dept("IT") or p.world.employees)
        ctx.lure("/mnt/mtd/Config/ftp_upload.ini", f"[ftp]\nenable=1\nserver={'.'.join(p.ip.split('.')[:3])}.{r.randint(2, 40)}\nport=21\nuser={ftp.username}\npassword={r.pick(p.extra['passwords'])}\npath=/cctv/{p.hostname}\n",
                 "camera-ftp", {"user": ftp.username}, mode=0o600, mtime=ctx.clock.config_edit())
        for name in ["ipcam_main", "rtsp_server", "onvif_srv"]:
            ctx.stub(f"/app/bin/{name}", stable_size(pid, name, 900000), 0o755, "elf", mtime=fw)
        for i in range(r.randint(3, 9)):
            ts = ctx.clock.recent(6 * DAY)
            ctx.stub(f"/mnt/sd/record/{p.zone.local(ts):%Y%m%d}/{p.zone.local(ts):%H%M%S}.mp4", r.randint(20, 300) * 1048576, 0o644, "zero", mtime=ts, category="user")
        ctx.file("/var/www/index.html", f"<html><head><title>{p.extra.get('model', 'IP Camera')}</title></head><body><div id=\"login\"></div><script src=\"/js/main.js\"></script></body></html>\n", mtime=fw, category="stock")
        ctx.file("/tmp/log/messages", "".join(f"{p.zone.local(t):%b %e %H:%M:%S} {p.hostname} user.info ipcam_main: motion detected on channel 1\n" for t in sorted(r.randint(p.now - DAY, p.now) for _ in range(25))), mtime=p.now - 60, category="log")
    root_hist = "\n".join(r.choice(["ifconfig", "ps", "cat /proc/cpuinfo", "reboot", "free", "df -h", "cat /etc/config/network" if router else "cat /mnt/mtd/Config/network.ini", "logread | tail"]) for _ in range(r.randint(5, 20))) + "\n"
    ctx.file("/root/.ash_history", root_hist, 0o600, mtime=ctx.clock.recent(20 * DAY), category="user")
    priv, pub = L.ed25519_keypair(r.child("dropbear"), "")
    ctx.file("/etc/dropbear/dropbear_ed25519_host_key", r.bytes_(83), 0o600, mtime=p.install_ts, category="system")
    for name, text in [("cpuinfo", sysinfo.cpuinfo(p)), ("meminfo", sysinfo.meminfo(p)), ("version", p.kernel_version_line + "\n"),
                       ("mounts", sysinfo.mounts(p)), ("uptime", sysinfo.uptime_text(p)), ("cmdline", sysinfo.cmdline(p)), ("loadavg", sysinfo.loadavg(p))]:
        e = ctx.tree.add_file(f"/proc/{name}", text, mode=0o444, own=ctx.own("root"), mtime=p.now - r.randint(0, 40), category="proc")
        e.size = 0
    for name, maj, mi in [("null", 1, 3), ("zero", 1, 5), ("urandom", 1, 9), ("ttyS0", 4, 64), ("console", 5, 1)]:
        ctx.tree.add_device(f"/dev/{name}", "chr", maj, mi, 0o666, own=ctx.own("root"), mtime=p.boot_ts, category="runtime")
    for i in range(7):
        ctx.tree.add_device(f"/dev/mtdblock{i}", "blk", 31, i, 0o600, own=ctx.own("root"), mtime=p.boot_ts, category="runtime")
