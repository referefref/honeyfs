"""Linux renderer: Debian/Ubuntu, RHEL/Rocky and Alpine flavours."""
from __future__ import annotations

import datetime as dt

from honeyfs.render import linux_roles, sysinfo
from honeyfs.render.binaries import BUSYBOX_APPLETS, BUSYBOX_SBIN, BUSYBOX_USR_BIN, USR_BIN, USR_SBIN, parse
from honeyfs.render.common import (DEBIAN_SKEL_BASHRC, DEBIAN_SKEL_LOGOUT, DEBIAN_SKEL_PROFILE, RHEL_BASH_LOGOUT,
                                   RHEL_BASH_PROFILE, RHEL_BASHRC, Ctx, fingerprint, gz, public_ip, stable_size,
                                   syslog_ts)
from honeyfs.lures import ecdsa_p256_keypair, ed25519_keypair, rsa_keypair
from honeyfs.timeline import DAY


def is_ubuntu(p) -> bool:
    return "ID=ubuntu" in p.extra.get("os_release", "")


def render(ctx: Ctx, profile: dict) -> None:
    p = ctx.p
    skeleton(ctx, profile)
    etc_base(ctx, profile)
    accounts(ctx, profile)
    network(ctx, profile)
    ssh_server(ctx, profile)
    boot(ctx, profile)
    binaries(ctx, profile)
    proc_sys(ctx)
    packages_db(ctx, profile)
    linux_roles.render(ctx, profile)
    homes(ctx, profile)
    logs(ctx, profile)
    p.extra.setdefault("rendered", "linux")


# --------------------------------------------------------------------------
def skeleton(ctx: Ctx, profile: dict) -> None:
    p = ctx.p
    ci = ctx.clock.at_install
    for d in ["/boot", "/dev", "/etc", "/home", "/media", "/mnt", "/opt", "/proc", "/run", "/srv", "/sys",
              "/usr", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/share", "/usr/local", "/usr/local/bin",
              "/usr/local/sbin", "/usr/local/lib", "/usr/local/share", "/usr/local/etc", "/usr/include", "/var",
              "/var/lib", "/var/log", "/var/cache", "/var/spool", "/var/backups", "/var/local", "/var/opt", "/var/mail"]:
        ctx.dir(d, mtime=ci())
    ctx.dir("/root", 0o700, mtime=ci())
    ctx.dir("/tmp", 0o1777, mtime=ctx.clock.recent(3600))
    ctx.dir("/var/tmp", 0o1777, mtime=ctx.clock.recent(DAY * 2))
    ctx.dir("/proc", 0o555, mtime=p.boot_ts)
    ctx.dir("/sys", 0o555, mtime=p.boot_ts)
    ctx.dir("/run", 0o755, mtime=ctx.clock.recent(600))
    ctx.dir("/dev", 0o755, mtime=p.boot_ts + 3)
    if profile.get("merged_usr"):
        for name, tgt in [("bin", "usr/bin"), ("sbin", "usr/sbin"), ("lib", "usr/lib"), ("lib64", "usr/lib64")]:
            ctx.link("/" + name, tgt, mtime=ci())
        ctx.dir("/usr/lib64")
        if is_ubuntu(p) and p.os_version == "22.04":
            ctx.link("/lib32", "usr/lib32", mtime=ci())
            ctx.link("/libx32", "usr/libx32", mtime=ci())
            ctx.dir("/usr/lib32")
            ctx.dir("/usr/libx32")
    else:
        for d in ["/bin", "/sbin", "/lib"]:
            ctx.dir(d, mtime=ci())
    if p.flavour != "alpine":
        ctx.dir("/lost+found", 0o700, mtime=ci(60))
    if is_ubuntu(p):
        ctx.dir("/snap", mtime=ci())
        if not p.cloud:
            ctx.tree.add_stub("/swap.img", p.swap_mb * 1024 * 1024 or 2147483648, mode=0o600, magic="zero",
                              own=ctx.own("root"), mtime=p.boot_ts, category="runtime")
    for name, maj, mi, mode in [("null", 1, 3, 0o666), ("zero", 1, 5, 0o666), ("random", 1, 8, 0o666),
                                ("urandom", 1, 9, 0o666), ("tty", 5, 0, 0o666), ("console", 5, 1, 0o600),
                                ("full", 1, 7, 0o666), ("ptmx", 5, 2, 0o666)]:
        ctx.tree.add_device(f"/dev/{name}", "chr", maj, mi, mode, own=ctx.own("root", "tty" if name in ("tty", "ptmx") else None),
                            mtime=p.boot_ts + ctx.rng.randint(1, 20), category="runtime")
    ctx.dir("/dev/pts", mtime=p.boot_ts + 2)
    ctx.dir("/dev/shm", 0o1777, mtime=p.boot_ts + 2)
    ctx.dir("/dev/mqueue", 0o1777, mtime=p.boot_ts + 2)
    disk = p.root_dev.split("/")[-1].rstrip("0123456789").rstrip("p") if "mapper" not in p.root_dev else "sda"
    ctx.tree.add_device(f"/dev/{disk}", "blk", 8, 0, 0o660, own=ctx.own("root", "disk"), mtime=p.boot_ts + 2, category="runtime")


def etc_base(ctx: Ctx, profile: dict) -> None:
    p = ctx.p
    stock = ctx.stock
    flav = p.flavour
    ins = ctx.clock.at_install
    ctx.file("/etc/hostname", p.hostname + "\n", mtime=ins(), category="system")
    ctx.file("/etc/timezone", p.timezone + "\n", mtime=ins(), category="system") if flav == "debian" else None
    ctx.link("/etc/localtime", f"/usr/share/zoneinfo/{p.timezone}", mtime=ins())
    ctx.stub(f"/usr/share/zoneinfo/{p.timezone}", ctx.rng.randint(1200, 3700), mode=0o644, magic="tzif")
    ctx.stub("/usr/share/zoneinfo/Etc/UTC", 114, mode=0o644, magic="tzif")
    if flav == "debian":
        ctx.file("/usr/lib/os-release", p.extra["os_release"], category="stock", mtime=ctx.clock.package_build(p.install_ts))
        ctx.link("/etc/os-release", "../usr/lib/os-release", mtime=ins())
        ctx.file("/etc/issue", p.extra["issue"], category="stock", mtime=ctx.clock.package_build(p.install_ts))
        ctx.file("/etc/issue.net", p.extra["issue_net"], category="stock", mtime=ctx.clock.package_build(p.install_ts))
        if is_ubuntu(p):
            desc = p.os_pretty
            ctx.file("/etc/lsb-release", f"DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE={p.os_version}\nDISTRIB_CODENAME={p.codename}\n"
                                         f"DISTRIB_DESCRIPTION=\"{desc}\"\n", category="stock")
            ctx.file("/etc/legal", UBUNTU_LEGAL, category="stock")
            ctx.dir("/etc/update-motd.d")
            for n, txt in [("00-header", MOTD_HEADER), ("10-help-text", MOTD_HELP), ("50-motd-news", "#!/bin/sh\n# motd-news is configured in /etc/default/motd-news\n[ -r /var/cache/motd-news ] && cat /var/cache/motd-news\n")]:
                stock(f"/etc/update-motd.d/{n}", txt, 0o755)
        else:
            ctx.file("/etc/debian_version", p.extra.get("debian_version", "12.7\n"), category="stock")
            stock("/etc/motd", DEBIAN_MOTD)
    elif flav == "rhel":
        ctx.file("/etc/os-release", p.extra["os_release"], category="stock")
        rr = p.extra.get("redhat_release", "")
        ctx.file("/etc/rocky-release", rr, category="stock")
        ctx.link("/etc/redhat-release", "rocky-release", mtime=ins())
        ctx.link("/etc/system-release", "rocky-release", mtime=ins())
        ctx.file("/etc/issue", p.extra["issue"], category="stock")
        ctx.file("/etc/issue.net", p.extra["issue_net"], category="stock")
        ctx.file("/etc/motd", "", category="stock")
        ctx.file("/etc/selinux/config", SELINUX_CONFIG.format(mode=ctx.rng.pick(["enforcing", "enforcing", "permissive"])), category="config")
    else:
        ctx.file("/etc/os-release", p.extra["os_release"], category="stock")
        ctx.file("/etc/alpine-release", p.extra.get("alpine_release", ""), category="stock")
        ctx.file("/etc/issue", p.extra["issue"], category="stock")
        ctx.file("/etc/motd", ALPINE_MOTD, category="stock")
    ctx.file("/etc/machine-id", ctx.rng.hexstr(32) + "\n", 0o444, mtime=ins(), category="system")
    stock("/etc/shells", SHELLS[flav])
    stock("/etc/host.conf", "multi on\n" if flav != "debian" else "multi on\n")
    stock("/etc/nsswitch.conf", NSSWITCH[flav])
    locale = p.locale
    if flav == "debian":
        ctx.file("/etc/default/locale", f"LANG={locale}\n", mtime=ins(), category="system")
        ctx.file("/etc/locale.gen", f"{locale} UTF-8\n", mtime=ins(), category="system")
        stock("/etc/environment", 'PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin"\n' if is_ubuntu(p) else "")
        stock("/etc/crontab", DEBIAN_CRONTAB)
        stock("/etc/bash.bashrc", "# System-wide .bashrc file for interactive bash(1) shells.\n\n# If not running interactively, don't do anything\n[ -z \"$PS1\" ] && return\n\n# check the window size after each command and, if necessary,\n# update the values of LINES and COLUMNS.\nshopt -s checkwinsize\n")
        stock("/etc/profile", DEBIAN_PROFILE)
        stock("/etc/skel/.bashrc", DEBIAN_SKEL_BASHRC)
        stock("/etc/skel/.profile", DEBIAN_SKEL_PROFILE)
        stock("/etc/skel/.bash_logout", DEBIAN_SKEL_LOGOUT)
        for d, scripts in [("/etc/cron.daily", ["apt-compat", "dpkg", "logrotate", "man-db"]),
                           ("/etc/cron.weekly", ["man-db"]), ("/etc/cron.hourly", []), ("/etc/cron.monthly", [])]:
            ctx.dir(d)
            stock(f"{d}/.placeholder" if False else f"{d}/.keep", "") if False else None
            for s in scripts:
                stock(f"{d}/{s}", f"#!/bin/sh\n\n# skip in favour of systemd timer\nif [ -d /run/systemd/system ]; then\n    exit 0\nfi\n\n/usr/sbin/{s.replace('-compat', '')} --daily 2>/dev/null || true\n", 0o755)
        ctx.dir("/etc/cron.d")
        stock("/etc/cron.d/e2scrub_all", "30 3 * * 0 root test -e /run/systemd/system || SERVICE_MODE=1 /usr/lib/x86_64-linux-gnu/e2fsprogs/e2scrub_all_cron\n10 3 * * * root test -e /run/systemd/system || SERVICE_MODE=1 /sbin/e2scrub_all -A -r\n")
        if is_ubuntu(p) and p.os_version == "22.04":
            src = UBUNTU_SOURCES_LIST.format(code=p.codename)
            ctx.file("/etc/apt/sources.list", src, mtime=ins(), category="stock")
        elif is_ubuntu(p):
            ctx.file("/etc/apt/sources.list", "# Ubuntu sources have moved to /etc/apt/sources.list.d/ubuntu.sources\n", mtime=ins(), category="stock")
            ctx.file("/etc/apt/sources.list.d/ubuntu.sources", UBUNTU_DEB822.format(code=p.codename), mtime=ins(), category="stock")
        else:
            ctx.file("/etc/apt/sources.list", DEBIAN_SOURCES, mtime=ins(), category="stock")
        ctx.dir("/etc/apt/apt.conf.d")
        stock("/etc/apt/apt.conf.d/20auto-upgrades", 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n')
    elif flav == "rhel":
        ctx.file("/etc/locale.conf", f"LANG={locale}\n", mtime=ins(), category="system")
        stock("/etc/crontab", RHEL_CRONTAB)
        stock("/etc/bashrc", "# /etc/bashrc\n\n# System wide functions and aliases\n# Environment stuff goes in /etc/profile\n")
        stock("/etc/profile", "# /etc/profile\n\n# System wide environment and startup programs, for login setup\n# Functions and aliases go in /etc/bashrc\n")
        stock("/etc/skel/.bashrc", RHEL_BASHRC)
        stock("/etc/skel/.bash_profile", RHEL_BASH_PROFILE)
        stock("/etc/skel/.bash_logout", RHEL_BASH_LOGOUT)
        ctx.dir("/etc/cron.d")
        stock("/etc/cron.d/0hourly", "# Run the hourly jobs\nSHELL=/bin/bash\nPATH=/sbin:/bin:/usr/sbin:/usr/bin\nMAILTO=root\n01 * * * * root run-parts /etc/cron.hourly\n")
        for r in ["baseos", "appstream", "extras"]:
            stock(f"/etc/yum.repos.d/rocky{'' if r == 'baseos' else '-' + r}.repo" if r != "appstream" else "/etc/yum.repos.d/rocky.repo",
                  ROCKY_REPO) if r == "baseos" else None
        stock("/etc/yum.repos.d/rocky-extras.repo", ROCKY_EXTRAS)
        stock("/etc/dnf/dnf.conf", "[main]\ngpgcheck=1\ninstallonly_limit=3\nclean_requirements_on_remove=True\nbest=True\nskip_if_unavailable=False\n")
    else:
        ctx.dir("/etc/apk")
        ctx.file("/etc/apk/repositories", f"https://dl-cdn.alpinelinux.org/alpine/v{p.os_version}/main\nhttps://dl-cdn.alpinelinux.org/alpine/v{p.os_version}/community\n", mtime=ins(), category="system")
        stock("/etc/profile", "export CHARSET=UTF-8\nexport LANG=C.UTF-8\nexport LC_COLLATE=C\n\nexport PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nexport PAGER=less\numask 022\n\nfor script in /etc/profile.d/*.sh ; do\n\tif [ -r \"$script\" ] ; then\n\t\t. \"$script\"\n\tfi\ndone\nunset script\n")
        ctx.file("/etc/crontabs/root", ALPINE_CRONTAB, 0o600, mtime=ins(), category="stock")
        stock("/etc/inittab", ALPINE_INITTAB)
        ctx.dir("/etc/periodic/15min")
        ctx.dir("/etc/periodic/hourly")
        ctx.dir("/etc/periodic/daily")
        ctx.dir("/etc/runlevels/default")
        ctx.dir("/etc/runlevels/boot")
        ctx.dir("/etc/runlevels/sysinit")
        for svc in ["sshd", "crond", "chronyd", "local"]:
            ctx.link(f"/etc/runlevels/default/{svc}", f"/etc/init.d/{svc}", mtime=ins())
            stock(f"/etc/init.d/{svc}", f"#!/sbin/openrc-run\n\nname=\"{svc}\"\ndescription=\"{svc} service\"\ncommand=\"/usr/sbin/{svc}\"\n", 0o755)
        for svc in ["hostname", "bootmisc", "hwclock", "modules", "networking", "syslog", "sysctl", "urandom"]:
            ctx.link(f"/etc/runlevels/boot/{svc}", f"/etc/init.d/{svc}", mtime=ins())
            stock(f"/etc/init.d/{svc}", f"#!/sbin/openrc-run\n\ndescription=\"{svc}\"\n", 0o755)
    # fstab
    if flav == "rhel":
        fstab = (f"\n#\n# /etc/fstab\n# Created by anaconda on {p.zone.local(p.install_ts):%a %b %d %H:%M:%S %Y}\n#\n"
                 "# Accessible filesystems, by reference, are maintained under '/dev/disk/'.\n"
                 "# See man pages fstab(5), findfs(8), mount(8) and/or blkid(8) for more info.\n#\n"
                 "# After editing this file, run 'systemctl daemon-reload' to update systemd\n"
                 "# units generated from this file.\n#\n"
                 f"/dev/mapper/rl-root     /                       xfs     defaults        0 0\n"
                 f"UUID={p.boot_uuid} /boot                   xfs     defaults        0 0\n"
                 f"/dev/mapper/rl-home     /home                   xfs     defaults        0 0\n"
                 + (f"/dev/mapper/rl-swap     none                    swap    defaults        0 0\n" if p.swap_mb else ""))
    elif flav == "alpine":
        fstab = (f"UUID={p.root_uuid}\t/\text4\trw,relatime 0 1\nUUID={p.boot_uuid}\t/boot\text4\trw,relatime 0 2\n"
                 + (f"/dev/sda2\tswap\tswap\tdefaults\t0 0\n" if p.swap_mb else "")
                 + "/dev/cdrom\t/media/cdrom\tiso9660\tnoauto,ro 0 0\n/dev/usbdisk\t/media/usb\tvfat\tnoauto\t0 0\ntmpfs\t/tmp\ttmpfs\tnosuid,nodev\t0\t0\n")
    elif p.cloud:
        fstab = f"LABEL=cloudimg-rootfs\t/\t ext4\tdiscard,errors=remount-ro\t0 1\nLABEL=UEFI\t/boot/efi\tvfat\tumask=0077\t0 1\n"
    elif "mapper" in p.root_dev:
        fstab = ("# /etc/fstab: static file system information.\n#\n# Use 'blkid' to print the universally unique identifier for a\n"
                 "# device; this may be used with UUID= as a more robust way to name devices\n# that works even if disks are added and removed. See fstab(5).\n#\n"
                 "# <file system> <mount point>   <type>  <options>       <dump>  <pass>\n"
                 f"# / was on {p.root_dev.replace('/dev/mapper/', '/dev/').replace('--', '-')} during curtin installation\n"
                 f"/dev/disk/by-id/dm-uuid-LVM-{ctx.rng.chars(64, 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789')} / ext4 defaults 0 1\n"
                 f"# /boot was on /dev/sda2 during curtin installation\n/dev/disk/by-uuid/{p.boot_uuid} /boot ext4 defaults 0 1\n"
                 + ("/swap.img\tnone\tswap\tsw\t0\t0\n" if p.swap_mb else ""))
    else:
        fstab = ("# /etc/fstab: static file system information.\n#\n# Use 'blkid' to print the universally unique identifier for a\n"
                 "# device; this may be used with UUID= as a more robust way to name devices\n# that works even if disks are added and removed. See fstab(5).\n#\n"
                 "# systemd generates mount units based on this file, see systemd.mount(5).\n# Please run 'systemctl daemon-reload' after making changes here.\n#\n"
                 "# <file system> <mount point>   <type>  <options>       <dump>  <pass>\n"
                 f"# / was on {p.root_dev} during installation\nUUID={p.root_uuid} /               ext4    errors=remount-ro 0       1\n"
                 + (f"# swap was on {p.root_dev[:-1]}5 during installation\nUUID={ctx.rng.uuid4()} none            swap    sw              0       0\n" if p.swap_mb else "")
                 + "/dev/sr0        /media/cdrom0   udf,iso9660 user,noauto     0       0\n")
    ctx.file("/etc/fstab", fstab, mtime=ins(), category="system")
    ctx.link("/etc/mtab", "../proc/self/mounts", mtime=ins())
    # sudoers
    sg = profile.get("sudo_group", "sudo")
    ctx.file("/etc/sudoers", SUDOERS.format(group=sg, pct="%"), 0o440, mtime=ctx.clock.package_build(p.install_ts), category="stock")
    ctx.dir("/etc/sudoers.d", 0o750)
    if p.cloud and profile.get("cloud_user"):
        ctx.file("/etc/sudoers.d/90-cloud-init-users", f"# Created by cloud-init v. 24.1.3-0ubuntu1~22.04.1 on {p.zone.local(p.install_ts):%a, %d %b %Y %H:%M:%S %z}\n\n# User rules for {profile['cloud_user']}\n{profile['cloud_user']} ALL=(ALL) NOPASSWD:ALL\n", 0o440, mtime=ins(), category="system")
    for u in p.staff()[:1]:
        if ctx.rng.chance(0.4):
            ctx.file(f"/etc/sudoers.d/{u.name}", f"{u.name} ALL=(ALL) NOPASSWD: ALL\n", 0o440, category="config")
    ctx.file("/etc/logrotate.conf", LOGROTATE, category="stock")
    ctx.dir("/etc/logrotate.d")
    ctx.stock("/etc/logrotate.d/rsyslog" if flav != "alpine" else "/etc/logrotate.d/syslog", RSYSLOG_ROTATE if flav == "debian" else "/var/log/messages {\n    missingok\n    sharedscripts\n    postrotate\n        /usr/bin/systemctl kill -s HUP rsyslog.service >/dev/null 2>&1 || true\n    endscript\n}\n")
    if flav == "debian":
        ctx.stock("/etc/rsyslog.conf", "# /etc/rsyslog.conf configuration file for rsyslog\n#\n# For more information install rsyslog-doc and see\n# /usr/share/doc/rsyslog-doc/html/configuration/index.html\n\nmodule(load=\"imuxsock\") # provides support for local system logging\nmodule(load=\"imklog\" permitnonkernelfacility=\"on\")\n\n$FileOwner syslog\n$FileGroup adm\n$FileCreateMode 0640\n$DirCreateMode 0755\n$Umask 0022\n$PrivDropToUser syslog\n$PrivDropToGroup syslog\n\n$WorkDirectory /var/spool/rsyslog\n\n$IncludeConfig /etc/rsyslog.d/*.conf\n")
        tz_conf = "[Time]\n#NTP=\n#FallbackNTP=ntp.ubuntu.com\n" if is_ubuntu(p) else "[Time]\n#NTP=\n#FallbackNTP=0.debian.pool.ntp.org 1.debian.pool.ntp.org 2.debian.pool.ntp.org 3.debian.pool.ntp.org\n"
        if ctx.rng.chance(0.5):
            ctx.file("/etc/systemd/timesyncd.conf", tz_conf.replace("#NTP=", f"NTP={p.gateway}"), category="config")
        else:
            ctx.stock("/etc/systemd/timesyncd.conf", tz_conf)
    elif flav == "rhel":
        ctx.file("/etc/chrony.conf", f"# Use public servers from the pool.ntp.org project.\npool 2.rocky.pool.ntp.org iburst\n{'server ' + p.gateway + ' iburst' if ctx.rng.chance(0.5) else ''}\nsourcedir /run/chrony-dhcp\ndriftfile /var/lib/chrony/drift\nmakestep 1.0 3\nrtcsync\nkeyfile /etc/chrony.keys\nntsdumpdir /var/lib/chrony\nleapsectz right/UTC\nlogdir /var/log/chrony\n", category="config")
        ctx.stock("/etc/rsyslog.conf", "# rsyslog configuration file\n\n#### GLOBAL DIRECTIVES ####\nglobal(workDirectory=\"/var/lib/rsyslog\")\nmodule(load=\"builtin:omfile\" Template=\"RSYSLOG_TraditionalFileFormat\")\ninclude(file=\"/etc/rsyslog.d/*.conf\" mode=\"optional\")\nmodule(load=\"imuxsock\" SysSock.Use=\"off\")\nmodule(load=\"imjournal\" StateFile=\"imjournal.state\")\n\n*.info;mail.none;authpriv.none;cron.none                /var/log/messages\nauthpriv.*                                              /var/log/secure\nmail.*                                                  -/var/log/maillog\ncron.*                                                  /var/log/cron\n")
    ctx.stock("/etc/sysctl.conf", "#\n# /etc/sysctl.conf - Configuration file for setting system variables\n# See /etc/sysctl.d/ for additional system variables.\n# See sysctl.conf (5) for information.\n#\n\n#kernel.domainname = example.com\n".replace("#kernel.domainname = example.com\n", "#net.ipv4.ip_forward=1\n"))
    ctx.stock("/etc/ld.so.conf", "include /etc/ld.so.conf.d/*.conf\n\n")
    ctx.file("/etc/ld.so.cache", b"ld.so-1.7.0" + ctx.rng.bytes_(64), mtime=ctx.clock.update(), category="system")
    ctx.file("/etc/adjtime", "0.000000 " + str(p.install_ts) + " 0.000000\n0\nUTC\n", mtime=ins(), category="system") if flav != "alpine" else None
    ctx.dir("/etc/profile.d")
    ctx.dir("/etc/security")
    ctx.stock("/etc/security/limits.conf", "# /etc/security/limits.conf\n#\n#Each line describes a limit for a user in the form:\n#\n#<domain>        <type>  <item>  <value>\n#\n\n# End of file\n")
    ctx.dir("/etc/pam.d")
    for f in ["sshd", "sudo", "login", "su", "passwd", "other"]:
        ctx.stock(f"/etc/pam.d/{f}", f"#%PAM-1.0\n# PAM configuration for {f}\n@include common-auth\n@include common-account\n@include common-session\n" if flav == "debian"
                  else f"#%PAM-1.0\nauth       substack     system-auth\naccount    include      system-auth\nsession    include      system-auth\n")


def accounts(ctx: Ctx, profile: dict) -> None:
    p = ctx.p
    flav = p.flavour
    passwd = "".join(f"{u.name}:x:{u.uid}:{u.gid}:{u.gecos}:{u.home}:{u.shell}\n" for u in p.users)
    group = "".join(f"{g.name}:x:{g.gid}:{','.join(g.members)}\n" for g in p.groups)
    shadow = "".join(f"{u.name}:{u.pw_hash}:{u.last_change_days}:0:99999:7:::\n" for u in p.users)
    gshadow = "".join(f"{g.name}:{'!' if flav != 'rhel' else '!'}{'*' if g.gid < 1000 and flav == 'debian' else ''}::{','.join(g.members)}\n" for g in p.groups)
    last_user = max((u.created for u in p.users), default=p.install_ts)
    m = max(last_user + ctx.rng.randint(30, 600), p.install_ts)
    ctx.file("/etc/passwd", passwd, 0o644, mtime=m, category="system")
    ctx.file("/etc/group", group, 0o644, mtime=m + 1, category="system")
    if flav == "rhel":
        ctx.file("/etc/shadow", shadow, 0o000, mtime=m, category="system")
        ctx.file("/etc/gshadow", gshadow, 0o000, mtime=m + 1, category="system")
    else:
        ctx.file("/etc/shadow", shadow, 0o640, "root", "shadow" if p.group("shadow") else "root", mtime=m, category="system")
        ctx.file("/etc/gshadow", gshadow, 0o640, "root", "shadow" if p.group("shadow") else "root", mtime=m + 1, category="system")
    if flav != "alpine":
        prev_users = [u for u in p.users if u.created < last_user] or p.users
        ctx.file("/etc/passwd-", "".join(f"{u.name}:x:{u.uid}:{u.gid}:{u.gecos}:{u.home}:{u.shell}\n" for u in prev_users),
                 0o644, mtime=m - 2, category="system")
        ctx.file("/etc/group-", group, 0o644, mtime=m - 1, category="system")
        ctx.file("/etc/shadow-", "".join(f"{u.name}:{u.pw_hash}:{u.last_change_days}:0:99999:7:::\n" for u in prev_users),
                 0o600 if flav == "debian" else 0o000, "root", "shadow" if p.group("shadow") else "root", mtime=m - 2, category="system")
    ctx.file("/etc/subuid", "".join(f"{u.name}:{100000 + i * 65536}:65536\n" for i, u in enumerate(p.humans())), category="system", mtime=m)
    ctx.file("/etc/subgid", "".join(f"{u.name}:{100000 + i * 65536}:65536\n" for i, u in enumerate(p.humans())), category="system", mtime=m)


def network(ctx: Ctx, profile: dict) -> None:
    p = ctx.p
    flav = p.flavour
    peers_lines = ""
    if ctx.rng.chance(0.75):
        chosen = ctx.rng.subset(p.peers, ctx.rng.randint(1, min(4, len(p.peers)))) if p.peers else []
        peers_lines = "".join(f"{h.ip}\t{h.fqdn} {h.name}\n" for h in sorted(chosen, key=lambda h: h.ip))
    if flav == "debian":
        if p.cloud:
            hosts = ("# Your system has configured 'manage_etc_hosts' as True.\n# As a result, if you wish for changes to this file to persist\n"
                     "# then you will need to either\n# a.) make changes to the master file in /etc/cloud/templates/hosts.debian.tmpl\n"
                     "# b.) change or remove the value of 'manage_etc_hosts' in\n#     /etc/cloud/cloud.cfg or cloud-config from user-data\n#\n"
                     f"127.0.1.1 {p.hostname} {p.hostname}\n127.0.0.1 localhost\n\n")
        else:
            hosts = f"127.0.0.1 localhost\n127.0.1.1 {p.fqdn} {p.hostname}\n" + (f"{p.ip}\t{p.fqdn} {p.hostname}\n" if ctx.rng.chance(0.3) else "") + "\n"
        hosts += ("# The following lines are desirable for IPv6 capable hosts\n::1     ip6-localhost ip6-loopback\n"
                  "fe00::0 ip6-localnet\nff00::0 ip6-mcastprefix\nff02::1 ip6-allnodes\nff02::2 ip6-allrouters\n")
    elif flav == "rhel":
        hosts = ("127.0.0.1   localhost localhost.localdomain localhost4 localhost4.localdomain4\n"
                 "::1         localhost localhost.localdomain localhost6 localhost6.localdomain6\n"
                 f"{p.ip}\t{p.fqdn} {p.hostname}\n")
    else:
        hosts = (f"127.0.0.1\t{p.fqdn} {p.hostname} localhost.localdomain localhost\n::1\t\tlocalhost localhost.localdomain\n")
    if peers_lines:
        hosts += "\n" + peers_lines
    ctx.file("/etc/hosts", hosts, category="config", mtime=ctx.clock.config_edit() if peers_lines else ctx.clock.at_install())
    search = p.internal_domain
    if flav == "debian" and is_ubuntu(p):
        ctx.link("/etc/resolv.conf", "../run/systemd/resolve/stub-resolv.conf")
        ctx.file("/run/systemd/resolve/stub-resolv.conf", RESOLVED_STUB.format(search=search), category="runtime", mtime=p.boot_ts + 9)
        ctx.file("/run/systemd/resolve/resolv.conf", "# This is /run/systemd/resolve/resolv.conf managed by man:systemd-resolved(8).\n# Do not edit.\n\n"
                 + "".join(f"nameserver {d}\n" for d in p.dns) + f"search {search}\n", category="runtime", mtime=p.boot_ts + 9)
    else:
        rc = ("# Generated by NetworkManager\n" if flav == "rhel" else "") + f"search {search}\n" + "".join(f"nameserver {d}\n" for d in p.dns)
        ctx.file("/etc/resolv.conf", rc, category="config", mtime=p.boot_ts + 7 if flav == "rhel" else ctx.clock.at_install())
    gw = p.gateway
    if flav == "debian" and is_ubuntu(p):
        if p.cloud:
            ctx.file("/etc/netplan/50-cloud-init.yaml", f"# This file is generated from information provided by the datasource.  Changes\n# to it will not persist across an instance reboot.  To disable cloud-init's\n# network configuration capabilities, write a file\n# /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg with the following:\n# network: {{config: disabled}}\nnetwork:\n    ethernets:\n        {p.nic}:\n            dhcp4: true\n            dhcp6: false\n            match:\n                macaddress: {p.mac}\n            set-name: {p.nic}\n    version: 2\n", 0o600, mtime=ctx.clock.at_install(), category="system")
        else:
            ctx.file("/etc/netplan/00-installer-config.yaml" if p.os_version == "22.04" else "/etc/netplan/50-cloud-init.yaml",
                     f"# This is the network config written by 'subiquity'\nnetwork:\n  ethernets:\n    {p.nic}:\n      addresses:\n      - {p.ip}/{p.prefix}\n      nameservers:\n        addresses:\n"
                     + "".join(f"        - {d}\n" for d in p.dns if d != "127.0.0.1") + f"        search:\n        - {search}\n      routes:\n      - to: default\n        via: {gw}\n  version: 2\n",
                     0o600, mtime=ctx.clock.at_install(), category="system")
    elif flav == "debian":
        ctx.file("/etc/network/interfaces", f"# This file describes the network interfaces available on your system\n# and how to activate them. For more information, see interfaces(5).\n\nsource /etc/network/interfaces.d/*\n\n# The loopback network interface\nauto lo\niface lo inet loopback\n\n# The primary network interface\nallow-hotplug {p.nic}\niface {p.nic} inet static\n\taddress {p.ip}/{p.prefix}\n\tgateway {gw}\n\t# dns-* options are implemented by the resolvconf package, if installed\n\tdns-nameservers {' '.join(p.dns)}\n\tdns-search {search}\n", mtime=ctx.clock.at_install(), category="system")
    elif flav == "rhel":
        ctx.file(f"/etc/NetworkManager/system-connections/{p.nic}.nmconnection",
                 f"[connection]\nid={p.nic}\nuuid={ctx.rng.uuid4()}\ntype=ethernet\nautoconnect-priority=-999\ninterface-name={p.nic}\ntimestamp={p.boot_ts}\n\n[ethernet]\n\n[ipv4]\naddress1={p.ip}/{p.prefix},{gw}\ndns={';'.join(p.dns)};\ndns-search={search};\nmethod=manual\n\n[ipv6]\naddr-gen-mode=eui64\nmethod=auto\n\n[proxy]\n",
                 0o600, mtime=ctx.clock.at_install(), category="system")
    else:
        ctx.file("/etc/network/interfaces", f"auto lo\niface lo inet loopback\n\nauto eth0\niface eth0 inet static\n\taddress {p.ip}/{p.prefix}\n\tgateway {gw}\n\thostname {p.hostname}\n", mtime=ctx.clock.at_install(), category="system")


def ssh_server(ctx: Ctx, profile: dict) -> None:
    p = ctx.p
    flav = p.flavour
    r = ctx.rng
    permit_root = r.pick(["prohibit-password", "no", "no", "without-password"])
    pw_auth = r.pick(["no", "no", "yes"])
    sftp = {"debian": "/usr/lib/openssh/sftp-server", "rhel": "/usr/libexec/openssh/sftp-server", "alpine": "internal-sftp"}[flav]
    if flav == "debian":
        cfg = SSHD_DEBIAN.format(kbd="KbdInteractiveAuthentication" if True else "", sftp=sftp)
    elif flav == "rhel":
        cfg = SSHD_RHEL.format(sftp=sftp)
    else:
        cfg = SSHD_ALPINE.format(sftp=sftp)
    edits = []
    if r.chance(0.8):
        cfg = cfg.replace("#PermitRootLogin prohibit-password", f"PermitRootLogin {permit_root}")
        edits.append("root")
    if r.chance(0.7):
        cfg = cfg.replace("#PasswordAuthentication yes", f"PasswordAuthentication {pw_auth}")
    if p.extra.get("jump_only") or r.chance(0.3):
        admins = " ".join(u.name for u in p.humans()[:3])
        cfg += f"\nAllowUsers {admins}\n"
    ctx.file("/etc/ssh/sshd_config", cfg, category="config")
    ctx.stock("/etc/ssh/ssh_config", "# This is the ssh client system-wide configuration file.  See\n# ssh_config(5) for more information.\n\nInclude /etc/ssh/ssh_config.d/*.conf\n\nHost *\n    SendEnv LANG LC_*\n" + ("    HashKnownHosts yes\n    GSSAPIAuthentication yes\n" if flav == "debian" else ""))
    ctx.dir("/etc/ssh/sshd_config.d")
    ctx.dir("/etc/ssh/ssh_config.d")
    ctx.stock("/etc/ssh/moduli", "".join(f"20230{r.randint(100000, 999999)} 2 6 100 2047 {r.choice('25')} {r.hexstr(64).upper()}\n" for _ in range(30)))
    mt = ctx.clock.at_install()
    comment = f"root@{p.hostname}" if flav != "rhel" else ""
    for kt, fn in [("ed25519", ed25519_keypair), ("ecdsa", ecdsa_p256_keypair), ("rsa", None)]:
        if kt == "rsa":
            priv, pub = rsa_keypair(r.child("hostrsa"), comment, 3072)
        else:
            priv, pub = fn(r.child("host" + kt), comment)
        grp = "ssh_keys" if flav == "rhel" else "root"
        ctx.file(f"/etc/ssh/ssh_host_{kt}_key", priv, 0o600 if flav != "rhel" else 0o640, "root", grp, mtime=mt, category="system")
        ctx.file(f"/etc/ssh/ssh_host_{kt}_key.pub", pub, 0o644, mtime=mt, category="system")
        p.extra.setdefault("host_keys", {})[kt] = pub.split()[1]


def boot(ctx: Ctx, profile: dict) -> None:
    p = ctx.p
    k = p.kernel_release
    kts = p.extra.get("kernel_build_ts", p.install_ts)
    flav = p.flavour
    ctx.dir("/boot", mtime=ctx.clock.update())
    kernels = [(k, kts)]
    if flav != "alpine" and ctx.rng.chance(0.7) and "-" in k:
        # the previous kernel is usually still installed
        parts = k.split("-")
        try:
            if flav == "rhel":
                old = k.replace(f".{k.split('.')[3]}.", f".{max(1, int(k.split('.')[3]) - ctx.rng.randint(2, 9))}.", 1)
            else:
                abi = int(parts[1])
                old = k.replace(f"-{abi}-", f"-{max(1, abi - ctx.rng.randint(3, 12))}-", 1)
            if old != k:
                kernels.append((old, kts - ctx.rng.randint(20, 60) * DAY))
        except (ValueError, IndexError):
            pass
    for kv, bts in kernels:
        if flav == "alpine":
            ctx.stub("/boot/vmlinuz-lts", 11000000 + ctx.rng.randint(0, 600000), 0o644, "zero", mtime=bts)
            ctx.stub("/boot/initramfs-lts", 9000000 + ctx.rng.randint(0, 900000), 0o644, "zero", mtime=bts + 3600)
            ctx.stub("/boot/System.map-lts", 6400000 + ctx.rng.randint(0, 99999), 0o644, "zero", mtime=bts)
            ctx.file("/boot/config-lts", f"#\n# Automatically generated file; DO NOT EDIT.\n# Linux/x86 {kv.split('-')[0]} Kernel Configuration\n#\nCONFIG_CC_VERSION_TEXT=\"gcc (Alpine) 13.2.1\"\nCONFIG_64BIT=y\nCONFIG_X86_64=y\n", mtime=bts, category="stock")
            break
        vm = "vmlinuz-" + kv
        ctx.stub(f"/boot/{vm}", 11700000 + ctx.rng.randint(0, 2900000), 0o600 if flav == "debian" and is_ubuntu(p) else 0o644, "zero", mtime=bts)
        ctx.stub(f"/boot/System.map-{kv}", 6200000 + ctx.rng.randint(0, 900000), 0o600 if is_ubuntu(p) else 0o644, "zero", mtime=bts)
        ctx.file(f"/boot/config-{kv}", f"#\n# Automatically generated file; DO NOT EDIT.\n# Linux/x86 {kv.split('-')[0]} Kernel Configuration\n#\nCONFIG_64BIT=y\nCONFIG_X86_64=y\nCONFIG_X86=y\nCONFIG_LOCALVERSION=\"\"\nCONFIG_DEFAULT_HOSTNAME=\"(none)\"\nCONFIG_SYSVIPC=y\n",
                 0o644, mtime=bts, category="stock")
        if flav == "rhel":
            ctx.stub(f"/boot/initramfs-{kv}.img", 30000000 + ctx.rng.randint(0, 9000000), 0o600, "zero", mtime=bts + ctx.rng.randint(5, 40) * DAY)
        else:
            ctx.stub(f"/boot/initrd.img-{kv}", 60000000 + ctx.rng.randint(0, 40000000), 0o644, "zero", mtime=bts + ctx.rng.randint(5, 40) * DAY)
    if flav == "debian":
        ctx.link("/boot/vmlinuz", f"vmlinuz-{k}")
        ctx.link("/boot/initrd.img", f"initrd.img-{k}")
        if len(kernels) > 1:
            ctx.link("/boot/vmlinuz.old", f"vmlinuz-{kernels[1][0]}")
            ctx.link("/boot/initrd.img.old", f"initrd.img-{kernels[1][0]}")
        root = p.root_dev if "mapper" in p.root_dev else f"UUID={p.root_uuid}"
        grub = ["#", "# DO NOT EDIT THIS FILE", "#", "# It is automatically generated by grub-mkconfig using templates",
                "# from /etc/grub.d and settings from /etc/default/grub", "#", "",
                "### BEGIN /etc/grub.d/00_header ###", "set default=\"0\"", "set timeout=5", "### END /etc/grub.d/00_header ###", ""]
        name = "Ubuntu" if is_ubuntu(p) else "Debian GNU/Linux"
        for kv, _ in kernels:
            grub += [f"menuentry '{name}, with Linux {kv}' --class {name.split()[0].lower()} --class gnu-linux --class gnu --class os {{",
                     "\trecordfail" if is_ubuntu(p) else "\tload_video", "\tinsmod gzio", "\tinsmod part_gpt", "\tinsmod ext2",
                     f"\tsearch --no-floppy --fs-uuid --set=root {p.boot_uuid if 'mapper' in p.root_dev else p.root_uuid}",
                     f"\tlinux\t/boot/vmlinuz-{kv} root={root} ro {'quiet' if not is_ubuntu(p) else ''}".rstrip(),
                     f"\tinitrd\t/boot/initrd.img-{kv}", "}"]
        ctx.file("/boot/grub/grub.cfg", "\n".join(grub) + "\n", 0o444 if is_ubuntu(p) else 0o444, mtime=kts + ctx.rng.randint(5, 40) * DAY, category="system")
        ctx.file("/etc/default/grub", "# If you change this file, run 'update-grub' afterwards to update\n# /boot/grub/grub.cfg.\n\nGRUB_DEFAULT=0\nGRUB_TIMEOUT=5\nGRUB_DISTRIBUTOR=`lsb_release -i -s 2> /dev/null || echo Debian`\nGRUB_CMDLINE_LINUX_DEFAULT=\"" + ("" if is_ubuntu(p) else "quiet") + "\"\nGRUB_CMDLINE_LINUX=\"\"\n", category="stock")
    elif flav == "rhel":
        mid = ctx.tree.text("/etc/machine-id").strip()
        for kv, bts in kernels:
            ctx.file(f"/boot/loader/entries/{mid}-{kv}.conf", f"title Rocky Linux ({kv}) {p.point} ({p.codename})\nversion {kv}\nlinux /vmlinuz-{kv}\ninitrd /initramfs-{kv}.img $tuned_initrd\noptions root=/dev/mapper/rl-root ro crashkernel=1G-4G:192M,4G-64G:256M,64G-:512M resume=/dev/mapper/rl-swap rd.lvm.lv=rl/root rd.lvm.lv=rl/swap\ngrub_users $grub_users\ngrub_arg --unrestricted\ngrub_class rocky\n",
                     mtime=bts + DAY, category="system")


def binaries(ctx: Ctx, profile: dict) -> None:
    p = ctx.p
    flav = p.flavour
    frac = ctx.size["binaries"]
    pid = p.profile_id
    keep_always = {"bash", "sh", "ls", "cat", "cp", "mv", "rm", "mkdir", "grep", "ps", "uname", "hostname", "id",
                   "whoami", "wget", "curl", "tar", "ssh", "scp", "sudo", "su", "chmod", "chown", "df", "free",
                   "uptime", "w", "who", "last", "head", "tail", "sed", "awk", "find", "nc", "ping", "dd", "env",
                   "echo", "touch", "python3", "perl", "git", "crontab", "passwd", "top", "netstat", "ss", "vi",
                   "kill", "pkill", "date", "sleep", "sort", "uniq", "wc", "which", "tee", "base64", "groups",
                   "users", "yes", "true", "false", "test", "[", "printf", "cut", "tr", "unzip", "gzip", "nproc",
                   "lscpu", "mount", "dmesg", "systemctl", "journalctl", "apt", "apt-get", "dpkg", "pwd", "rmdir",
                   "nohup", "chattr", "service", "useradd", "adduser", "ifconfig", "ip", "iptables", "reboot",
                   "shutdown", "poweroff", "halt", "sshd", "cron", "init", "chpasswd", "dig", "less", "more", "nano"}
    r = ctx.rng.child("bins")

    def place(dirpath: str, table: str) -> None:
        for name, base in parse(table):
            if flav == "rhel" and name in ("apt", "apt-get", "apt-cache", "dpkg", "dpkg-query", "dash", "vim.basic", "cron", "update-grub"):
                continue
            if flav == "alpine":
                continue
            if name not in keep_always and r.random() > frac:
                continue
            if name == "egrep" or name == "which":
                ctx.file(f"{dirpath}/{name}", "#!/bin/sh\ncmd=${0##*/}\nexec grep -E \"$@\"\n" if name == "egrep" else WHICH_SCRIPT,
                         0o755, mtime=ctx.clock.package_build(), category="stock")
                continue
            if name == "sh" and flav == "debian":
                ctx.link(f"{dirpath}/sh", "dash")
                continue
            if name == "vi":
                ctx.link(f"{dirpath}/vi", "/etc/alternatives/vi")
                continue
            mode = 0o4755 if name in ("su", "sudo", "passwd", "mount", "umount", "chsh", "newgrp") else 0o755
            ctx.stub(f"{dirpath}/{name}", stable_size(pid, name, base), mode, "elf",
                     mtime=ctx.clock.package_build())
        if flav == "rhel" and dirpath == "/usr/bin":
            for name, base in [("dnf-3", 1871), ("rpm", 21568), ("vim", 3946944), ("crond", 77152)]:
                ctx.stub(f"/usr/bin/{name}", stable_size(pid, name, base), 0o755, "elf")
            ctx.link("/usr/bin/dnf", "dnf-3")
            ctx.link("/usr/bin/yum", "dnf-3")

    if flav == "alpine":
        ctx.stub("/bin/busybox", stable_size(pid, "busybox", 808712), 0o755, "elf")
        for a in BUSYBOX_APPLETS:
            ctx.link(f"/bin/{a}", "/bin/busybox")
        for a in BUSYBOX_USR_BIN:
            ctx.link(f"/usr/bin/{a}", "/bin/busybox")
        for a in BUSYBOX_SBIN:
            ctx.link(f"/sbin/{a}", "/bin/busybox")
        for name, base in [("ssh", 846952), ("scp", 125688), ("sftp", 133848), ("ssh-keygen", 469912),
                           ("curl", 260328), ("git", 3832432), ("python3", 14424), ("openssl", 731464),
                           ("sudo", 232416), ("htop", 268952), ("rsync", 551624), ("bash", 744800), ("doas", 30584)]:
            if name not in keep_always and r.random() > frac:
                continue
            ctx.stub(f"/usr/bin/{name}", stable_size(pid, name, base), 0o4755 if name in ("sudo", "doas") else 0o755, "elf")
        ctx.stub("/usr/sbin/sshd", stable_size(pid, "sshd", 1057552), 0o755, "elf")
        ctx.stub("/sbin/apk", stable_size(pid, "apk", 74448), 0o755, "elf")
        ctx.stub("/sbin/openrc", stable_size(pid, "openrc", 34896), 0o755, "elf")
        ctx.stub("/sbin/openrc-run", stable_size(pid, "openrc-run", 51280), 0o755, "elf")
        ctx.stub("/lib/ld-musl-x86_64.so.1", stable_size(pid, "musl", 650384), 0o755, "elf")
        ctx.link("/lib/libc.musl-x86_64.so.1", "ld-musl-x86_64.so.1")
        return
    place("/usr/bin", USR_BIN)
    place("/usr/sbin", USR_SBIN)
    libdir = "/usr/lib/x86_64-linux-gnu" if flav == "debian" else "/usr/lib64"
    for name, base in [("libc.so.6", 2216304), ("libm.so.6", 940560), ("libssl.so.3", 667864), ("libcrypto.so.3", 4451632),
                       ("libz.so.1.2.13", 121280), ("libsystemd.so.0.32.0", 871104), ("libpam.so.0.85.1", 63904),
                       ("libselinux.so.1", 166280), ("libpcre2-8.so.0.11.2", 613064), ("libtinfo.so.6.3", 192032)]:
        ctx.stub(f"{libdir}/{name}", stable_size(pid, name, base), 0o755 if "libc" in name else 0o644, "elf")
    ctx.stub("/usr/lib64/ld-linux-x86-64.so.2" if flav == "debian" else "/usr/lib64/ld-linux-x86-64.so.2", stable_size(pid, "ld", 240936), 0o755, "elf")
    if flav == "debian":
        ctx.stub("/usr/bin/vim.basic", stable_size(pid, "vim.basic", 3730312), 0o755, "elf")
        ctx.dir("/etc/alternatives")
        ctx.link("/etc/alternatives/vi", "/usr/bin/vim.basic")
        ctx.link("/etc/alternatives/editor", "/usr/bin/vim.basic")
        ctx.link("/usr/bin/python3", f"python{p.extra.get('python', '3')}") if False else None


def proc_sys(ctx: Ctx) -> None:
    p = ctx.p
    b = p.boot_ts
    for name, text in [("cpuinfo", sysinfo.cpuinfo(p)), ("meminfo", sysinfo.meminfo(p)), ("version", p.kernel_version_line + "\n"),
                       ("mounts", sysinfo.mounts(p)), ("uptime", sysinfo.uptime_text(p)), ("loadavg", sysinfo.loadavg(p)),
                       ("cmdline", sysinfo.cmdline(p)), ("partitions", sysinfo.partitions(p)), ("swaps", sysinfo.swaps(p)),
                       ("filesystems", "nodev\tsysfs\nnodev\ttmpfs\nnodev\tbdev\nnodev\tproc\nnodev\tcgroup\nnodev\tcgroup2\nnodev\tcpuset\nnodev\tdevtmpfs\nnodev\tdebugfs\nnodev\ttracefs\nnodev\tsecurityfs\nnodev\tsockfs\nnodev\tbpf\nnodev\tpipefs\nnodev\tramfs\nnodev\thugetlbfs\nnodev\tdevpts\n\text3\n\text2\n\text4\n\tsquashfs\n\tvfat\nnodev\tmqueue\n\txfs\nnodev\tautofs\n")]:
        ctx.tree.add_file(f"/proc/{name}", text, mode=0o444, own=ctx.own("root"), mtime=p.now - ctx.rng.randint(0, 50), category="proc")
    for e in [ctx.tree.get(f"/proc/{n}") for n in ["cpuinfo", "meminfo", "version", "mounts", "uptime", "loadavg", "cmdline", "partitions", "swaps", "filesystems"]]:
        e.size = 0
    ctx.tree.add_file("/proc/sys/kernel/hostname", p.hostname + "\n", mode=0o644, own=ctx.own("root"), mtime=b, category="proc")
    ctx.tree.add_file("/proc/sys/kernel/osrelease", p.kernel_release + "\n", mode=0o444, own=ctx.own("root"), mtime=b, category="proc")
    ctx.tree.add_file("/proc/sys/kernel/domainname", "(none)\n", mode=0o644, own=ctx.own("root"), mtime=b, category="proc")
    arp = "IP address       HW type     Flags       HW address            Mask     Device\n"
    for h in ([type("G", (), {"ip": p.gateway})()] + list(p.peers[:3])):
        arp += f"{h.ip:<17}0x1         0x2         {ctx.rng.pick(['00:50:56', '52:54:00', 'bc:24:11'])}:{ctx.rng.hexstr(2)}:{ctx.rng.hexstr(2)}:{ctx.rng.hexstr(2)}     *        {p.nic}\n"
    ctx.tree.add_file("/proc/net/arp", arp, mode=0o444, own=ctx.own("root"), mtime=p.now, category="proc")
    dmi = {"vmware": ("VMware, Inc.", "VMware Virtual Platform"), "kvm": ("QEMU", p.product_name),
           "hyperv": ("Microsoft Corporation", "Virtual Machine"), "aws": ("Amazon EC2", p.product_name),
           "bare": ("Dell Inc." if "PowerEdge" in p.product_name else "HPE" if "ProLiant" in p.product_name else "Lenovo", p.product_name)}[p.virt]
    ctx.tree.add_file("/sys/class/dmi/id/sys_vendor", dmi[0] + "\n", mode=0o444, own=ctx.own("root"), mtime=b, category="proc")
    ctx.tree.add_file("/sys/class/dmi/id/product_name", dmi[1] + "\n", mode=0o444, own=ctx.own("root"), mtime=b, category="proc")
    ctx.tree.add_file(f"/sys/class/net/{p.nic}/address", p.mac + "\n", mode=0o444, own=ctx.own("root"), mtime=b, category="proc")
    for d in ["/sys/kernel", "/sys/fs/cgroup", "/sys/block", "/sys/bus", "/sys/devices", "/sys/firmware", "/sys/module", "/sys/power"]:
        ctx.tree.mkdirs(d, mode=0o755, own=ctx.own("root"), mtime=b)
    ctx.tree.mkdirs("/proc/1", mode=0o555, own=ctx.own("root"), mtime=b)
    ctx.tree.mkdirs("/proc/self", mode=0o555, own=ctx.own("root"), mtime=b)


def packages_db(ctx: Ctx, profile: dict) -> None:
    p = ctx.p
    flav = p.flavour
    v = profile.get("versions", {})
    pk = [("bash", "5.1-6ubuntu1.1" if is_ubuntu(p) and p.os_version == "22.04" else "5.2.21-2ubuntu4" if is_ubuntu(p) else "5.2.15-2+b7", "GNU Bourne Again SHell"),
          ("coreutils", "8.32-4.1ubuntu1.2" if p.os_version == "22.04" else "9.4-3ubuntu6" if is_ubuntu(p) else "9.1-1", "GNU core utilities"),
          ("openssh-server", p.ssh_version.split("_", 1)[-1].split()[0].replace("p1 ", "p1-").replace("Ubuntu-", "").replace("Debian-", ""), "secure shell (SSH) server, for secure access from remote machines"),
          ("sudo", "1.9.9-1ubuntu2.4" if p.os_version == "22.04" else "1.9.15p5-3ubuntu5" if is_ubuntu(p) else "1.9.13p3-1+deb12u1", "Provide limited super user privileges to specific users"),
          ("curl", "7.81.0-1ubuntu1.18" if p.os_version == "22.04" else "8.5.0-2ubuntu10.4" if is_ubuntu(p) else "7.88.1-10+deb12u8", "command line tool for transferring data with URL syntax"),
          ("git", v.get("git", "2.39") + ("-1ubuntu1.11" if is_ubuntu(p) else "-1+deb12u1"), "fast, scalable, distributed revision control system"),
          ("python3", v.get("python", "3") + (".6-0ubuntu0.1" if p.os_version == "22.04" else ".3-0ubuntu2" if is_ubuntu(p) else ".2-1+b1"), "interactive high-level object-oriented language (default python3 version)"),
          ("rsyslog", "8.2112.0-2ubuntu2.2" if p.os_version == "22.04" else "8.2312.0-3ubuntu9" if is_ubuntu(p) else "8.2302.0-1", "reliable system and kernel logging daemon")]
    for name, ver in p.extra.get("packages", []):
        pk.append((name, ver, f"{name} package"))
    if flav == "debian":
        txt = ""
        for name, ver, desc in pk:
            txt += (f"Package: {name}\nStatus: install ok installed\nPriority: optional\nSection: admin\nInstalled-Size: {ctx.rng.randint(80, 9000)}\n"
                    f"Maintainer: {'Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>' if is_ubuntu(p) else 'Debian Maintainers'}\n"
                    f"Architecture: amd64\nVersion: {ver}\nDescription: {desc}\n\n")
        ctx.file("/var/lib/dpkg/status", txt, mtime=ctx.clock.update(), category="system")
        ctx.dir("/var/lib/dpkg/info")
        ctx.dir("/var/lib/apt/lists")
        ctx.dir("/var/cache/apt/archives")
    elif flav == "rhel":
        ctx.stub("/var/lib/rpm/rpmdb.sqlite", 40000000 + ctx.rng.randint(0, 9000000), 0o644, "zero", mtime=ctx.clock.update(), category="system")
    else:
        txt = ""
        for name, ver, desc in pk:
            txt += f"C:Q1{ctx.rng.chars(27)}=\nP:{name}\nV:{ver.split('-')[0]}-r{ctx.rng.randint(0, 4)}\nA:x86_64\nS:{ctx.rng.randint(20000, 900000)}\nI:{ctx.rng.randint(60000, 4000000)}\nT:{desc}\n\n"
        ctx.file("/lib/apk/db/installed", txt, mtime=ctx.clock.update(), category="system")
        ctx.file("/etc/apk/world", "\n".join(sorted({"alpine-base", "openssh", "chrony", "curl", "sudo"} | {n for n, _ in p.extra.get("packages", [])})) + "\n", mtime=ctx.clock.update(), category="system")


# --------------------------------------------------------------------------
def homes(ctx: Ctx, profile: dict) -> None:
    from honeyfs.render import linux_homes
    linux_homes.render(ctx, profile)


def logs(ctx: Ctx, profile: dict) -> None:
    from honeyfs.render import linux_logs
    linux_logs.render(ctx, profile)


# --------------------------------------------------------------------------
SHELLS = {
    "debian": "# /etc/shells: valid login shells\n/bin/sh\n/bin/bash\n/usr/bin/bash\n/bin/rbash\n/usr/bin/rbash\n/usr/bin/sh\n/bin/dash\n/usr/bin/dash\n",
    "rhel": "/bin/sh\n/bin/bash\n/usr/bin/sh\n/usr/bin/bash\n",
    "alpine": "# valid login shells\n/bin/sh\n/bin/ash\n/bin/bash\n",
}
NSSWITCH = {
    "debian": "# /etc/nsswitch.conf\n#\n# Example configuration of GNU Name Service Switch functionality.\n# If you have the `glibc-doc-reference' and `info' packages installed, try:\n# `info libc \"Name Service Switch\"' for information about this file.\n\npasswd:         files systemd\ngroup:          files systemd\nshadow:         files systemd\ngshadow:        files systemd\n\nhosts:          files dns\nnetworks:       files\n\nprotocols:      db files\nservices:       db files\nethers:         db files\nrpc:            db files\n\nnetgroup:       nis\n".replace("# Example configuration of GNU Name Service Switch functionality.\n", "# GNU Name Service Switch configuration.\n"),
    "rhel": "# Generated by authselect\n# Do not modify this file manually, use authselect instead. Any user changes will be overwritten.\n\npasswd:     files systemd\ngroup:      files systemd\nnetgroup:   files\nautomount:  files\nservices:   files\nsudoers:    files\nshadow:     files\nhosts:      files myhostname dns\n",
    "alpine": "passwd:\tfiles\ngroup:\tfiles\nhosts:\tfiles dns\n",
}
UBUNTU_LEGAL = ("\nThe programs included with the Ubuntu system are free software;\nthe exact distribution terms for each program are described in the\n"
                "individual files in /usr/share/doc/*/copyright.\n\nUbuntu comes with ABSOLUTELY NO WARRANTY, to the extent permitted by\napplicable law.\n\n")
DEBIAN_MOTD = ("\nThe programs included with the Debian GNU/Linux system are free software;\nthe exact distribution terms for each program are described in the\n"
               "individual files in /usr/share/doc/*/copyright.\n\nDebian GNU/Linux comes with ABSOLUTELY NO WARRANTY, to the extent\npermitted by applicable law.\n")
ALPINE_MOTD = ("Welcome to Alpine!\n\nThe Alpine Wiki contains a large amount of how-to guides and general\ninformation about administrating Alpine systems.\n"
               "See <https://wiki.alpinelinux.org/>.\n\nYou can setup the system with the command: setup-alpine\n\nYou may change this message by editing /etc/motd.\n\n")
MOTD_HEADER = ("#!/bin/sh\n#\n#    00-header - create the header of the MOTD\n#    Copyright (C) 2009-2010 Canonical Ltd.\n#\n"
               "[ -r /etc/lsb-release ] && . /etc/lsb-release\n\nif [ -z \"$DISTRIB_DESCRIPTION\" ] && [ -x /usr/bin/lsb_release ]; then\n"
               "\t# Fall back to using the very slow lsb_release utility\n\tDISTRIB_DESCRIPTION=$(lsb_release -s -d)\nfi\n\n"
               "printf \"Welcome to %s (%s %s %s)\\n\" \"$DISTRIB_DESCRIPTION\" \"$(uname -o)\" \"$(uname -r)\" \"$(uname -m)\"\n")
MOTD_HELP = ("#!/bin/sh\n#\n#    10-help-text - print the help text associated with the distro\n#\n\n"
             "printf \"\\n\"\nprintf \" * Documentation:  https://help.ubuntu.com\\n\"\nprintf \" * Management:     https://landscape.canonical.com\\n\"\n"
             "printf \" * Support:        https://ubuntu.com/pro\\n\"\n")
SELINUX_CONFIG = ("\n# This file controls the state of SELinux on the system.\n# SELINUX= can take one of these three values:\n"
                  "#     enforcing - SELinux security policy is enforced.\n#     permissive - SELinux prints warnings instead of enforcing.\n"
                  "#     disabled - No SELinux policy is loaded.\nSELINUX={mode}\n# SELINUXTYPE= can take one of these three values:\n"
                  "#     targeted - Targeted processes are protected,\n#     minimum - Modification of targeted policy. Only selected processes are protected.\n"
                  "#     mls - Multi Level Security protection.\nSELINUXTYPE=targeted\n\n")
DEBIAN_CRONTAB = ("# /etc/crontab: system-wide crontab\n# Unlike any other crontab you don't have to run the `crontab'\n"
                  "# command to install the new version when you edit this file\n# and files in /etc/cron.d. These files also have username fields,\n"
                  "# that none of the other crontabs do.\n\nSHELL=/bin/sh\n# You can also override PATH, but by default, newer versions inherit it from the environment\n"
                  "#PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n\n# Example of job definition:\n# .---------------- minute (0 - 59)\n"
                  "# |  .------------- hour (0 - 23)\n# |  |  .---------- day of month (1 - 31)\n# |  |  |  .------- month (1 - 12) OR jan,feb,mar,apr ...\n"
                  "# |  |  |  |  .---- day of week (0 - 6) (Sunday=0 or 7) OR sun,mon,tue,wed,thu,fri,sat\n# |  |  |  |  |\n"
                  "# *  *  *  *  * user-name command to be executed\n17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly\n"
                  "25 6\t* * *\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }\n"
                  "47 6\t* * 7\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.weekly; }\n"
                  "52 6\t1 * *\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.monthly; }\n#\n")
RHEL_CRONTAB = ("SHELL=/bin/bash\nPATH=/sbin:/bin:/usr/sbin:/usr/bin\nMAILTO=root\n\n# For details see man 4 crontabs\n\n"
                "# Example of job definition:\n# .---------------- minute (0 - 59)\n# |  .------------- hour (0 - 23)\n"
                "# |  |  .---------- day of month (1 - 31)\n# |  |  |  .------- month (1 - 12) OR jan,feb,mar,apr ...\n"
                "# |  |  |  |  .---- day of week (0 - 6) (Sunday=0 or 7) OR sun,mon,tue,wed,thu,fri,sat\n# |  |  |  |  |\n"
                "# *  *  *  *  * user-name  command to be executed\n\n")
ALPINE_CRONTAB = ("# do daily/weekly/monthly maintenance\n# min\thour\tday\tmonth\tweekday\tcommand\n*/15\t*\t*\t*\t*\trun-parts /etc/periodic/15min\n"
                  "0\t*\t*\t*\t*\trun-parts /etc/periodic/hourly\n0\t2\t*\t*\t*\trun-parts /etc/periodic/daily\n0\t3\t*\t*\t6\trun-parts /etc/periodic/weekly\n"
                  "0\t5\t1\t*\t*\trun-parts /etc/periodic/monthly\n\n")
ALPINE_INITTAB = ("# /etc/inittab\n\n::sysinit:/sbin/openrc sysinit\n::sysinit:/sbin/openrc boot\n::wait:/sbin/openrc default\n\n"
                  "# Set up a couple of getty's\ntty1::respawn:/sbin/getty 38400 tty1\ntty2::respawn:/sbin/getty 38400 tty2\n\n"
                  "# Stuff to do for the 3-finger salute\n::ctrlaltdel:/sbin/reboot\n\n# Stuff to do before rebooting\n::shutdown:/sbin/openrc shutdown\n")
DEBIAN_PROFILE = ("# /etc/profile: system-wide .profile file for the Bourne shell (sh(1))\n# and Bourne compatible shells (bash(1), ksh(1), ash(1), ...).\n\n"
                  "if [ \"$(id -u)\" -eq 0 ]; then\n  PATH=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"\nelse\n"
                  "  PATH=\"/usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games\"\nfi\nexport PATH\n\n"
                  "if [ -d /etc/profile.d ]; then\n  for i in /etc/profile.d/*.sh; do\n    if [ -r $i ]; then\n      . $i\n    fi\n  done\n  unset i\nfi\n")
UBUNTU_SOURCES_LIST = ("# See http://help.ubuntu.com/community/UpgradeNotes for how to upgrade to\n# newer versions of the distribution.\n"
                       "deb http://archive.ubuntu.com/ubuntu/ {code} main restricted\ndeb http://archive.ubuntu.com/ubuntu/ {code}-updates main restricted\n"
                       "deb http://archive.ubuntu.com/ubuntu/ {code} universe\ndeb http://archive.ubuntu.com/ubuntu/ {code}-updates universe\n"
                       "deb http://archive.ubuntu.com/ubuntu/ {code} multiverse\ndeb http://archive.ubuntu.com/ubuntu/ {code}-updates multiverse\n"
                       "deb http://archive.ubuntu.com/ubuntu/ {code}-backports main restricted universe multiverse\n"
                       "deb http://security.ubuntu.com/ubuntu {code}-security main restricted\ndeb http://security.ubuntu.com/ubuntu {code}-security universe\n"
                       "deb http://security.ubuntu.com/ubuntu {code}-security multiverse\n")
UBUNTU_DEB822 = ("Types: deb\nURIs: http://archive.ubuntu.com/ubuntu/\nSuites: {code} {code}-updates {code}-backports\n"
                 "Components: main restricted universe multiverse\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n\n"
                 "Types: deb\nURIs: http://security.ubuntu.com/ubuntu/\nSuites: {code}-security\nComponents: main restricted universe multiverse\n"
                 "Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n")
DEBIAN_SOURCES = ("deb http://deb.debian.org/debian/ bookworm main non-free-firmware\ndeb-src http://deb.debian.org/debian/ bookworm main non-free-firmware\n\n"
                  "deb http://security.debian.org/debian-security bookworm-security main non-free-firmware\n"
                  "deb-src http://security.debian.org/debian-security bookworm-security main non-free-firmware\n\n"
                  "# bookworm-updates, to get updates before a point release is made;\n# see https://www.debian.org/doc/manuals/debian-reference/ch02.en.html#_updates_and_backports\n"
                  "deb http://deb.debian.org/debian/ bookworm-updates main non-free-firmware\ndeb-src http://deb.debian.org/debian/ bookworm-updates main non-free-firmware\n")
ROCKY_REPO = ("[baseos]\nname=Rocky Linux $releasever - BaseOS\nmirrorlist=https://mirrors.rockylinux.org/mirrorlist?arch=$basearch&repo=BaseOS-$releasever$rltype\n"
              "#baseurl=http://dl.rockylinux.org/$contentdir/$releasever/BaseOS/$basearch/os/\ngpgcheck=1\nenabled=1\ncountme=1\nmetadata_expire=6h\n"
              "gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9\n\n[appstream]\nname=Rocky Linux $releasever - AppStream\n"
              "mirrorlist=https://mirrors.rockylinux.org/mirrorlist?arch=$basearch&repo=AppStream-$releasever$rltype\n"
              "#baseurl=http://dl.rockylinux.org/$contentdir/$releasever/AppStream/$basearch/os/\ngpgcheck=1\nenabled=1\ncountme=1\nmetadata_expire=6h\n"
              "gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9\n")
ROCKY_EXTRAS = ("[extras]\nname=Rocky Linux $releasever - Extras\nmirrorlist=https://mirrors.rockylinux.org/mirrorlist?arch=$basearch&repo=extras-$releasever$rltype\n"
                "#baseurl=http://dl.rockylinux.org/$contentdir/$releasever/extras/$basearch/os/\ngpgcheck=1\nenabled=1\ncountme=1\nmetadata_expire=6h\n"
                "gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9\n")
SUDOERS = ("#\n# This file MUST be edited with the 'visudo' command as root.\n#\n# Please consider adding local content in /etc/sudoers.d/ instead of\n"
           "# directly modifying this file.\n#\n# See the man page for details on how to write a sudoers file.\n#\n"
           "Defaults\tenv_reset\nDefaults\tmail_badpass\nDefaults\tsecure_path=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin\"\n"
           "Defaults\tuse_pty\n\n# Host alias specification\n\n# User alias specification\n\n# Cmnd alias specification\n\n"
           "# User privilege specification\nroot\tALL=(ALL:ALL) ALL\n\n# Members of the admin group may gain root privileges\n{pct}admin ALL=(ALL) ALL\n\n"
           "# Allow members of group {group} to execute any command\n{pct}{group}\tALL=(ALL:ALL) ALL\n\n"
           "# See sudoers(5) for more information on \"@include\" directives:\n\n@includedir /etc/sudoers.d\n")
LOGROTATE = ("# see \"man logrotate\" for details\n\n# global options do not affect preceding include directives\n\n# rotate log files weekly\nweekly\n\n"
             "# keep 4 weeks worth of backlogs\nrotate 4\n\n# create new (empty) log files after rotating old ones\ncreate\n\n"
             "# use date as a suffix of the rotated file\n#dateext\n\n# uncomment this if you want your log files compressed\n#compress\n\n"
             "# packages drop log rotation information into this directory\ninclude /etc/logrotate.d\n\n# system-specific logs may also be configured here.\n")
RSYSLOG_ROTATE = ("/var/log/syslog\n/var/log/mail.log\n/var/log/kern.log\n/var/log/auth.log\n/var/log/user.log\n/var/log/cron.log\n{\n"
                  "\trotate 4\n\tweekly\n\tmissingok\n\tnotifempty\n\tcompress\n\tdelaycompress\n\tsharedscripts\n\tpostrotate\n"
                  "\t\t/usr/lib/rsyslog/rsyslog-rotate\n\tendscript\n}\n")
RESOLVED_STUB = ("# This is /run/systemd/resolve/stub-resolv.conf managed by man:systemd-resolved(8).\n# Do not edit.\n#\n"
                 "# This file might be symlinked as /etc/resolv.conf. If you're looking at\n# /etc/resolv.conf and seeing this text, you have followed the symlink.\n#\n"
                 "# This is a dynamic resolv.conf file for connecting local clients to the\n# internal DNS stub resolver of systemd-resolved. This file lists all\n"
                 "# configured search domains.\n#\n# Run \"resolvectl status\" to see details about the uplink DNS servers\n# currently in use.\n#\n"
                 "# Third party programs should typically not access this file directly, but only\n# through the symlink at /etc/resolv.conf. To manage man:resolv.conf(5) in a\n"
                 "# different way, replace this symlink by a static file or a different symlink.\n#\n# See man:systemd-resolved.service(8) for details about the supported modes of\n"
                 "# operation for /etc/resolv.conf.\n\nnameserver 127.0.0.53\noptions edns0 trust-ad\nsearch {search}\n")
SSHD_DEBIAN = ("\n# This is the sshd server system-wide configuration file.  See\n# sshd_config(5) for more information.\n\n"
               "# This sshd was compiled with PATH=/usr/local/bin:/usr/bin:/bin:/usr/games\n\n"
               "# The strategy used for options in the default sshd_config shipped with\n# OpenSSH is to specify options with their default value where\n"
               "# possible, but leave them commented.  Uncommented options override the\n# default value.\n\nInclude /etc/ssh/sshd_config.d/*.conf\n\n"
               "#Port 22\n#AddressFamily any\n#ListenAddress 0.0.0.0\n#ListenAddress ::\n\n#HostKey /etc/ssh/ssh_host_rsa_key\n"
               "#HostKey /etc/ssh/ssh_host_ecdsa_key\n#HostKey /etc/ssh/ssh_host_ed25519_key\n\n# Ciphers and keying\n#RekeyLimit default none\n\n"
               "# Logging\n#SyslogFacility AUTH\n#LogLevel INFO\n\n# Authentication:\n\n#LoginGraceTime 2m\n#PermitRootLogin prohibit-password\n"
               "#StrictModes yes\n#MaxAuthTries 6\n#MaxSessions 10\n\n#PubkeyAuthentication yes\n\n"
               "# Expect .ssh/authorized_keys2 to be disregarded by default in future.\n#AuthorizedKeysFile\t.ssh/authorized_keys .ssh/authorized_keys2\n\n"
               "#AuthorizedPrincipalsFile none\n\n#AuthorizedKeysCommand none\n#AuthorizedKeysCommandUser nobody\n\n"
               "# To disable tunneled clear text passwords, change to no here!\n#PasswordAuthentication yes\n#PermitEmptyPasswords no\n\n"
               "# Change to yes to enable challenge-response passwords (beware issues with\n# some PAM modules and threads)\n{kbd} no\n\n"
               "# Kerberos options\n#KerberosAuthentication no\n#KerberosOrLocalPasswd yes\n#KerberosTicketCleanup yes\n#KerberosGetAFSToken no\n\n"
               "# GSSAPI options\n#GSSAPIAuthentication no\n#GSSAPICleanupCredentials yes\n#GSSAPIStrictAcceptorCheck yes\n#GSSAPIKeyExchange no\n\n"
               "UsePAM yes\n\n#AllowAgentForwarding yes\n#AllowTcpForwarding yes\n#GatewayPorts no\nX11Forwarding yes\n#X11DisplayOffset 10\n"
               "#X11UseLocalhost yes\n#PermitTTY yes\nPrintMotd no\n#PrintLastLog yes\n#TCPKeepAlive yes\n#PermitUserEnvironment no\n"
               "#Compression delayed\n#ClientAliveInterval 0\n#ClientAliveCountMax 3\n#UseDNS no\n#PidFile /run/sshd.pid\n#MaxStartups 10:30:100\n"
               "#PermitTunnel no\n#ChrootDirectory none\n#VersionAddendum none\n\n# no default banner path\n#Banner none\n\n"
               "# Allow client to pass locale environment variables\nAcceptEnv LANG LC_*\n\n# override default of no subsystems\n"
               "Subsystem\tsftp\t{sftp}\n")
SSHD_RHEL = ("#\t$OpenBSD: sshd_config,v 1.104 2021/07/02 05:11:21 dtucker Exp $\n\n# This is the sshd server system-wide configuration file.  See\n"
             "# sshd_config(5) for more information.\n\n# This sshd was compiled with PATH=/usr/local/bin:/usr/bin:/usr/local/sbin:/usr/sbin\n\n"
             "# To modify the system-wide sshd configuration, create a  *.conf  file under\n#  /etc/ssh/sshd_config.d/  which will be automatically\n"
             "# included below\nInclude /etc/ssh/sshd_config.d/*.conf\n\n#Port 22\n#AddressFamily any\n#ListenAddress 0.0.0.0\n#ListenAddress ::\n\n"
             "#HostKey /etc/ssh/ssh_host_rsa_key\n#HostKey /etc/ssh/ssh_host_ecdsa_key\n#HostKey /etc/ssh/ssh_host_ed25519_key\n\n"
             "# Logging\n#SyslogFacility AUTH\n#LogLevel INFO\n\n# Authentication:\n\n#LoginGraceTime 2m\n#PermitRootLogin prohibit-password\n"
             "#StrictModes yes\n#MaxAuthTries 6\n#MaxSessions 10\n\n#PubkeyAuthentication yes\n\nAuthorizedKeysFile\t.ssh/authorized_keys\n\n"
             "# To disable tunneled clear text passwords, change to no here!\n#PasswordAuthentication yes\n#PermitEmptyPasswords no\n\n"
             "# Change to no to disable s/key passwords\n#KbdInteractiveAuthentication yes\n\n#UsePAM no\n\n#AllowAgentForwarding yes\n"
             "#AllowTcpForwarding yes\n#GatewayPorts no\n#X11Forwarding no\n#PrintMotd yes\n#PrintLastLog yes\n#TCPKeepAlive yes\n#UseDNS no\n\n"
             "# override default of no subsystems\nSubsystem\tsftp\t{sftp}\n")
SSHD_ALPINE = ("#\t$OpenBSD: sshd_config,v 1.104 2021/07/02 05:11:21 dtucker Exp $\n\n# This is the sshd server system-wide configuration file.  See\n"
               "# sshd_config(5) for more information.\n\n#Port 22\n#AddressFamily any\n#ListenAddress 0.0.0.0\n\n"
               "#HostKey /etc/ssh/ssh_host_rsa_key\n#HostKey /etc/ssh/ssh_host_ecdsa_key\n#HostKey /etc/ssh/ssh_host_ed25519_key\n\n"
               "# Authentication:\n\n#LoginGraceTime 2m\n#PermitRootLogin prohibit-password\n#StrictModes yes\n#MaxAuthTries 6\n\n"
               "AuthorizedKeysFile\t.ssh/authorized_keys\n\n#PasswordAuthentication yes\n#PermitEmptyPasswords no\n\n"
               "AllowTcpForwarding no\nGatewayPorts no\nX11Forwarding no\n\n# override default of no subsystems\nSubsystem\tsftp\t{sftp}\n")
WHICH_SCRIPT = ("#! /bin/sh\nset -ef\n\nif test -n \"$KSH_VERSION\"; then\n\tputs() {\n\t\tprint -r -- \"$*\"\n\t}\nelse\n\tputs() {\n"
                "\t\tprintf '%s\\n' \"$*\"\n\t}\nfi\n\nALLMATCHES=0\n\nwhile getopts a whichopts\ndo\n\tcase \"$whichopts\" in\n"
                "\t\ta) ALLMATCHES=1 ;;\n\t\t?) puts \"Usage: $0 [-a] args\"; exit 2 ;;\n\tesac\ndone\nshift $(($OPTIND - 1))\n")
