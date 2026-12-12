"""Roles: what a machine is for. A role decides services, users and lures."""
from __future__ import annotations

from typing import Any

from honeyfs.rng import Rng

ROLES: dict[str, dict[str, Any]] = {
    "web-server": {
        "description": "public web application server",
        "short": ["web", "www", "app", "web-prd", "nginx"],
        "win_short": ["WEB", "IIS", "APP"],
        "peers": ["db", "backup", "monitor", "git", "jump"],
    },
    "database-server": {
        "description": "database server for internal applications",
        "short": ["db", "sql", "pgsql", "mysql", "data"],
        "win_short": ["SQL", "DB"],
        "peers": ["web", "app", "backup", "monitor", "jump"],
    },
    "file-server": {
        "description": "departmental file server with shared folders",
        "short": ["fs", "files", "nas", "share", "filesrv"],
        "win_short": ["FS", "FILE", "FILES"],
        "peers": ["dc", "backup", "monitor", "print"],
    },
    "dev-workstation": {
        "description": "software developer's workstation",
        "short": ["dev", "devbox", "build-dev", "ws"],
        "win_short": ["DEV", "LT", "WS"],
        "peers": ["git", "ci", "db", "registry", "wiki", "jump"],
    },
    "mail-server": {
        "description": "mail server (SMTP relay and IMAP mailboxes)",
        "short": ["mail", "mx", "smtp", "mta"],
        "win_short": ["MAIL", "EXCH"],
        "peers": ["dc", "backup", "monitor", "web"],
    },
    "ci-server": {
        "description": "continuous integration and build server",
        "short": ["ci", "build", "jenkins", "runner"],
        "win_short": ["BUILD", "CI", "JENKINS"],
        "peers": ["git", "registry", "db", "web", "monitor"],
    },
    "domain-controller": {
        "description": "Active Directory domain controller and DNS server",
        "short": ["dc"],
        "win_short": ["DC", "ADDC", "AD"],
        "peers": ["dc", "fs", "mail", "backup", "sql"],
    },
    "mobile-device": {
        "description": "employee mobile phone",
        "short": ["phone"],
        "win_short": ["PHONE"],
        "peers": ["mail", "vpn"],
    },
    "iot-device": {
        "description": "embedded network device",
        "short": ["device"],
        "win_short": ["DEVICE"],
        "peers": [],
    },
}

PEER_SHORT = {
    "db": ["db", "sql", "pgsql", "mysql"],
    "web": ["web", "www"],
    "app": ["app", "api"],
    "backup": ["backup", "bkp", "vault"],
    "monitor": ["mon", "zabbix", "grafana", "nagios"],
    "git": ["git", "gitlab", "gitea"],
    "jump": ["jump", "bastion", "admin"],
    "ci": ["ci", "jenkins", "build"],
    "registry": ["registry", "harbor", "nexus"],
    "wiki": ["wiki", "confluence", "docs"],
    "dc": ["dc", "ad"],
    "print": ["print", "prn"],
    "mail": ["mail", "mx"],
    "fs": ["fs", "files"],
    "sql": ["sql", "db"],
}

# Service accounts created by packages: name -> (gecos, home, shell, fixed uid by flavour)
SERVICE_USERS: dict[str, dict[str, Any]] = {
    "postgres": {"gecos": {"debian": "PostgreSQL administrator,,,", "rhel": "PostgreSQL Server", "alpine": "PostgreSQL user"},
                 "home": {"debian": "/var/lib/postgresql", "rhel": "/var/lib/pgsql", "alpine": "/var/lib/postgresql"},
                 "shell": {"debian": "/bin/bash", "rhel": "/bin/bash", "alpine": "/bin/sh"},
                 "fixed": {"rhel": 26, "alpine": 70}},
    "mysql": {"gecos": {"debian": "MySQL Server,,,", "rhel": "MySQL Server", "alpine": "mysql"},
              "home": {"debian": "/nonexistent", "rhel": "/var/lib/mysql", "alpine": "/var/lib/mysql"},
              "shell": {"debian": "/bin/false", "rhel": "/sbin/nologin", "alpine": "/sbin/nologin"},
              "fixed": {"rhel": 27}},
    "nginx": {"gecos": {"rhel": "Nginx web server", "alpine": "nginx"},
              "home": {"rhel": "/var/lib/nginx", "alpine": "/var/lib/nginx"},
              "shell": {"rhel": "/sbin/nologin", "alpine": "/sbin/nologin"}, "fixed": {}},
    "apache": {"gecos": {"rhel": "Apache", "alpine": "apache"}, "home": {"rhel": "/usr/share/httpd", "alpine": "/var/www"},
               "shell": {"rhel": "/sbin/nologin", "alpine": "/sbin/nologin"}, "fixed": {"rhel": 48}},
    "postfix": {"gecos": {"debian": "", "rhel": "", "alpine": "postfix"},
                "home": {"debian": "/var/spool/postfix", "rhel": "/var/spool/postfix", "alpine": "/var/spool/postfix"},
                "shell": {"debian": "/usr/sbin/nologin", "rhel": "/sbin/nologin", "alpine": "/sbin/nologin"},
                "fixed": {"rhel": 89}},
    "dovecot": {"gecos": {"debian": "Dovecot mail server,,,", "rhel": "Dovecot IMAP server", "alpine": "dovecot"},
                "home": {"debian": "/usr/lib/dovecot", "rhel": "/usr/libexec/dovecot", "alpine": "/dev/null"},
                "shell": {"debian": "/usr/sbin/nologin", "rhel": "/sbin/nologin", "alpine": "/sbin/nologin"},
                "fixed": {"rhel": 97}},
    "dovenull": {"gecos": {"debian": "Dovecot login user,,,", "rhel": "Dovecot's unauthorized user", "alpine": "dovenull"},
                 "home": {"debian": "/nonexistent", "rhel": "/usr/libexec/dovecot", "alpine": "/dev/null"},
                 "shell": {"debian": "/usr/sbin/nologin", "rhel": "/sbin/nologin", "alpine": "/sbin/nologin"},
                 "fixed": {}},
    "vmail": {"gecos": {"debian": "Virtual mail user", "rhel": "Virtual mail user", "alpine": "vmail"},
              "home": {"debian": "/var/vmail", "rhel": "/var/vmail", "alpine": "/var/vmail"},
              "shell": {"debian": "/usr/sbin/nologin", "rhel": "/sbin/nologin", "alpine": "/sbin/nologin"},
              "fixed": {"debian": 5000, "rhel": 5000, "alpine": 5000}},
    "jenkins": {"gecos": {"debian": "Jenkins,,,", "rhel": "Jenkins Automation Server", "alpine": "jenkins"},
                "home": {"debian": "/var/lib/jenkins", "rhel": "/var/lib/jenkins", "alpine": "/var/lib/jenkins"},
                "shell": {"debian": "/bin/bash", "rhel": "/bin/false", "alpine": "/bin/sh"}, "fixed": {}},
    "gitlab-runner": {"gecos": {"debian": "GitLab Runner", "rhel": "GitLab Runner", "alpine": "gitlab-runner"},
                      "home": {"debian": "/home/gitlab-runner", "rhel": "/home/gitlab-runner", "alpine": "/home/gitlab-runner"},
                      "shell": {"debian": "/bin/bash", "rhel": "/bin/bash", "alpine": "/bin/sh"}, "fixed": {}},
    "opendkim": {"gecos": {"debian": "", "rhel": "OpenDKIM Milter", "alpine": "opendkim"},
                 "home": {"debian": "/run/opendkim", "rhel": "/run/opendkim", "alpine": "/run/opendkim"},
                 "shell": {"debian": "/usr/sbin/nologin", "rhel": "/sbin/nologin", "alpine": "/sbin/nologin"}, "fixed": {}},
}


def choose_stack(role: str, profile: dict[str, Any], rng: Rng) -> dict[str, Any]:
    """Pick the concrete software for a role on a given profile."""
    fam = profile["family"]
    flav = profile.get("flavour", fam)
    st: dict[str, Any] = {}
    if fam == "linux":
        mysql_name = "mariadb" if profile.get("versions", {}).get("mysql") == "mariadb" else rng.pick(["mysql", "mariadb"])
        if role == "web-server":
            st["web"] = rng.pick(["nginx", "nginx", "apache"])
            st["app"] = rng.pick(["wordpress", "laravel", "django", "node", "intranet"])
            st["appdb"] = "mysql" if st["app"] in ("wordpress", "laravel") else "postgresql"
            st["mysql_flavour"] = mysql_name
            st["php"] = st["app"] in ("wordpress", "laravel", "intranet")
            st["certbot"] = rng.chance(0.6)
        elif role == "database-server":
            st["db"] = rng.pick(["postgresql", "mysql"])
            st["mysql_flavour"] = mysql_name
        elif role == "file-server":
            st["samba"] = True
            st["nfs"] = rng.chance(0.4)
        elif role == "dev-workstation":
            st["docker"] = True
            st["languages"] = rng.subset(["python", "node", "go", "java"], rng.randint(2, 3))
        elif role == "mail-server":
            st["mta"] = "postfix"
            st["imap"] = "dovecot"
            st["dkim"] = rng.chance(0.6)
            st["virtual"] = rng.chance(0.5)
        elif role == "ci-server":
            st["ci"] = rng.pick(["jenkins", "jenkins", "gitlab-runner"])
            st["docker"] = True
    elif fam == "windows":
        if role == "web-server":
            st["web"] = "iis"
            st["app"] = rng.pick(["aspnet", "aspnet", "php"])
        elif role == "database-server":
            st["db"] = "mssql"
        elif role == "ci-server":
            st["ci"] = "jenkins"
        elif role == "file-server":
            st["shares"] = True
        elif role == "dev-workstation":
            st["languages"] = rng.subset(["dotnet", "python", "node", "java"], rng.randint(2, 3))
        elif role == "domain-controller":
            st["adds"] = True
    elif fam == "macos":
        st["languages"] = rng.subset(["python", "node", "go", "swift", "java"], rng.randint(2, 3))
        st["docker"] = rng.chance(0.7)
    elif fam == "busybox":
        st["device"] = profile.get("device", "router")
    st["flavour"] = flav
    return st


def service_accounts(role: str, stack: dict[str, Any]) -> list[str]:
    names: list[str] = []
    flav = stack.get("flavour")
    if role == "web-server":
        if flav in ("rhel", "alpine"):
            names.append("nginx" if stack.get("web") == "nginx" else "apache")
    if role == "database-server":
        names.append("postgres" if stack.get("db") == "postgresql" else "mysql")
    if role == "mail-server":
        names += ["postfix", "dovecot", "dovenull"]
        if stack.get("dkim"):
            names.append("opendkim")
        if stack.get("virtual"):
            names.append("vmail")
    if role == "ci-server":
        names.append(stack.get("ci", "jenkins"))
    return names
