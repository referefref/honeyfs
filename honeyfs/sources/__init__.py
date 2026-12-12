"""Content sources: organisation-level litter for existing honeypots and decoys.

Each source renders from the shared Org world model (honeyfs.org) into a Tree
or into files that other tools load directly: SMB share trees, database init
scripts, Maildir mailboxes, a static intranet, git repositories.
"""
from __future__ import annotations

from dataclasses import dataclass

from honeyfs.rng import Rng


@dataclass
class OrgHost:
    key: str
    name: str
    fqdn: str
    ip: str


def org_hosts(org, peers=None) -> list:
    """Internal hosts named in documents. Uses a host persona's peers when given."""
    if peers:
        return [OrgHost(h.key, h.name, h.fqdn, h.ip) for h in peers]
    r = Rng(org.seed, "org-hosts")
    net = f"10.{r.randint(1, 250)}.{r.randint(0, 254)}"
    out = []
    used = set()
    for key, short in [("dc", "dc"), ("fs", "fs"), ("db", "sql"), ("web", "web"), ("mail", "mail"), ("git", "git"),
                       ("backup", "backup"), ("monitor", "mon"), ("vpn", "vpn")]:
        n = r.randint(1, 3)
        name = f"{org.site}-{short}{n:02d}" if r.chance(0.5) else f"{short}{n:02d}"
        ip_last = r.randint(5, 240)
        while ip_last in used:
            ip_last = r.randint(5, 240)
        used.add(ip_last)
        out.append(OrgHost(key, name, f"{name}.{org.internal_domain}", f"{net}.{ip_last}"))
    return out
