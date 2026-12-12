"""Cowrie exporter: fs.pickle, contents_path, txtcmds, process list and a cowrie.cfg snippet.

The pickle uses Cowrie's entry layout (shell/fs.py):
[name, type, uid, gid, size, mode, ctime, contents, target, realfile]
with type 0 link, 1 dir, 2 file, 3 block, 4 char. Directories hold a list
of child entries. Text files carry their bytes in `contents` (Cowrie 2.6 and
later read them from the pickle) and are also written under contents_path;
stub binaries have an empty list and only a size, like Cowrie's own pickle.
"""
from __future__ import annotations

import json
import pickle
import stat
from pathlib import Path
from typing import Optional

from honeyfs.exporters import export_dir
from honeyfs.persona import Persona
from honeyfs.render import sysinfo
from honeyfs.tree import Tree

A_NAME, A_TYPE, A_UID, A_GID, A_SIZE, A_MODE, A_CTIME, A_CONTENTS, A_TARGET, A_REALFILE = range(10)
T_LINK, T_DIR, T_FILE, T_BLK, T_CHR = 0, 1, 2, 3, 4

KEEP_FROM_BASE = ("/usr/lib", "/usr/share", "/usr/libexec", "/usr/include", "/lib", "/lib64")


class _NoGlobals(pickle.Unpickler):
    def find_class(self, module, name):  # pragma: no cover - only hit by malicious pickles
        raise pickle.UnpicklingError(f"refusing global {module}.{name}")


def safe_load(path: Path):
    with open(path, "rb") as f:
        return _NoGlobals(f).load()


def build_pickle(tree: Tree, embed: bool = True) -> list:
    nodes: dict = {}
    order = sorted(tree.entries, key=lambda p: (p.count("/"), p))
    for path in order:
        e = tree.entries[path]
        if e.kind == "dir":
            typ, mode, size, contents = T_DIR, stat.S_IFDIR | e.mode, 0 if path.startswith(("/proc", "/sys")) else 4096, []
        elif e.kind == "link":
            typ, mode, size, contents = T_LINK, stat.S_IFLNK | 0o777, len(e.target or ""), []
        elif e.kind in ("chr", "blk"):
            typ = T_CHR if e.kind == "chr" else T_BLK
            mode, size, contents = (stat.S_IFCHR if e.kind == "chr" else stat.S_IFBLK) | e.mode, 0, []
        else:
            typ, mode, size = T_FILE, stat.S_IFREG | e.mode, e.length
            contents = bytes(e.data) if (embed and e.data is not None) else []
        target = None
        if e.kind == "link":
            tgt = e.target or ""
            if not tgt.startswith("/"):
                base = e.parent.rstrip("/")
                parts = [x for x in (base + "/" + tgt).split("/")]
                out: list = []
                for x in parts:
                    if x in ("", "."):
                        continue
                    if x == "..":
                        if out:
                            out.pop()
                        continue
                    out.append(x)
                tgt = "/" + "/".join(out)
            target = tgt
        node = [e.name if path != "/" else "/", typ, max(0, e.uid), max(0, e.gid), size, mode, int(e.mtime), contents, target, None]
        nodes[path] = node
        if path != "/":
            nodes[e.parent][A_CONTENTS].append(node)
    return nodes["/"]


def merge_base(gen: list, base: list) -> int:
    """Add library entries from a Cowrie base pickle that the generated tree lacks."""
    added = 0

    def find(node, parts):
        for p in parts:
            nxt = next((c for c in node[A_CONTENTS] if c[A_NAME] == p), None) if node[A_TYPE] == T_DIR else None
            if nxt is None:
                return None
            node = nxt
        return node

    def walk(bnode, path):
        nonlocal added
        for c in bnode[A_CONTENTS] if bnode[A_TYPE] == T_DIR else []:
            cp = f"{path}/{c[A_NAME]}" if path != "/" else f"/{c[A_NAME]}"
            if not cp.startswith(KEEP_FROM_BASE) and not any(k.startswith(cp + "/") for k in KEEP_FROM_BASE):
                continue
            parent = find(gen, [x for x in path.split("/") if x])
            if parent is None or parent[A_TYPE] != T_DIR:
                continue
            have = next((x for x in parent[A_CONTENTS] if x[A_NAME] == c[A_NAME]), None)
            if have is None:
                if cp.startswith(KEEP_FROM_BASE):
                    parent[A_CONTENTS].append(c)
                    added += 1
            elif have[A_TYPE] == T_DIR and c[A_TYPE] == T_DIR:
                walk(c, cp)
    walk(base, "/")
    return added


def userdb(p: Persona) -> str:
    pw = p.extra.get("passwords", [])
    lines = ["# Suggested by honeyfs for this persona: accept a few weak passwords for real accounts,",
             "# reject everything else (unknown users are refused, as on a real host)."]
    lines += [f"root:x:{x}" for x in pw[:3]]
    for u in p.humans()[:3]:
        lines.append(f"{u.name}:x:{pw[(u.uid) % len(pw)] if pw else '*'}")
    lines.append("root:x:!root")
    return "\n".join(lines) + "\n"


def export(p: Persona, tree: Tree, dest: Path, prefix: Optional[str] = None, base_pickle: Optional[Path] = None,
           embed: bool = True) -> dict:
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    prefix = (prefix or str(dest.resolve())).rstrip("/").replace("\\", "/")
    # contents_path: text files only (no stubs, no runtime binaries)
    text_tree = Tree()
    for e in tree:
        if e.kind == "file" and e.data is not None:
            text_tree.add_file(e.path, e.data, mode=e.mode, own=(e.uid, e.gid, e.owner, e.group), mtime=e.mtime, category=e.category)
    export_dir(text_tree, dest / "contents", dest / "contents.meta.json")
    root = build_pickle(tree, embed=embed)
    added = 0
    if base_pickle:
        added = merge_base(root, safe_load(Path(base_pickle)))
    with open(dest / "fs.pickle", "wb") as f:
        pickle.dump(root, f, protocol=4)
    # txtcmds: canned output for commands Cowrie prints from files
    tx = Tree()
    bin_dir = "/usr/bin" if tree.get("/usr/bin/df") else "/bin"
    sbin_dir = "/usr/bin"
    canned = {f"{bin_dir}/df": sysinfo.df_output(p), f"{bin_dir}/mount": sysinfo.mounts(p).replace(" 0 0", ""),
              f"{bin_dir}/dmesg": sysinfo.dmesg(p)}
    if p.family == "linux":
        canned.update({"/usr/bin/nproc": f"{p.cores}\n", "/usr/bin/lscpu": sysinfo.lscpu(p), "/usr/bin/top": sysinfo.top_output(p)})
    for path, text in canned.items():
        tx.add_file(path, text, mode=0o644, own=(0, 0, "root", "root"), mtime=p.now)
    export_dir(tx, dest / "txtcmds", dest / "txtcmds.meta.json")
    with open(dest / "cmdoutput.json", "w", encoding="utf-8", newline="\n") as f:
        json.dump({"command": {"ps": sysinfo.process_list(p)}}, f, indent=1)
    (dest / "userdb.txt").write_text(userdb(p), encoding="utf-8", newline="\n")
    arch = p.extra.get("cowrie_arch") or {"x86_64": "linux-x64-lsb", "aarch64": "linux-aarch64-lsb", "mips": "linux-mips-msb", "armv7l": "linux-arm-lsb"}.get(p.machine, "linux-x64-lsb")
    snippet = (f"# cowrie.cfg snippet generated by honeyfs for {p.hostname} ({p.os_pretty})\n"
               f"# Merge into etc/cowrie.cfg, for example: honeyfs cowrie-cfg-merge cowrie.cfg.snippet etc/cowrie.cfg\n\n"
               f"[honeypot]\nhostname = {p.hostname}\ncontents_path = {prefix}/contents\ntxtcmds_path = {prefix}/txtcmds\n"
               f"boot_offset = {max(3600, p.now - p.boot_ts)}\n\n"
               f"[shell]\nfilesystem = {prefix}/fs.pickle\nprocesses = {prefix}/cmdoutput.json\narch = {arch}\n"
               f"kernel_version = {p.kernel_release}\nkernel_build_string = {p.kernel_build}\nhardware_platform = {p.machine}\n"
               f"operating_system = GNU/Linux\nssh_version = {p.ssh_version}{', ' + p.openssl if p.openssl else ''}\n\n"
               f"[ssh]\nversion = {p.ssh_banner}\n"
               "# Closest to the distribution's OpenSSH that Cowrie's SSH library supports (no legacy CBC, 3DES, CAST,\n"
               "# MD5 or pre-authentication zlib, which modern OpenSSH does not offer)\n"
               "ciphers = aes128-ctr,aes192-ctr,aes256-ctr\nmacs = hmac-sha2-256,hmac-sha2-512,hmac-sha1\ncompression = none,zlib@openssh.com\n")
    (dest / "cowrie.cfg.snippet").write_text(snippet, encoding="utf-8", newline="\n")
    return {"base_entries_added": added, "prefix": prefix}


def merge_cfg(snippet: str, cfg_path: Path) -> list:
    """Merge snippet keys into an existing cowrie.cfg, keeping comments and other keys."""
    import configparser
    sp = configparser.ConfigParser(interpolation=None)
    sp.read_string(snippet)
    lines = cfg_path.read_text(encoding="utf-8").splitlines() if cfg_path.exists() else []
    changed = []
    for section in sp.sections():
        sec_idx = next((i for i, l in enumerate(lines) if l.strip() == f"[{section}]"), None)
        if sec_idx is None:
            lines += ["", f"[{section}]"]
            sec_idx = len(lines) - 1
        end = next((i for i in range(sec_idx + 1, len(lines)) if lines[i].strip().startswith("[")), len(lines))
        for key, val in sp.items(section):
            found = None
            for i in range(sec_idx + 1, end):
                s = lines[i].split("=", 1)[0].strip()
                if not lines[i].lstrip().startswith(("#", ";")) and s == key:
                    found = i
                    break
            if found is not None:
                lines[found] = f"{key} = {val}"
            else:
                lines.insert(end, f"{key} = {val}")
                end += 1
            changed.append(f"{section}.{key}")
    if cfg_path.exists():
        cfg_path.with_suffix(cfg_path.suffix + ".bak").write_text(cfg_path.read_text(encoding="utf-8"), encoding="utf-8")
    cfg_path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return changed
