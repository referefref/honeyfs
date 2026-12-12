import json
import pickle
import tarfile
import zipfile
from pathlib import Path

import pytest

from honeyfs import lures as L
from honeyfs.exporters import export_dir, export_tar, export_zip
from honeyfs.exporters.cowrie import safe_load
from honeyfs.generate import build_content, build_host, write_outputs
from honeyfs.llm import AnthropicBackend, Cache, OpenAICompatBackend
from honeyfs.lures import Canaries
from honeyfs.profiles import all_profiles
from honeyfs.rng import Rng
from honeyfs.safety import UnsafePath, check_component, safe_join, sanitise_model_name, split_virtual
from honeyfs.sanitise import clean_model_text
from honeyfs.tree import Tree
from honeyfs.validate import validate

NOW = 1796083200  # 2026-12-01


@pytest.fixture(scope="module")
def ubuntu():
    return build_host("ubuntu-22.04", "web-server", "alpha", NOW, "small")


# -- path safety ---------------------------------------------------------------
@pytest.mark.parametrize("name", ["../../etc/passwd", "/etc/shadow", "a/../../b", "..", ".", "C:\\Windows", "x\x00y",
                                  "con", "a" * 300, "", "evil\\..\\name", "D:evil"])
def test_model_names_rejected(name):
    assert sanitise_model_name(name, windows=True) is None


def test_model_name_cleaned():
    assert sanitise_model_name("- `notes.txt`") == "notes.txt"
    assert sanitise_model_name("3. backup-plan.docx") == "backup-plan.docx"


@pytest.mark.parametrize("path", ["etc/passwd", "/etc/../root", "/a/./b", "/a//../b"])
def test_virtual_paths(path):
    if path.startswith("/") and ".." not in path and "/./" not in path:
        split_virtual(path)
    else:
        with pytest.raises(UnsafePath):
            split_virtual(path)


def test_tree_refuses_bad_names():
    t = Tree()
    for bad in ["/etc/../x", "/a/\x00", "relative"]:
        with pytest.raises(UnsafePath):
            t.add_file(bad, "x")


def test_safe_join_blocks_symlink_escape(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    try:
        (out / "etc").symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not permitted here")
    with pytest.raises(UnsafePath):
        safe_join(out, "/etc/passwd")


def test_export_dir_never_writes_outside(tmp_path):
    t = Tree()
    t.add_file("/ok.txt", "fine")
    dest = tmp_path / "tree"
    with pytest.raises(UnsafePath):
        export_dir(t, dest, dest / "inside.meta.json")
    export_dir(t, dest, tmp_path / "tree.meta.json")
    assert (dest / "ok.txt").read_text() == "fine"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["tree", "tree.meta.json"]


def test_malicious_model_output_cleaned():
    v = clean_model_text("Sure! Here is an example file:\n```\nreal line one\nreal line two is here\nand three\n```\nLet me know if you need more.")
    assert v.ok and "Sure" not in v.text and "```" not in v.text
    for bad in ["I'm sorry, but I cannot help with that request at all.", "As an AI language model I cannot write this file for you.",
                "server: www.example.com\nuser: admin\npassword: hunter2 and more text", "Name: [Your Name]\nCompany: [Company Name] and filler text"]:
        assert not clean_model_text(bad).ok


# -- determinism -----------------------------------------------------------------
def _digest(res):
    return {e.path: (e.mtime, e.mode, e.owner, e.data if e.data is not None else e.size) for e in res.tree}


def test_same_seed_same_tree():
    a = build_host("debian-12", "database-server", "s1", NOW, "small")
    b = build_host("debian-12", "database-server", "s1", NOW, "small")
    assert _digest(a) == _digest(b)


def test_different_seeds_differ(tmp_path):
    a = build_host("debian-12", "database-server", "s1", NOW, "small")
    b = build_host("debian-12", "database-server", "s2", NOW, "small")
    pa, pb = a.persona, b.persona
    assert (pa.hostname, pa.ip, pa.org, pa.kernel_release, pa.machine) != (pb.hostname, pb.ip, pb.org, pb.kernel_release, "x")
    assert a.tree.text("/etc/hostname") != b.tree.text("/etc/hostname") or pa.org != pb.org
    write_outputs(a, tmp_path / "a", ["dir"])
    write_outputs(b, tmp_path / "b", ["dir"])
    rep = validate(tmp_path / "a", compare=tmp_path / "b")
    assert not rep.stats.get("identical_non_stock"), rep.stats


# -- every profile and role -----------------------------------------------------------
COMBOS = [(pid, role) for pid, prof in sorted(all_profiles().items()) for role in prof["roles"]]


@pytest.mark.parametrize("pid,role", COMBOS)
def test_offline_generation_validates(pid, role, tmp_path):
    res = build_host(pid, role, f"seed-{pid}-{role}", NOW, "small")
    assert len(res.tree.entries) > 80
    exp = ["dir", "tar"] + (["zip"] if res.persona.family == "windows" else [])
    write_outputs(res, tmp_path, exp)
    rep = validate(tmp_path)
    assert rep.ok, rep.errors[:10]
    m = json.loads((tmp_path / "manifest.json").read_text())
    assert m["lures"], "every persona carries at least one lure"
    for e in res.tree:
        assert "honeyfs" not in e.path.lower()


# -- exporters ------------------------------------------------------------------------
def test_cowrie_pickle_structure(ubuntu, tmp_path):
    write_outputs(ubuntu, tmp_path, ["cowrie"])
    root = safe_load(tmp_path / "cowrie" / "fs.pickle")
    assert root[0] == "/" and root[1] == 1 and isinstance(root[7], list)

    def find(path):
        node = root
        for part in path.strip("/").split("/"):
            node = next(c for c in node[7] if c[0] == part)
        return node
    passwd = find("/etc/passwd")
    assert len(passwd) == 10 and passwd[1] == 2 and isinstance(passwd[7], bytes)
    assert passwd[7].decode().startswith("root:x:0:0:")
    assert find("/bin")[1] == 0 and find("/bin")[8] == "/usr/bin"
    ls = find("/usr/bin/ls")
    assert ls[7] == [] and ls[4] > 10000
    snippet = (tmp_path / "cowrie" / "cowrie.cfg.snippet").read_text()
    p = ubuntu.persona
    assert f"hostname = {p.hostname}" in snippet and p.kernel_release in snippet and "svr04" not in snippet
    assert (tmp_path / "cowrie" / "contents" / "etc" / "hostname").read_text().strip() == p.hostname
    ps = json.loads((tmp_path / "cowrie" / "cmdoutput.json").read_text())["command"]["ps"]
    assert ps[0]["PID"] == 1 and any("nginx" in r["COMMAND"] or "apache" in r["COMMAND"] for r in ps)
    rep = validate(tmp_path / "cowrie" / "fs.pickle")
    assert rep.ok, rep.errors


def test_tar_metadata(ubuntu, tmp_path):
    dest = tmp_path / "t.tar.gz"
    export_tar(ubuntu.tree, dest)
    p = ubuntu.persona
    admin = p.admin()
    with tarfile.open(dest) as tf:
        m = {x.name: x for x in tf.getmembers()}
    sh = m["etc/shadow"]
    assert sh.uname == "root" and sh.gname == "shadow" and sh.mode == 0o640
    home = m[f"home/{admin.name}"]
    assert home.uname == admin.name and home.uid == admin.uid
    ls = m["usr/bin/ls"]
    assert ls.size > 10000 and ls.mode == 0o755
    mt = [x.mtime for x in m.values() if x.isfile()]
    assert len(set(mt)) > len(mt) * 0.3
    assert m["bin"].issym() and m["bin"].linkname == "usr/bin"


def test_zip_windows_attrs(tmp_path):
    res = build_host("windows-server-2022", "file-server", "w1", NOW, "small")
    dest = tmp_path / "w.zip"
    export_zip(res.tree, dest)
    with zipfile.ZipFile(dest) as z:
        names = z.namelist()
        assert any(n.startswith("Shares/Finance/") for n in names)
        ini = next(z.getinfo(n) for n in names if n.endswith("Desktop/desktop.ini"))
        assert ini.external_attr & 0x02 and ini.external_attr & 0x04
        hosts = z.read("Windows/System32/drivers/etc/hosts")
        assert b"\r\n" in hosts


# -- lures and canaries ------------------------------------------------------------------
def test_secret_formats():
    r = Rng("x")
    k = L.aws_key_id(r)
    assert k.startswith("AKIA") and len(k) == 20 and set(k[4:]) <= set(L.B32)
    assert len(L.aws_secret(r)) == 40
    assert L.github_token(r).startswith("ghp_")
    priv, pub = L.ed25519_keypair(r, "a@b")
    assert priv.startswith("-----BEGIN OPENSSH PRIVATE KEY-----") and pub.startswith("ssh-ed25519 ")
    import base64
    raw = base64.b64decode(L.unattend_password("Pw1", "AdministratorPassword"))
    assert raw.decode("utf-16-le") == "Pw1AdministratorPassword"


def test_ed25519_matches_reference():
    crypto = pytest.importorskip("cryptography.hazmat.primitives.serialization")
    priv, pub = L.ed25519_keypair(Rng("k"), "c")
    key = crypto.load_ssh_private_key(priv.encode(), None)
    line = key.public_key().public_bytes(crypto.Encoding.OpenSSH, crypto.PublicFormat.OpenSSH).decode()
    assert line == pub.rsplit(" ", 1)[0]


def test_canaries_placed(tmp_path):
    cfg = tmp_path / "c.yaml"
    cfg.write_text("aws:\n  - access_key_id: AKIAZZZZZZZZZZZZZZZZ\n    secret_access_key: abcdefghijklmnopqrstuvwxyzABCDEFGHIJ0123\n"
                   "tokens:\n  - name: git\n    value: glpat-canarycanarycanary1\n")
    res = build_host("ubuntu-24.04", "dev-workstation", "c1", NOW, "small", canaries=Canaries.load(str(cfg)))
    write_outputs(res, tmp_path / "o", ["dir"])
    m = json.loads((tmp_path / "o" / "manifest.json").read_text())
    can = [x for x in m["lures"] if x["canary"]]
    assert can, m["lures"]
    found = [p for p in (tmp_path / "o" / "tree").rglob("credentials") if b"AKIAZZZZ" in p.read_bytes()]
    assert found


# -- content sources ---------------------------------------------------------------------------
def test_content_sources(tmp_path):
    res = build_content("org1", tmp_path, ["share", "db", "mail", "intranet", "git"], NOW, "small")
    share = tmp_path / "content" / "share"
    docx = next(share.rglob("*.docx"))
    with zipfile.ZipFile(docx) as z:
        core = z.read("docProps/core.xml").decode()
    org = json.loads((tmp_path / "org.json").read_text())
    names = {f"{e['first']} {e['last']}" for e in org["employees"]}
    import re
    creator = re.search(r"<dc:creator>(.*?)</dc:creator>", core).group(1)
    assert creator in names
    assert (tmp_path / "content" / "db" / "mysql" / "01-schema-and-data.sql").read_text().count("INSERT INTO") > 5
    import sqlite3
    con = sqlite3.connect(tmp_path / "content" / "db" / "sqlite" / "hr.db")
    n = con.execute("select count(*) from employees").fetchone()[0]
    bad = con.execute("select count(*) from employees where manager_id is not null and manager_id not in (select id from employees)").fetchone()[0]
    con.close()
    assert n == len(org["employees"]) and bad == 0
    meta = json.loads((tmp_path / "content" / "mail.meta.json").read_text())
    assert any("/Maildir/cur/" in e["path"] and ":2,S" in e["path"] for e in meta["entries"])
    with tarfile.open(tmp_path / "content" / "mail.tar.gz") as tf:
        assert any("/Maildir/cur/" in n for n in tf.getnames())
    assert (tmp_path / "content" / "intranet" / "index.html").exists()
    heads = list((tmp_path / "content" / "git").glob("*/.git/refs/heads/main"))
    assert heads
    for d in ["share", "mail", "intranet", "git"]:
        rep = validate(tmp_path / "content" / d)
        assert rep.ok, (d, rep.errors[:5])
    assert any(x["kind"] == "password-spreadsheet" for x in res["lures"])


def test_git_objects_are_valid(tmp_path):
    import hashlib
    import zlib
    build_content("org2", tmp_path, ["git"], NOW, "small")
    objs = list((tmp_path / "content" / "git").glob("*/.git/objects/*/*"))
    assert objs
    for o in objs[:30]:
        raw = zlib.decompress(o.read_bytes())
        assert hashlib.sha1(raw).hexdigest() == o.parent.name + o.name


# -- model back ends (mocked HTTP) ---------------------------------------------------------------
def test_openai_compatible_mock(tmp_path):
    calls = []

    def transport(url, headers, body, timeout):
        calls.append((url, headers, json.loads(body)))
        return 200, json.dumps({"choices": [{"message": {"content": "```\nline one of the notes\nline two of the notes here\n```"}, "finish_reason": "stop"}]}).encode()
    be = OpenAICompatBackend("qwen2.5:3b", "http://h:11434/v1", api_key="x", cache=Cache(tmp_path / "cache"), transport=transport, max_calls=5)
    c = be.complete("sys", "prompt", 50, 0.5, 1)
    assert calls[0][0] == "http://h:11434/v1/chat/completions" and calls[0][2]["seed"] == 1 and calls[0][2]["max_tokens"] == 50
    assert calls[0][1]["Authorization"] == "Bearer x"
    c2 = be.complete("sys", "prompt", 50, 0.5, 1)
    assert len(calls) == 1 and c2.cached and c2.text == c.text


def test_anthropic_mock():
    seen = {}

    def transport(url, headers, body, timeout):
        seen.update(url=url, headers=headers, body=json.loads(body))
        return 200, json.dumps({"content": [{"type": "thinking", "thinking": ""}, {"type": "text", "text": "plain file body text"}],
                                "stop_reason": "end_turn"}).encode()
    be = AnthropicBackend("claude-opus-5-5", api_key="k", transport=transport)
    c = be.complete("system text", "user prompt", 300, 0.7, 3)
    assert seen["url"] == "https://api.anthropic.com/v1/messages"
    assert seen["headers"]["x-api-key"] == "k" and seen["headers"]["anthropic-version"] == "2023-06-01"
    assert seen["body"]["system"] == "system text" and seen["body"]["messages"][0]["content"] == "user prompt"
    assert c.text == "plain file body text"


def test_anthropic_refusal_falls_back_offline():
    def transport(url, headers, body, timeout):
        return 200, json.dumps({"content": [], "stop_reason": "refusal"}).encode()
    be = AnthropicBackend("claude-opus-5-5", api_key="k", transport=transport, sleep=lambda s: None)
    res = build_host("ubuntu-22.04", "file-server", "r1", NOW, "small", backend=be)
    assert res.doc_stats.llm_ok == 0 and res.doc_stats.offline > 0


def test_llm_output_validated_and_budgeted():
    replies = iter(["As an AI language model, I cannot do that."] * 3 + ["- check the backups on the server\n- renew certificates next month\n- tidy the cron jobs"] * 50)

    def transport(url, headers, body, timeout):
        return 200, json.dumps({"choices": [{"message": {"content": next(replies)}, "finish_reason": "stop"}]}).encode()
    be = OpenAICompatBackend("m", "http://h/v1", api_key="", transport=transport, max_calls=4, sleep=lambda s: None)
    res = build_host("ubuntu-22.04", "web-server", "b1", NOW, "small", backend=be, llm_concurrency=1)
    assert be.calls <= 4
    assert res.doc_stats.llm_rejected >= 1
    for e in res.tree:
        if e.category == "doc" and e.data:
            assert b"As an AI" not in e.data


# -- 2.0.1 fixes -------------------------------------------------------------------------------
import datetime as dt
import os
import re

from honeyfs.cli import model_summary
from honeyfs.exporters import finalise_dir_mtimes
from honeyfs.persona import build_persona, when_ts
from honeyfs.validate import is_rotated_log

DAY = 86400
Y1990 = 631152000
NOW_LAB = 1797033600  # 2026-12-12, the lab run


def _set_mtime(path, ts):
    os.utime(path, (ts, ts))


def test_validate_rotation_only_on_logs(tmp_path):
    for name in ["/usr/bin/pydoc3.11", "/usr/bin/python3.11", "/usr/lib/x86_64-linux-gnu/libc.so.6",
                 "/usr/share/lintian/overrides/libfoo.1", "/opt/app/data.2"]:
        assert not is_rotated_log(name), name
    for name in ["/var/log/syslog.1", "/var/log/syslog.2.gz", "/var/log/apt/history.log.1.gz", "/var/log/nginx/access.log.1",
                 "/home/dev/app.log.3", "/srv/logs/worker.2.gz", "/etc/httpd/logs/error_log.1"]:
        assert is_rotated_log(name), name
    root = tmp_path / "t"
    for rel, ts in [("usr/bin/pydoc3", 1_700_000_000), ("usr/bin/pydoc3.11", 1_710_000_000),
                    ("usr/bin/python3", 1_700_000_000), ("usr/bin/python3.11", 1_710_000_000),
                    ("var/log/syslog", 1_700_000_000), ("var/log/syslog.1", 1_710_000_000)]:
        f = root / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("x\n")
        _set_mtime(f, ts)
    rep = validate(root)
    rot = [e for e in rep.errors if "rotated log" in e]
    assert rot == ["rotated log /var/log/syslog.1 is newer than /var/log/syslog"], rep.errors


def test_finalise_dir_mtimes_never_zero():
    t = Tree()
    t.mkdirs("/empty")
    t.add_file("/a/b/c/old.txt", "x", mtime=1_700_000_000)
    t.add_file("/a/b/new.txt", "y", mtime=1_750_000_000)
    t.add_file("/a/z.txt", "z", mtime=1_720_000_000)
    finalise_dir_mtimes(t, 1_760_000_000)
    for e in t:
        assert e.mtime >= 1_700_000_000, (e.path, e.mtime)
    # a folder changes when something is created in it, not when a file deeper down changes
    assert t.get("/a").mtime == 1_720_000_000
    assert t.get("/").mtime <= 1_750_000_000


def test_content_dirs_have_world_mtimes(tmp_path):
    build_content("lab-a", tmp_path, ["share", "db", "mail", "intranet", "git"], NOW_LAB, "small")
    base = tmp_path / "content"
    share = base / "share"
    files = [p.stat().st_mtime for p in share.rglob("*") if p.is_file()]
    top = share.stat().st_mtime
    assert min(files) <= top <= max(files), (min(files), top, max(files))
    for d in ["share", "db", "mail", "intranet", "git"]:
        root = base / d
        for p in [root] + [x for x in root.rglob("*") if x.is_dir()]:
            m = p.stat().st_mtime
            assert Y1990 < m <= NOW_LAB, (str(p), m)
            inside = [k.stat().st_mtime for k in p.rglob("*") if k.is_file()]
            if inside:  # between the oldest and the newest content below it
                assert min(inside) - 1 <= m <= max(inside) + 1, (str(p), m, min(inside), max(inside))
    assert Y1990 < base.stat().st_mtime <= NOW_LAB
    with tarfile.open(base / "mail.tar.gz") as tf:
        top = tf.getmember("mail")
        assert top.isdir() and Y1990 < top.mtime <= NOW_LAB


def _release_ts(prof, point):
    return next(when_ts(r["date"]) for r in prof["releases"] if r["point"] == point)


@pytest.mark.parametrize("pid", ["ubuntu-22.04", "ubuntu-24.04", "debian-12", "rocky-9", "alpine-3.19", "alpine-3.20"])
def test_kernel_tuple_consistent(pid):
    prof = all_profiles()[pid]
    seen = {}
    for i in range(60):
        p = build_persona(prof, prof["roles"][i % len(prof["roles"])], f"k{i}", NOW, "small")
        # one kernel release always has one build number and build date
        assert seen.setdefault(p.kernel_release, p.kernel_build) == p.kernel_build, (p.kernel_release, seen[p.kernel_release], p.kernel_build)
        kts = p.extra["kernel_build_ts"]
        assert dt.datetime.fromtimestamp(kts, tz=dt.timezone.utc).strftime("%Y") in p.kernel_build
        booted_from = max([u for u in p.updates if u <= p.boot_ts] + [p.install_ts])
        assert kts + 2 * DAY <= booted_from, (p.seed, p.kernel_release)
        # the point release is the newest one published before the last update
        last = p.updates[-1]
        rel = _release_ts(prof, p.point)
        assert rel <= last
        if pid == "rocky-9":  # an el9_N kernel only on 9.N or later
            assert int(re.search(r"el9_(\d+)", p.kernel_release).group(1)) <= int(p.point.split(".")[1]), (p.point, p.kernel_release)
        assert not [r for r in prof["releases"] if rel < when_ts(r["date"]) <= last], (p.seed, p.point)


def test_point_release_follows_updates():
    prof = all_profiles()["ubuntu-22.04"]
    now_2025 = 1759276800  # 2025-10-01
    checked = 0
    for i in range(40):
        p = build_persona(prof, "web-server", f"u{i}", now_2025, "small")
        if p.updates[-1] >= when_ts("2025-01-01"):
            checked += 1
            assert p.point == "22.04.5", (p.seed, p.point)
            assert p.extra["kernel_build_ts"] >= when_ts("2024-09-01"), (p.seed, p.kernel_build)
    assert checked > 10


def test_lab_a_ubuntu_strings():
    prof = all_profiles()["ubuntu-22.04"]
    p = build_persona(prof, "database-server", "lab-a", NOW_LAB, "small")
    assert p.point == "22.04.5"
    m = re.search(r"#(\d+)-Ubuntu SMP \w+ \w+ \d+ [\d:]+ UTC (\d{4})", p.kernel_build)
    assert m and int(m.group(2)) >= 2025


@pytest.mark.parametrize("pid", ["android-13", "android-14"])
def test_android_build_agrees(pid, tmp_path):
    prof = all_profiles()[pid]
    seen = {}
    for i in range(40):
        p = build_persona(prof, "mobile-device", f"a{i}", NOW, "small")
        x = p.extra
        bid, inc = x["build_id"], x["incremental"]
        assert seen.setdefault((p.hostname, bid, inc), (x["build_ts"], x["patch"])) == (x["build_ts"], x["patch"])
        assert x["build_ts"] < x["patch_ts"] + 31 * DAY
        assert x["patch_ts"] <= x["os_update_ts"] <= p.boot_ts <= p.now
        assert x["build_ts"] <= x["os_update_ts"]
        assert x["os_update_ts"] in [p.install_ts] + p.updates
        assert f"/{bid}/{inc}:user/release-keys" in x["fingerprint"]
        assert x["patch"] == dt.datetime.fromtimestamp(x["patch_ts"], tz=dt.timezone.utc).strftime("%Y-%m-%d")
        bd = dt.datetime.fromtimestamp(x["build_ts"], tz=dt.timezone.utc)
        ymd = bid.split(".")[1]
        assert x["patch"].startswith(f"20{ymd[:2]}-{ymd[2:4]}") and bd.date() < dt.date(2000 + int(ymd[:2]), int(ymd[2:4]), 5)
        # build id and incremental are a pair listed for this model
        assert [bid, int(inc)] in x["android"]["build_ids"], (bid, inc)
    res = build_host(pid, "mobile-device", "lab-android-14", NOW_LAB, "small")
    prop = res.tree.text("/system/build.prop")
    utc = int(re.search(r"ro.build.date.utc=(\d+)", prop).group(1))
    patch = re.search(r"ro.build.version.security_patch=(\S+)", prop).group(1)
    assert utc == res.persona.extra["build_ts"] and patch == res.persona.extra["patch"]
    assert utc <= when_ts(patch) + 31 * DAY


@pytest.mark.parametrize("pid", ["macos-14", "macos-15"])
def test_macos_build_agrees(pid):
    prof = all_profiles()[pid]
    rels = {r["version"]: r for r in prof["releases"]}
    for i in range(40):
        p = build_persona(prof, "dev-workstation", f"m{i}", NOW, "small")
        r = rels[p.point]
        assert p.extra["macos_build"] == r["build"] and p.kernel_release == r["darwin"]
        assert when_ts(r["date"]) <= p.extra["os_update_ts"] <= p.now
        assert p.extra["os_update_ts"] in [p.install_ts] + p.updates
        hist = p.extra["os_history"]
        assert hist and hist[-1][1] == p.point
        order = [list(rels).index(v) for _, v in hist]
        assert order == sorted(order)


@pytest.mark.parametrize("pid", ["windows-10", "windows-11", "windows-server-2019", "windows-server-2022"])
def test_windows_ubr_agrees(pid):
    prof = all_profiles()[pid]
    rows = []
    for i in range(40):
        p = build_persona(prof, prof["roles"][i % len(prof["roles"])], f"w{i}", NOW, "small")
        x = p.extra
        assert p.point == f"10.0.{prof['build']}.{x['ubr']}"
        assert x["ubr_ts"] <= x["os_update_ts"] <= p.updates[-1]
        if prof.get("end_of_updates"):
            assert x["ubr_ts"] <= when_ts(prof["end_of_updates"]) + DAY
        assert [x["ubr"], dt.datetime.fromtimestamp(x["ubr_ts"], tz=dt.timezone.utc).date()] in [[u, d] for u, d in prof["ubr"]]
        rows.append((x["ubr_ts"], x["ubr"]))
    rows.sort()
    assert [u for _, u in rows] == sorted(u for _, u in rows), "a later update never has a lower UBR"


@pytest.mark.parametrize("size", ["small", "medium"])
def test_live_logs_never_empty(size):
    for pid, role, seed in [("ubuntu-22.04", "database-server", "lab-a"), ("debian-12", "web-server", "lab-b"),
                            ("rocky-9", "file-server", "lab-c"), ("alpine-3.20", "web-server", "web01"),
                            ("ubuntu-24.04", "file-server", "lab-ollama")]:
        res = build_host(pid, role, seed, NOW_LAB, size)
        t = res.tree
        for f in ["/var/log/auth.log", "/var/log/kern.log", "/var/log/syslog", "/var/log/messages", "/var/log/secure", "/var/log/cron"]:
            e = t.get(f)
            if e is None:
                continue
            lines = (t.text(f) or "").splitlines()
            assert len(lines) >= 6, (pid, seed, size, f, len(lines))
            assert e.mtime > NOW_LAB - 8 * DAY, (pid, f)


def test_rejections_counted_when_budget_runs_out():
    replies = iter(["As an AI language model, I cannot do that."] * 3 + ["x"] * 50)

    def transport(url, headers, body, timeout):
        return 200, json.dumps({"choices": [{"message": {"content": next(replies)}, "finish_reason": "stop"}]}).encode()
    be = OpenAICompatBackend("m", "http://h/v1", api_key="", transport=transport, max_calls=2, sleep=lambda s: None)
    res = build_host("ubuntu-24.04", "file-server", "lab-ollama", NOW, "small", backend=be, llm_concurrency=1)
    st = res.doc_stats
    assert be.calls == 2
    assert st.replies_rejected == 2 and st.llm_rejected == 0
    assert st.llm_budget >= 1 and st.budget_exhausted and st.llm_failed == 0
    line = model_summary(be, st)
    assert "rejected replies 2" in line and "call budget of 2 used up" in line


# -- sweep: date rules across many seeds -----------------------------------------------------------
SWEEP = [pid for pid, prof in sorted(all_profiles().items()) if prof["family"] in ("linux", "android", "macos", "windows")]


def _table_strings(p, prof):
    """Problems when a reported version is not a row of the profile's tables."""
    x, bad = p.extra, []
    if p.family == "linux":
        kp = prof["kernel"]
        releases = set()
        for k in prof["kernels"]:
            f = {a: b for a, b in k.items() if a != "date"}
            releases.add(kp["release"].format(**f))
        if p.kernel_release not in releases:
            bad.append(f"kernel {p.kernel_release} not in the table")
        if p.point not in {r["point"] for r in prof["releases"]}:
            bad.append(f"point {p.point} not in the table")
        o = prof["openssh"]
        if o.get("n_dates") and p.ssh_version not in {o["version"].format(n=n) for n, _ in o["n_dates"]}:
            bad.append(f"{p.ssh_version} not in the table")
        if isinstance(o.get("openssl"), list) and p.openssl not in {s for s, _ in o["openssl"]}:
            bad.append(f"{p.openssl} not in the table")
    elif p.family == "windows":
        if x["ubr"] not in {u for u, _ in prof["ubr"]}:
            bad.append(f"UBR {x['ubr']} not listed")
    elif p.family == "macos":
        if (p.point, x["macos_build"]) not in {(r["version"], r["build"]) for r in prof["releases"]}:
            bad.append(f"macOS {p.point} {x['macos_build']} not listed")
    elif p.family == "android":
        if [x["build_id"], int(x["incremental"])] not in x["android"]["build_ids"]:
            bad.append(f"build {x['build_id']} {x['incremental']} not listed")
    return bad


def _date_problems(p, prof):
    x, bad = p.extra, []
    hist = [p.install_ts] + list(p.updates)
    if hist != sorted(hist) or p.updates[-1] > p.now or not (p.install_ts < p.boot_ts <= p.now):
        bad.append("install, update and boot order")
    if p.family == "linux":
        booted_from = max([u for u in p.updates if u <= p.boot_ts] + [p.install_ts])
        if x["kernel_build_ts"] > booted_from:
            bad.append(f"kernel {p.kernel_release} built after the update it was installed in")
        if _release_ts(prof, p.point) > p.updates[-1]:
            bad.append(f"point release {p.point} after the last update")
    elif p.family == "android":
        if not (x["build_ts"] <= x["os_update_ts"] and x["patch_ts"] <= x["os_update_ts"] <= p.boot_ts):
            bad.append(f"build {x['build_id']} / patch {x['patch']} after its installation")
    elif p.family == "macos":
        if when_ts(next(r["date"] for r in prof["releases"] if r["version"] == p.point)) > x["os_update_ts"]:
            bad.append(f"macOS {p.point} before its release")
    elif p.family == "windows":
        if x["ubr_ts"] > x["os_update_ts"]:
            bad.append(f"UBR {x['ubr']} after its installation")
    if x.get("os_update_ts", p.install_ts) > p.now:
        bad.append("OS update in the future")
    return bad


def test_sweep_date_rules_many_seeds():
    profiles = all_profiles()
    problems = []
    seeds = [f"sweep-{i}" for i in range(60)]
    for i, seed in enumerate(seeds):
        for pid in SWEEP:
            prof = profiles[pid]
            p = build_persona(prof, prof["roles"][i % len(prof["roles"])], seed, NOW, "small")
            problems += [f"{pid}/{seed}: {b}" for b in _date_problems(p, prof) + _table_strings(p, prof)]
        # full render for one profile per seed: no 1970 (or pre-1990) mtimes anywhere
        pid = SWEEP[i % len(SWEEP)]
        prof = profiles[pid]
        res = build_host(pid, prof["roles"][i % len(prof["roles"])], seed, NOW, "small")
        old = [e.path for e in res.tree if e.mtime < Y1990]
        if old:
            problems.append(f"{pid}/{seed}: pre-1990 mtimes {old[:3]}")
    assert not problems, problems[:10]
