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
