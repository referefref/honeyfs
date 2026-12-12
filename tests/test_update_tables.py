"""Parsers of the maintainer script scripts/update_tables.py, on saved snippets of real vendor
pages (tests/fixtures/update_tables). No network: the fetcher is replaced by a dict."""
import datetime as dt
import importlib.util
import json
import shutil
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
FIX = Path(__file__).resolve().parent / "fixtures" / "update_tables"
_spec = importlib.util.spec_from_file_location("update_tables", ROOT / "scripts" / "update_tables.py")
U = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(U)


def fx(name):
    return (FIX / name).read_text(encoding="utf-8")


def test_ubuntu_kernel_rows():
    pub = U.parse_launchpad_sources(json.loads(fx("launchpad_linux_jammy.json")))
    assert ("5.15.0-86.96", "Updates") in {(v, p) for v, p, _ in pub}
    rows = U.ubuntu_kernel_rows(pub, U.parse_deb_changelog(fx("ubuntu_linux_changelog.txt")), "5.15.0")
    r86 = next(r for r in rows if r["abi"] == 86)
    assert r86["build"] == 96 and r86["date"] == dt.datetime(2023, 9, 20, 7, 32, 27)  # changelog time in UTC


def test_ubuntu_package_rows_only_reached_users():
    pub = [("1:8.9p1-3ubuntu0.10", "Proposed", dt.datetime(2024, 6, 20)), ("1:8.9p1-3ubuntu0.10", "Security", dt.datetime(2024, 7, 1)),
           ("1:8.9p1-3ubuntu0.10", "Updates", dt.datetime(2024, 7, 2)), ("1:8.9p1-3ubuntu0.11", "Proposed", dt.datetime(2024, 9, 1)),
           ("1:8.9p1-3", "Release", dt.datetime(2022, 4, 21))]
    assert U.ubuntu_package_rows(pub, "8.9p1") == [("3", dt.datetime(2022, 4, 21)), ("3ubuntu0.10", dt.datetime(2024, 7, 1))]


def test_debian_kernel_rows_stop_at_automatic_abi():
    rows = U.debian_kernel_rows(U.parse_deb_changelog(fx("debian_linux_changelog.txt")), "bookworm")
    assert [(r["abi"], r["upstream"]) for r in rows] == [(37, "6.1.140-1"), (38, "6.1.147-1")]
    assert rows[-1]["date"] == dt.datetime(2025, 8, 2, 13, 13, 2)


def test_debian_point_releases():
    assert U.parse_debian_dists_changelog(fx("debian_dists_changelog.txt"), "12") == [
        ("12.5", dt.date(2024, 2, 10)), ("12.6", dt.date(2024, 6, 29))]


def test_listings():
    iso = U.parse_apache_index(fx("ubuntu_old_releases.html"), r"ubuntu-(22\.04\.\d+)-live-server-amd64\.iso")
    assert ("22.04.3",) in {g for g, _ in iso}
    assert all(isinstance(d, dt.datetime) for _, d in iso)
    k = U.parse_apache_index(fx("rocky_packages_k.html"), r"kernel-5\.14\.0-(\d+\.\d+\.\d+)\.(el9_\d+(?:\.\d+\.\d+)?)\.x86_64\.rpm")
    assert (("362.13.1", "el9_3"), dt.datetime(2023, 12, 13, 21, 20, 39)) in k
    assert ("362.18.1", "el9_3.0.1") in {g for g, _ in k}
    assert U.parse_kernel_org_index(fx("kernel_org_v5.html"))["5.15.137"] == dt.date(2023, 10, 25)


def test_alpine():
    rel = U.parse_alpine_releases(json.loads(fx("alpine_releases.json")), "3.20")
    assert rel and all(v.startswith("3.20.") for v, _ in rel)
    ups = U.parse_gitlab_upgrades(json.loads(fx("gitlab_commits.json")), "linux-lts")
    assert ups and all(v.startswith("6.6.") for v, _ in ups)
    assert ("6.6.142", dt.datetime(2026, 6, 4, 14, 0, 10)) in ups  # 16:00:10+02:00
    assert not any("fix" in v for v, _ in ups)


def test_windows_release_table():
    rows = U.parse_ms_release_table(fx("ms_release_information.html"), 19045)
    assert (5247, dt.date(2024, 12, 10)) in rows and (5371, dt.date(2025, 1, 14)) in rows
    assert 5440 not in {u for u, _ in rows}  # optional preview (D) releases are left out


def test_apple():
    assert U.parse_apple_dist(fx("apple_install.dist")) == ("15.8.3", "24H241")
    assert U.parse_gdmf(json.loads(fx("gdmf.json"))) == [("15.8.3", "24H241", dt.date(2026, 11, 16))]
    assert [U.darwin_for(v) for v in ("14.0", "14.5", "14.7.6", "15.8.3")] == ["23.0.0", "23.5.0", "23.6.0", "24.6.0"]


def test_pixel_images():
    rows = U.parse_pixel_images(fx("pixel_images.html"), "shiba")
    assert (14, "AP2A.240805.005", "12025142") in rows
    assert len(rows) == 2  # the carrier build (Verizon) is left out


def test_component_dates():
    assert U.parse_busybox_news(fx("busybox_news.html"))["1.36.1"] == dt.date(2023, 5, 19)
    assert U.parse_dropbear_changes(fx("dropbear_CHANGES.txt")) == {"2022.83": dt.date(2022, 11, 14), "2014.65": dt.date(2014, 8, 8)}
    news = U.parse_openssl_news(fx("openssl_NEWS.md"))
    assert news == {"3.0.15": dt.date(2024, 9, 3), "3.0.16": dt.date(2025, 2, 11)}  # 'under development' has no date
    assert U.openssl_string("3.0.15", news["3.0.15"]) == "OpenSSL 3.0.15 3 Sep 2024"


class FakeFetcher:
    def __init__(self, pages):
        self.pages, self.apple_ctx = pages, None

    def get(self, url, binary=False, cookie=False, ctx=None):
        return self.pages.get(url)


def test_windows_update_writes_only_real_rows(tmp_path, monkeypatch):
    import re
    for pid in ("windows-10", "windows-11", "windows-server-2019", "windows-server-2022"):
        shutil.copy(ROOT / "honeyfs" / "profiles" / f"{pid}.yaml", tmp_path)
    w10 = tmp_path / "windows-10.yaml"
    w10.write_text(re.sub(r"(?m)^ubr: .*$", "ubr: [[5247, 2024-12-10]]", w10.read_text(encoding="utf-8")), encoding="utf-8", newline="\n")
    monkeypatch.setattr(U, "PROFILES", tmp_path)
    profiles = {pid: U.Profile(pid) for pid in ("windows-10", "windows-11", "windows-server-2019", "windows-server-2022")}
    base = "https://learn.microsoft.com/en-us/windows/release-health/"
    rep = U.Report()
    U.update_windows(FakeFetcher({base + "release-information": fx("ms_release_information.html")}), rep, profiles)
    p = profiles["windows-10"]
    p.save(dry=True)
    assert yaml.safe_load(w10.read_text())["ubr"] == [[5247, dt.date(2024, 12, 10)]]  # dry run writes nothing
    p.save(dry=False)
    ubr = yaml.safe_load(w10.read_text())["ubr"]
    assert ubr == [[5247, dt.date(2024, 12, 10)], [5371, dt.date(2025, 1, 14)]]  # preview (D) releases not added
    assert all(not q.changed for k, q in profiles.items() if k != "windows-10")  # empty pages change nothing
    assert any(line.startswith("windows-10: ubr:") for line in rep.lines), rep.lines


def test_replace_block_keeps_rest_of_profile():
    text = "id: x\nkernels:\n  - {abi: 1, date: \"2024-01-01 00:00:00\"}\nos_release: |\n  NAME=x\n"
    out = U.replace_block(text, "kernels", ['{abi: 2, date: "2024-02-01 00:00:00"}'])
    assert out == "id: x\nkernels:\n  - {abi: 2, date: \"2024-02-01 00:00:00\"}\nos_release: |\n  NAME=x\n"
    with pytest.raises(ValueError):
        U.replace_block(text, "missing", [])


def test_script_is_not_part_of_the_package():
    cfg = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "scripts" not in cfg.split("[tool.setuptools]")[1].split("[")[0]
