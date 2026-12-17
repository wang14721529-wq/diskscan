import json
import os
import subprocess
import sys

import pytest

from diskscan import find_duplicates, human, scan_usage
from diskscan.cli import _parse_size, main

IS_WIN = sys.platform == "win32"


def write(path, size, fill=b"x"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(fill * size)


def make_dir_link(link, target):
    """Create a junction on Windows (no admin needed) or a symlink elsewhere."""
    if IS_WIN:
        r = subprocess.run(["cmd", "/c", "mklink", "/J", link, target],
                           capture_output=True)
        if r.returncode != 0:
            pytest.skip("cannot create junction")
    else:
        os.symlink(target, link, target_is_directory=True)


def test_human():
    assert human(0) == "0.00 B"
    assert human(1536) == "1.50 KB"
    assert human(5 * 1024 ** 3) == "5.00 GB"


def test_parse_size():
    assert _parse_size("100") == 100
    assert _parse_size("1K") == 1024
    assert _parse_size("1.5GB") == int(1.5 * 1024 ** 3)
    with pytest.raises(Exception):
        _parse_size("abc")


def test_usage_basic(tmp_path):
    write(str(tmp_path / "a" / "f1.bin"), 1000)
    write(str(tmp_path / "a" / "sub" / "f2.bin"), 2000)
    write(str(tmp_path / "b" / "f3.bin"), 500)
    write(str(tmp_path / "root.bin"), 100)
    res = scan_usage(str(tmp_path), top_files=2)
    assert res.total.bytes_dedup == 3600
    assert res.total.files == 4
    names = [os.path.basename(c.path) for c in res.children]
    assert names[0] == "a"  # largest first
    assert "<files in root>" in names
    assert [s for s, _ in res.top_files] == [2000, 1000]


def test_junction_not_followed(tmp_path):
    write(str(tmp_path / "real" / "big.bin"), 4000)
    make_dir_link(str(tmp_path / "alias"), str(tmp_path / "real"))
    res = scan_usage(str(tmp_path))
    # without the guard the 4000 bytes would be counted twice
    assert res.total.bytes_raw == 4000
    assert any(p.endswith("alias") for p in res.skipped_reparse)


def test_root_that_is_junction_is_skipped(tmp_path):
    write(str(tmp_path / "real" / "big.bin"), 4000)
    make_dir_link(str(tmp_path / "alias"), str(tmp_path / "real"))
    res = scan_usage(str(tmp_path / "alias"))
    assert res.total.bytes_raw == 0
    assert res.skipped_reparse


def test_hardlink_dedup(tmp_path):
    src = str(tmp_path / "d" / "orig.bin")
    write(src, 3000)
    try:
        os.link(src, str(tmp_path / "d" / "link.bin"))
    except OSError:
        pytest.skip("hard links unsupported")
    res = scan_usage(str(tmp_path))
    assert res.total.bytes_raw == 6000
    assert res.total.bytes_dedup == 3000
    assert res.hardlink_refs == 1


def test_missing_root(tmp_path):
    res = scan_usage(str(tmp_path / "nope"))
    assert res.errors and res.total.bytes_raw == 0


def test_dupes_content_verified(tmp_path):
    write(str(tmp_path / "a" / "m.bin"), 2048, b"A")
    write(str(tmp_path / "b" / "copy.bin"), 2048, b"A")
    write(str(tmp_path / "c" / "other.bin"), 2048, b"B")  # same size, different data
    groups = find_duplicates([str(tmp_path)], min_size=1024)
    assert len(groups) == 1
    g = groups[0]
    assert g.verified and g.wasted == 2048
    assert {os.path.basename(p) for p in g.paths} == {"m.bin", "copy.bin"}


def test_dupes_ignore_hardlinks(tmp_path):
    src = str(tmp_path / "a.bin")
    write(src, 2048)
    try:
        os.link(src, str(tmp_path / "b.bin"))
    except OSError:
        pytest.skip("hard links unsupported")
    assert find_duplicates([str(tmp_path)], min_size=1024) == []


def test_dupes_fast_mode_and_min_size(tmp_path):
    write(str(tmp_path / "a" / "same.bin"), 2048, b"A")
    write(str(tmp_path / "b" / "same.bin"), 2048, b"B")
    fast = find_duplicates([str(tmp_path)], min_size=1024, by_content=False)
    assert len(fast) == 1 and not fast[0].verified
    assert find_duplicates([str(tmp_path)], min_size=10_000) == []


def test_dupes_exclude(tmp_path):
    write(str(tmp_path / "keep" / "x.bin"), 2048)
    write(str(tmp_path / "skip" / "x.bin"), 2048)
    groups = find_duplicates([str(tmp_path)], min_size=1024,
                             exclude_prefixes=[str(tmp_path / "skip")])
    assert groups == []


def test_cli_usage_json(tmp_path, capsys):
    write(str(tmp_path / "a" / "f.bin"), 1234)
    out = tmp_path / "out.json"
    assert main(["usage", str(tmp_path), "--json", str(out)]) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["bytes_dedup"] == 1234
    assert "Total" in capsys.readouterr().out


def test_cli_dupes(tmp_path, capsys):
    write(str(tmp_path / "a" / "m.bin"), 4096)
    write(str(tmp_path / "b" / "m.bin"), 4096)
    assert main(["dupes", str(tmp_path), "--min-size", "1K"]) == 0
    assert "1 duplicate group" in capsys.readouterr().out
