"""Unit tests for the download-name and hashing helpers (WB2a)."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from web_pilot.engine import _free_download_path, safe_download_name, sha256_file


@pytest.mark.parametrize(
    "bad",
    [
        "",
        ".",
        "..",
        "a:b.txt",
        "report.txt.",
        "report.txt ",
        "CON",
        "con.txt",
        "NUL.tar.gz",
        "COM1.log",
        "a\x00b.txt",
        "a\nb.txt",
        'a"b.txt',
        "a*b.txt",
        "a?b.txt",
        "a<b>.txt",
        "a|b.txt",
        "x" * 201,
        "dir/",
        "dir\\",
    ],
)
def test_unusable_names_are_refused(bad: str) -> None:
    assert safe_download_name(bad) is None


@pytest.mark.parametrize(
    ("suggested", "expected"),
    [
        ("report.pdf", "report.pdf"),
        ("../../etc/passwd", "passwd"),
        ("..\\..\\win\\notes.txt", "notes.txt"),
        ("a/b/c.csv", "c.csv"),
        ("archive.tar.gz", "archive.tar.gz"),
    ],
)
def test_only_last_segment_is_kept(suggested: str, expected: str) -> None:
    assert safe_download_name(suggested) == expected


def test_sha256_streams_large_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    blob = tmp_path / "big.bin"
    payload = (b"0123456789abcdef" * 65536) * 3 + b"tail"  # a little over 3 MiB
    blob.write_bytes(payload)

    def forbidden(self: Path) -> bytes:
        raise AssertionError("whole file must not be read into memory")

    monkeypatch.setattr(Path, "read_bytes", forbidden)
    assert sha256_file(blob) == hashlib.sha256(payload).hexdigest()


def test_sha256_of_empty_file(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.write_bytes(b"")
    assert sha256_file(empty) == hashlib.sha256(b"").hexdigest()


def test_collision_gets_numeric_suffix(tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("1")
    first = _free_download_path(tmp_path, "a.txt")
    assert first.name == "a-2.txt"
    first.write_text("2")
    assert _free_download_path(tmp_path, "a.txt").name == "a-3.txt"


def test_collision_without_extension(tmp_path: Path) -> None:
    (tmp_path / "README").write_text("1")
    assert _free_download_path(tmp_path, "README").name == "README-2"


def test_free_path_stays_inside_dir(tmp_path: Path) -> None:
    assert _free_download_path(tmp_path, "x.bin").parent == tmp_path


def test_path_escape_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        _free_download_path(tmp_path, "../outside.txt")
