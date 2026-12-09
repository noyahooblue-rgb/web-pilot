"""WB6 (ruling #350, item 2): concurrent atomic writes to one file never raise.

On Windows, os.replace onto a file that another thread is replacing at the same moment can be
refused (PermissionError, WinError 5). Writers to the same target now take an in-process lock
per target path, and a refused replace is retried briefly (at most 5 attempts, exponential
backoff, under 1 second in total) before a clear error is raised.
"""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from web_pilot import credentials


def test_a_briefly_refused_replace_is_retried(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = os.replace
    calls: list[float] = []

    def flaky(src: Any, dst: Any) -> None:
        calls.append(time.monotonic())
        if len(calls) <= 2:
            raise PermissionError(13, "Access is denied")
        real(src, dst)

    monkeypatch.setattr(os, "replace", flaky)
    target = tmp_path / "vault.enc"
    credentials._atomic_write(target, b"payload")
    assert target.read_bytes() == b"payload"
    assert len(calls) == 3
    assert sorted(p.name for p in tmp_path.iterdir()) == ["vault.enc"]


def test_a_replace_that_keeps_failing_gives_a_clear_error_within_a_second(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[float] = []

    def refused(src: Any, dst: Any) -> None:
        calls.append(time.monotonic())
        raise PermissionError(13, "Access is denied")

    monkeypatch.setattr(os, "replace", refused)
    waits: list[float] = []
    real_sleep = time.sleep

    def recorded_sleep(seconds: float) -> None:
        waits.append(seconds)
        real_sleep(seconds)

    monkeypatch.setattr(time, "sleep", recorded_sleep)
    target = tmp_path / "vault.enc"
    target.write_bytes(b"old")
    t0 = time.monotonic()
    with pytest.raises(OSError, match="5 attempts") as info:
        credentials._atomic_write(target, b"new")
    assert type(info.value).__name__ == "AtomicWriteError"
    assert time.monotonic() - t0 < 1.0
    assert len(calls) == 5
    # exponential backoff, judged on the waits asked for: the Windows timer has ~16 ms steps
    assert waits == [0.02, 0.04, 0.08, 0.16]
    assert isinstance(info.value.__cause__, PermissionError)
    assert target.read_bytes() == b"old"  # the old file is intact
    assert sorted(p.name for p in tmp_path.iterdir()) == ["vault.enc"]  # no temporary left


def test_other_errors_are_not_retried(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[int] = []

    def broken(src: Any, dst: Any) -> None:
        calls.append(1)
        raise FileNotFoundError(2, "gone")

    monkeypatch.setattr(os, "replace", broken)
    with pytest.raises(FileNotFoundError):
        credentials._atomic_write(tmp_path / "vault.enc", b"x")
    assert calls == [1]


def test_writers_to_one_target_are_serialised_and_other_targets_are_not(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = os.replace
    lock = threading.Lock()
    inside: dict[str, int] = {}
    peak: dict[str, int] = {}

    def slow(src: Any, dst: Any) -> None:
        key = Path(dst).name
        with lock:
            inside[key] = inside.get(key, 0) + 1
            peak[key] = max(peak.get(key, 0), inside[key])
        time.sleep(0.02)
        real(src, dst)
        with lock:
            inside[key] -= 1

    monkeypatch.setattr(os, "replace", slow)
    barrier = threading.Barrier(8)

    def writer(i: int) -> None:
        barrier.wait()
        name = "a.enc" if i % 2 == 0 else "b.enc"
        credentials._atomic_write(tmp_path / name, f"payload-{i}".encode())

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert peak == {"a.enc": 1, "b.enc": 1}


def test_many_concurrent_writers_raise_nothing(tmp_path: Path) -> None:
    """The real thing, no patching: on windows-latest this logged WinError 5 before WB6."""
    target = tmp_path / "vault.enc"
    errors: list[BaseException] = []
    barrier = threading.Barrier(16)

    def writer(i: int) -> None:
        barrier.wait()
        for j in range(10):
            try:
                credentials._atomic_write(target, f"payload-{i}-{j}".encode())
            except BaseException as exc:  # noqa: BLE001 - every exception is the failure
                errors.append(exc)

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert target.read_bytes().startswith(b"payload-")
    assert sorted(p.name for p in tmp_path.iterdir()) == ["vault.enc"]
