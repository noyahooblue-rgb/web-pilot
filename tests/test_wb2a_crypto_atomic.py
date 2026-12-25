"""WB2a / P1-WP4-1 + P2-WP2: encrypted files carry a versioned header, an old-format file is
read once and rewritten in the new format (never the other way round), the engine no longer
forces the key-file backend, and every encrypted write is atomic."""

from __future__ import annotations

import errno
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest
from cryptography.fernet import Fernet

from web_pilot import engine
from web_pilot.credentials import (
    CredentialError,
    EncryptedStorageStateVault,
    LocalEncryptedCredentialStore,
)
from web_pilot.flow import validate_flow_data
from web_pilot.testsite import FictionalTestSite

_LEGACY = (b"FERNET:", b"DPAPI:")
_STATE: dict[str, Any] = {"cookies": [{"name": "wp_session", "value": "canary-cookie-value"}]}


def _vault(tmp_path: Path) -> EncryptedStorageStateVault:
    return EncryptedStorageStateVault(
        tmp_path / "data" / "state.enc", key_path=tmp_path / "keys" / "k.key", force_fernet=True
    )


def test_new_files_have_a_versioned_header_and_no_legacy_prefix(tmp_path: Path) -> None:
    v = _vault(tmp_path)
    v.save(_STATE, now=1000.0)
    blob = (tmp_path / "data" / "state.enc").read_bytes()
    assert blob[:4] == b"WPE\x01", blob[:8]
    assert blob[4:5] in (b"D", b"F")
    assert not blob.startswith(_LEGACY)
    assert b"canary-cookie-value" not in blob
    assert v.load(now=1001.0) == _STATE


def test_a_legacy_fernet_file_is_read_once_and_rewritten_in_the_new_format(
    tmp_path: Path,
) -> None:
    v = _vault(tmp_path)
    v.save(_STATE, now=1000.0)  # creates the key file
    key = (tmp_path / "keys" / "k.key").read_bytes().strip()
    envelope = json.dumps({"saved_at": 1000.0, "state": _STATE}).encode("utf-8")
    state_file = tmp_path / "data" / "state.enc"
    state_file.write_bytes(b"FERNET:" + Fernet(key).encrypt(envelope))

    assert v.load(now=1001.0) == _STATE
    rewritten = state_file.read_bytes()
    assert rewritten[:4] == b"WPE\x01"
    assert not rewritten.startswith(_LEGACY), "never written back in the old format"
    assert v.load(now=1002.0) == _STATE
    assert (tmp_path / "keys" / "k.key").exists(), "old key files are never deleted automatically"


def test_an_unknown_future_version_is_refused(tmp_path: Path) -> None:
    v = _vault(tmp_path)
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "state.enc").write_bytes(b"WPE\x09F" + b"junk")
    assert v.load(now=1000.0) is None
    cred_path = tmp_path / "data" / "creds.enc"
    cred_path.write_bytes(b"WPE\x09F" + b"junk")
    with pytest.raises(CredentialError):
        LocalEncryptedCredentialStore(
            cred_path, key_path=tmp_path / "keys" / "c.key", force_fernet=True
        )


def test_state_write_is_atomic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    v = _vault(tmp_path)
    v.save(_STATE, now=1000.0)
    state_file = tmp_path / "data" / "state.enc"
    before = state_file.read_bytes()

    def _boom(*_a: object, **_k: object) -> None:
        raise OSError("simulated crash during replace")

    monkeypatch.setattr(os, "replace", _boom)
    with pytest.raises(OSError):
        v.save({"cookies": []}, now=2000.0)
    monkeypatch.undo()
    assert state_file.read_bytes() == before
    assert v.load(now=1001.0) == _STATE
    assert [p.name for p in state_file.parent.iterdir()] == ["state.enc"], "no temp file left"


def test_a_full_disk_keeps_the_sign_in_that_was_there(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    v = _vault(tmp_path)
    v.save(_STATE, now=1000.0)

    def _full(_fd: int) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(os, "fsync", _full)
    with pytest.raises(OSError):
        v.save({"cookies": []}, now=2000.0)
    monkeypatch.undo()
    assert v.load(now=1001.0) == _STATE
    assert [p.name for p in (tmp_path / "data").iterdir()] == ["state.enc"], "no temp file left"


@pytest.mark.parametrize("damage", ["empty", "zeros", "half"])
def test_a_damaged_sign_in_only_means_signing_in_again(tmp_path: Path, damage: str) -> None:
    """After a power cut or a bad copy the person signs in again; nothing has to be repaired."""
    v = _vault(tmp_path)
    v.save(_STATE, now=1000.0)
    state_file = tmp_path / "data" / "state.enc"
    good = state_file.read_bytes()
    state_file.write_bytes(
        {"empty": b"", "zeros": b"\0" * len(good), "half": good[: len(good) // 2]}[damage]
    )
    assert v.load(now=1001.0) is None
    v.save(_STATE, now=1002.0)
    assert v.load(now=1003.0) == _STATE


def test_credential_store_write_is_atomic(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "data" / "creds.enc"
    store = LocalEncryptedCredentialStore(
        path, key_path=tmp_path / "keys" / "c.key", force_fernet=True
    )
    store.set("demo.user", "u1")
    before = path.read_bytes()

    def _boom(*_a: object, **_k: object) -> None:
        raise OSError("simulated crash during replace")

    monkeypatch.setattr(os, "replace", _boom)
    with pytest.raises(OSError):
        store.set("demo.user", "u2")
    monkeypatch.undo()
    assert path.read_bytes() == before
    assert [p.name for p in path.parent.iterdir()] == ["creds.enc"]


def test_engine_does_not_force_the_key_file_backend(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[dict[str, Any]] = []

    class _Spy(EncryptedStorageStateVault):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            seen.append(dict(kwargs))
            kwargs["key_path"] = tmp_path / "keys" / "spy.key"
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(engine, "EncryptedStorageStateVault", _Spy)
    flow = validate_flow_data(
        {
            "name": "wb2a-backend",
            "version": 1,
            "level": "readonly",
            "sites": ["127.0.0.1"],
            "inputs": {"base_url": "string"},
            "outputs": {},
            "steps": [
                {
                    "id": "g",
                    "intent": "open",
                    "action": "goto",
                    "url": "{input.base_url}/list?page=1",
                }
            ],
        }
    )
    with FictionalTestSite() as site:
        res = engine.run(
            flow,
            {"base_url": site.base_url},
            None,
            tmp_path / "run",
            storage_state_path=tmp_path / "state.enc",
        )
    assert res.status == "passed"
    assert seen, "the engine must construct a storageState vault"
    assert seen[0].get("force_fernet") is not True


@pytest.mark.skipif(sys.platform != "win32", reason="real DPAPI exists on Windows only")
def test_on_windows_the_default_backend_is_dpapi_and_legacy_fernet_migrates(
    tmp_path: Path,
) -> None:
    key_path = tmp_path / "keys" / "k.key"
    legacy = EncryptedStorageStateVault(
        tmp_path / "state.enc", key_path=key_path, force_fernet=True
    )
    legacy.save(_STATE, now=1000.0)
    key = key_path.read_bytes().strip()
    envelope = json.dumps({"saved_at": 1000.0, "state": _STATE}).encode("utf-8")
    (tmp_path / "state.enc").write_bytes(b"FERNET:" + Fernet(key).encrypt(envelope))

    v = EncryptedStorageStateVault(tmp_path / "state.enc", key_path=key_path)
    assert v.load(now=1001.0) == _STATE
    blob = (tmp_path / "state.enc").read_bytes()
    assert blob[:4] == b"WPE\x01"
    assert blob[4:5] == b"D"
    assert key_path.exists()
