"""Credential provider, local encrypted store (DPAPI / Fernet), and encrypted storageState."""

from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import os
import sys
import time
from abc import ABC, abstractmethod
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from web_pilot.sanitize import sanitize_error


class CredentialError(RuntimeError):
    """Raised when a credential reference cannot be resolved or decrypted."""


class CredentialProvider(ABC):
    """Abstract credential provider interface (R4).

    Standalone web-pilot uses LocalEncryptedCredentialStore; release-pilot
    implements this interface backed by its own credential vault.
    """

    @abstractmethod
    def get(self, ref: str) -> str:
        """Resolve a credential reference (e.g. 'demo-asset.password') to its secret value."""

    def known_secrets(self) -> list[str]:
        """Return currently loaded secret values for output/log/snapshot scrubbing."""
        return []


class DictCredentialProvider(CredentialProvider):
    """In-memory credential provider intended for automated tests and local fixtures."""

    def __init__(self, values: dict[str, str]) -> None:
        self._values = dict(values)

    def get(self, ref: str) -> str:
        if ref not in self._values:
            raise CredentialError(f"credential not found: {ref}")
        return self._values[ref]

    def known_secrets(self) -> list[str]:
        return list(self._values.values())


# --- Windows DPAPI helpers (used automatically on win32 when available) ---


class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]


_CRYPTPROTECT_UI_FORBIDDEN = 0x1


def _configure_dpapi_dlls() -> tuple[Any, Any]:
    if sys.platform != "win32":
        raise OSError("DPAPI is only available on Windows")
    windll = ctypes.windll
    crypt32 = windll.crypt32
    kernel32 = windll.kernel32
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DataBlob),
        ctypes.c_wchar_p,
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(_DataBlob),
    ]
    crypt32.CryptProtectData.restype = ctypes.c_int
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DataBlob),
        ctypes.POINTER(ctypes.c_wchar_p),
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(_DataBlob),
    ]
    crypt32.CryptUnprotectData.restype = ctypes.c_int
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    return crypt32, kernel32


def _dpapi_encrypt(plaintext: bytes) -> bytes:
    if sys.platform != "win32":
        raise OSError("DPAPI is only available on Windows")
    crypt32, kernel32 = _configure_dpapi_dlls()
    buf = ctypes.create_string_buffer(plaintext, len(plaintext))
    blob_in = _DataBlob(len(plaintext), buf)
    blob_out = _DataBlob()
    if not crypt32.CryptProtectData(
        ctypes.byref(blob_in),
        "web-pilot",
        None,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(blob_out),
    ):
        raise OSError("CryptProtectData failed")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def _dpapi_decrypt(ciphertext: bytes) -> bytes:
    if sys.platform != "win32":
        raise OSError("DPAPI is only available on Windows")
    crypt32, kernel32 = _configure_dpapi_dlls()
    buf = ctypes.create_string_buffer(ciphertext, len(ciphertext))
    blob_in = _DataBlob(len(ciphertext), buf)
    blob_out = _DataBlob()
    if not crypt32.CryptUnprotectData(
        ctypes.byref(blob_in),
        None,
        None,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(blob_out),
    ):
        raise OSError("CryptUnprotectData failed")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def _default_key_path(target_path: Path) -> Path:
    """Store fallback Fernet keys in a user-level directory separate from ciphertext (S1)."""
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME") or (Path.home() / ".config"))
    key_dir = base / "web-pilot" / "keys"
    digest = hashlib.sha256(str(target_path.resolve()).encode("utf-8")).hexdigest()[:12]
    return key_dir / f"{target_path.stem}-{digest}.key"


class _CipherBackend:
    """Encrypts/decrypts bytes using Windows DPAPI or Fernet file-key fallback."""

    def __init__(self, key_path: Path, force_fernet: bool = False) -> None:
        self._key_path = key_path
        self._use_dpapi = (sys.platform == "win32") and not force_fernet
        self._fernet: Fernet | None = None

    def _get_fernet(self) -> Fernet:
        if self._fernet is not None:
            return self._fernet
        if self._key_path.exists():
            key = self._key_path.read_bytes().strip()
        else:
            self._key_path.parent.mkdir(parents=True, exist_ok=True)
            key = Fernet.generate_key()
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            try:
                fd = os.open(str(self._key_path), flags, 0o600)
            except FileExistsError:
                key = self._key_path.read_bytes().strip()
            else:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(key)
                if sys.platform != "win32":
                    os.chmod(self._key_path, 0o600)
        self._fernet = Fernet(key)
        return self._fernet

    def encrypt(self, data: bytes) -> bytes:
        if self._use_dpapi:
            return b"DPAPI:" + base64.b64encode(_dpapi_encrypt(data))
        return b"FERNET:" + self._get_fernet().encrypt(data)

    def decrypt(self, blob: bytes) -> bytes:
        if blob.startswith(b"DPAPI:"):
            return _dpapi_decrypt(base64.b64decode(blob[6:]))
        if blob.startswith(b"FERNET:"):
            try:
                return self._get_fernet().decrypt(blob[7:])
            except InvalidToken as exc:
                raise CredentialError("failed to decrypt stored secret blob") from exc
        raise CredentialError("unrecognized encrypted blob format")


class LocalEncryptedCredentialStore(CredentialProvider):
    """Encrypted local credential store (Windows DPAPI with Fernet fallback)."""

    def __init__(
        self,
        store_path: Path,
        *,
        key_path: Path | None = None,
        force_fernet: bool = False,
    ) -> None:
        self._store_path = store_path
        kp = key_path if key_path is not None else _default_key_path(store_path)
        self._cipher = _CipherBackend(kp, force_fernet=force_fernet)
        self._cache: dict[str, str] = {}
        if self._store_path.exists():
            self._cache = self._load_all()

    @property
    def backend_name(self) -> str:
        return "dpapi" if self._cipher._use_dpapi else "fernet"

    @property
    def key_path(self) -> Path:
        return self._cipher._key_path

    def _load_all(self) -> dict[str, str]:
        try:
            raw = self._cipher.decrypt(self._store_path.read_bytes())
            data = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise CredentialError(sanitize_error(f"cannot read credential store: {exc}")) from exc
        if not isinstance(data, dict):
            raise CredentialError("corrupted credential store payload")
        return {str(k): str(v) for k, v in data.items()}

    def _save_all(self) -> None:
        self._store_path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self._cache, ensure_ascii=False).encode("utf-8")
        self._store_path.write_bytes(self._cipher.encrypt(payload))
        if sys.platform != "win32":
            os.chmod(self._store_path, 0o600)

    def set(self, ref: str, value: str) -> None:
        self._cache[ref] = value
        self._save_all()

    def get(self, ref: str) -> str:
        if ref not in self._cache:
            raise CredentialError(f"credential not found: {ref}")
        return self._cache[ref]

    def known_secrets(self) -> list[str]:
        return list(self._cache.values())


class EncryptedStorageStateVault:
    """Encrypts Playwright storageState on disk with configurable TTL (R4)."""

    def __init__(
        self,
        state_path: Path,
        *,
        ttl_seconds: float = 3600.0,
        key_path: Path | None = None,
        force_fernet: bool = False,
    ) -> None:
        self._state_path = state_path
        self._ttl_seconds = ttl_seconds
        kp = key_path if key_path is not None else _default_key_path(state_path)
        self._cipher = _CipherBackend(kp, force_fernet=force_fernet)

    @property
    def key_path(self) -> Path:
        return self._cipher._key_path

    def save(self, state: dict[str, Any], *, now: float | None = None) -> None:
        self._state_path.parent.mkdir(parents=True, exist_ok=True)
        ts = time.time() if now is None else now
        envelope = {"saved_at": ts, "state": state}
        raw = json.dumps(envelope, ensure_ascii=False).encode("utf-8")
        self._state_path.write_bytes(self._cipher.encrypt(raw))
        if sys.platform != "win32":
            os.chmod(self._state_path, 0o600)

    def load(self, *, now: float | None = None) -> dict[str, Any] | None:
        if not self._state_path.exists():
            return None
        ts = time.time() if now is None else now
        try:
            raw = self._cipher.decrypt(self._state_path.read_bytes())
            envelope = json.loads(raw.decode("utf-8"))
        except Exception:
            return None
        saved_at = float(envelope.get("saved_at", 0.0))
        if self._ttl_seconds >= 0 and (ts - saved_at) > self._ttl_seconds:
            return None
        state = envelope.get("state")
        return state if isinstance(state, dict) else None

    def clear(self) -> None:
        if self._state_path.exists():
            self._state_path.unlink()


def collect_secrets(provider: CredentialProvider | None, extra: Iterable[str] = ()) -> list[str]:
    """Gather all known secret values for uniform scrubbing."""
    out: list[str] = []
    if provider is not None:
        out.extend(provider.known_secrets())
    out.extend(extra)
    return [s for s in out if s]
