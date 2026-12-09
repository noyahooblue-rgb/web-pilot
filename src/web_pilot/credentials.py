"""Credential provider, local encrypted store (DPAPI / Fernet), and encrypted storageState."""

from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import logging
import os
import secrets
import sys
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from web_pilot.sanitize import sanitize_error

_log = logging.getLogger("web_pilot.credentials")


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


# Encrypted files start with a versioned header: 3 magic bytes, 1 version byte, 1 backend byte
# ("D" = Windows DPAPI, "F" = Fernet key file), then the ciphertext. The two older text prefixes
# are still READ (once) and are always rewritten in this format; nothing ever writes them again.
_MAGIC = b"WPE"
_FORMAT_VERSION = 1
_HEADER = _MAGIC + bytes([_FORMAT_VERSION])
_TAG_DPAPI = b"D"
_TAG_FERNET = b"F"
_LEGACY_DPAPI = b"DPAPI:"
_LEGACY_FERNET = b"FERNET:"


class AtomicWriteError(OSError):
    """An atomic write whose final rename kept being refused; the old file is unchanged."""


# Windows refuses os.replace onto a file that another writer is replacing at that moment
# (PermissionError, WinError 5/32). Writers in this process take one lock per target path, and a
# refused rename is retried briefly: 5 attempts, waits 20/40/80/160 ms (0.3 s in total).
REPLACE_ATTEMPTS = 5
REPLACE_FIRST_WAIT = 0.02
_TARGET_LOCKS: dict[str, threading.Lock] = {}
_TARGET_LOCKS_GUARD = threading.Lock()


def _target_lock(path: Path) -> threading.Lock:
    key = os.path.normcase(os.path.abspath(path))
    with _TARGET_LOCKS_GUARD:
        lock = _TARGET_LOCKS.get(key)
        if lock is None:
            lock = _TARGET_LOCKS[key] = threading.Lock()
        return lock


def _replace_with_retry(tmp: Path, path: Path) -> None:
    wait = REPLACE_FIRST_WAIT
    for attempt in range(1, REPLACE_ATTEMPTS + 1):
        try:
            os.replace(tmp, path)
            return
        except PermissionError as exc:
            if attempt == REPLACE_ATTEMPTS:
                raise AtomicWriteError(
                    exc.errno,
                    f"atomic write of {path.name} failed: the rename was refused "
                    f"{REPLACE_ATTEMPTS} attempts in a row",
                ) from exc
            time.sleep(wait)
            wait *= 2


def _atomic_write(path: Path, data: bytes) -> None:
    """Write `data` so that a crash leaves either the old file or the new one, never a mix."""
    path.parent.mkdir(parents=True, exist_ok=True)
    # unique per process, thread and call: concurrent writers never share a temporary file
    tag = f"{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(4)}"
    tmp = path.with_name(f"{path.name}.{tag}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        with _target_lock(path):
            _replace_with_retry(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    if sys.platform != "win32":
        os.chmod(path, 0o600)


class _CipherBackend:
    """Encrypts/decrypts bytes using Windows DPAPI or Fernet file-key fallback.

    DPAPI uses the user scope of the account the process runs as: a service must run as the
    dedicated account that also set the credentials up (the machine scope is deliberately not
    used, any local account could read it).
    """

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
            return _HEADER + _TAG_DPAPI + _dpapi_encrypt(data)
        return _HEADER + _TAG_FERNET + self._get_fernet().encrypt(data)

    def _fernet_decrypt(self, token: bytes) -> bytes:
        try:
            return self._get_fernet().decrypt(token)
        except InvalidToken as exc:
            raise CredentialError("failed to decrypt stored secret blob") from exc

    def decrypt_ex(self, blob: bytes) -> tuple[bytes, bool]:
        """Return (plaintext, needs_rewrite). `needs_rewrite` is True for the old formats."""
        if blob.startswith(_MAGIC):
            version = blob[3:4]
            if version != bytes([_FORMAT_VERSION]):
                raise CredentialError("unsupported encrypted file version")
            tag, body = blob[4:5], blob[5:]
            if tag == _TAG_DPAPI:
                return _dpapi_decrypt(body), False
            if tag == _TAG_FERNET:
                return self._fernet_decrypt(body), False
            raise CredentialError("unrecognized encrypted blob format")
        if blob.startswith(_LEGACY_DPAPI):
            return _dpapi_decrypt(base64.b64decode(blob[len(_LEGACY_DPAPI) :])), True
        if blob.startswith(_LEGACY_FERNET):
            return self._fernet_decrypt(blob[len(_LEGACY_FERNET) :]), True
        raise CredentialError("unrecognized encrypted blob format")

    def decrypt(self, blob: bytes) -> bytes:
        return self.decrypt_ex(blob)[0]

    def note_migrated_from_fernet(self) -> None:
        """Log (never delete) the old key file once a file moved from Fernet to DPAPI."""
        if self._use_dpapi and self._key_path.exists():
            _log.warning(
                "storage migrated from the key file to DPAPI; the old key file '%s' is no "
                "longer needed for it and can be removed by hand once nothing else uses it",
                self._key_path.name,
            )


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
        legacy = False
        legacy_was_fernet = False
        try:
            blob = self._store_path.read_bytes()
            legacy_was_fernet = blob.startswith(_LEGACY_FERNET)
            raw, legacy = self._cipher.decrypt_ex(blob)
            data = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise CredentialError(sanitize_error(f"cannot read credential store: {exc}")) from exc
        if not isinstance(data, dict):
            raise CredentialError("corrupted credential store payload")
        loaded = {str(k): str(v) for k, v in data.items()}
        if legacy:
            # Read once in the old format, from now on only in the new one.
            self._cache = loaded
            try:
                self._save_all()
            except OSError:
                return loaded
            if legacy_was_fernet:
                self._cipher.note_migrated_from_fernet()
        return loaded

    def _save_all(self) -> None:
        payload = json.dumps(self._cache, ensure_ascii=False).encode("utf-8")
        _atomic_write(self._store_path, self._cipher.encrypt(payload))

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
        ts = time.time() if now is None else now
        envelope = {"saved_at": ts, "state": state}
        raw = json.dumps(envelope, ensure_ascii=False).encode("utf-8")
        _atomic_write(self._state_path, self._cipher.encrypt(raw))

    def load(self, *, now: float | None = None) -> dict[str, Any] | None:
        if not self._state_path.exists():
            return None
        ts = time.time() if now is None else now
        try:
            blob = self._state_path.read_bytes()
            raw, legacy = self._cipher.decrypt_ex(blob)
            envelope = json.loads(raw.decode("utf-8"))
        except Exception:
            return None
        if legacy:
            # Read once in the old format, from now on only in the new one.
            try:
                _atomic_write(self._state_path, self._cipher.encrypt(raw))
            except OSError:
                pass
            else:
                if blob.startswith(_LEGACY_FERNET):
                    self._cipher.note_migrated_from_fernet()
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
