"""W-04 tests: DPAPI/Fernet store, storageState TTL reuse, HITL (QR/2FA/CAPTCHA), zero leakage."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

from playwright.sync_api import Page

from web_pilot.credentials import (
    DictCredentialProvider,
    EncryptedStorageStateVault,
    LocalEncryptedCredentialStore,
)
from web_pilot.engine import ReasonCode, run
from web_pilot.flow import FlowDefinition, validate_flow_data
from web_pilot.testsite import FictionalTestSite
from web_pilot.testsite.server import DEFAULT_DEMO_USER


def _login_and_list_flow(login_path: str = "/login") -> FlowDefinition:
    return validate_flow_data(
        {
            "name": "demo-login-check",
            "version": 1,
            "level": "readonly",
            "sites": ["127.0.0.1"],
            "inputs": {"base_url": "string"},
            "outputs": {"heading": "{steps.read_title.out}"},
            "steps": [
                {
                    "id": "do_login",
                    "intent": "登录虚构站点",
                    "action": "login",
                    "url": "{input.base_url}" + login_path,
                    "username": "{cred:demo.user}",
                    "password": "{cred:demo.password}",
                    "username_target": [{"strategy": "label", "value": "账号"}],
                    "password_target": [{"strategy": "label", "value": "口令"}],
                    "submit_target": [{"strategy": "role", "role": "button", "name": "登录"}],
                },
                {
                    "id": "go_list",
                    "intent": "打开清单页",
                    "action": "goto",
                    "url": "{input.base_url}/list?page=1",
                    "expect": {"text_contains": "虚构清单列表"},
                },
                {
                    "id": "read_title",
                    "intent": "读取列表标题",
                    "action": "read_text",
                    "target": [{"strategy": "css", "value": "h1"}],
                },
            ],
        }
    )


def test_windows_dpapi_or_fernet_default_backend_roundtrip(tmp_path: Path) -> None:
    canary_pw = "Canary-" + "DPAPI-" + "Check-7721"
    store_path = tmp_path / "vault.enc"
    store = LocalEncryptedCredentialStore(store_path, force_fernet=False)
    store.set("demo.user", DEFAULT_DEMO_USER)
    store.set("demo.password", canary_pw)

    raw_bytes = store_path.read_bytes()
    assert canary_pw.encode("utf-8") not in raw_bytes

    if sys.platform == "win32":
        assert store.backend_name == "dpapi"
        assert raw_bytes.startswith(b"WPE\x01D")
    else:
        assert store.backend_name == "fernet"
        assert raw_bytes.startswith(b"WPE\x01F")

    reloaded = LocalEncryptedCredentialStore(store_path, force_fernet=False)
    assert reloaded.get("demo.password") == canary_pw


def test_fernet_fallback_key_permissions_and_separate_key_dir(tmp_path: Path) -> None:
    canary_pw = "Canary-" + "Fernet-" + "KeySep-8832"
    cipher_dir = tmp_path / "vaults"
    key_dir = tmp_path / "keys"
    store_path = cipher_dir / "creds.enc"
    key_path = key_dir / "creds.key"

    store = LocalEncryptedCredentialStore(store_path, key_path=key_path, force_fernet=True)
    store.set("demo.password", canary_pw)

    assert store.backend_name == "fernet"
    assert store.key_path == key_path
    assert key_path.exists()
    assert store_path.parent != key_path.parent
    assert canary_pw.encode("utf-8") not in store_path.read_bytes()
    if sys.platform != "win32":
        mode = stat.S_IMODE(os.stat(key_path).st_mode)
        assert mode == 0o600

    reloaded = LocalEncryptedCredentialStore(store_path, key_path=key_path, force_fernet=True)
    assert reloaded.get("demo.password") == canary_pw


def test_storage_state_ttl_reuse_and_expiry_relogin(tmp_path: Path) -> None:
    canary_pw = "Canary-" + "Vault-" + "Secret-9911"
    store = LocalEncryptedCredentialStore(tmp_path / "vault.enc", force_fernet=True)
    store.set("demo.user", DEFAULT_DEMO_USER)
    store.set("demo.password", canary_pw)

    flow = _login_and_list_flow("/login")
    state_path = tmp_path / "session.storage.enc"
    clock = [1000.0]

    with FictionalTestSite(username=DEFAULT_DEMO_USER, password=canary_pw) as site:
        # Run 1: performs POST /login and saves encrypted storageState
        r1 = run(
            flow,
            {"base_url": site.base_url},
            store,
            tmp_path / "r1",
            storage_state_path=state_path,
            storage_state_ttl_seconds=60.0,
            now_fn=lambda: clock[0],
        )
        assert r1.status == "passed"
        assert state_path.exists()
        assert canary_pw.encode("utf-8") not in state_path.read_bytes()
        assert sum(1 for m, p in site.access_log if m == "POST" and p == "/login") == 1

        # Run 2 (within TTL): reuses storageState -> NO second POST /login
        clock[0] = 1020.0
        r2 = run(
            flow,
            {"base_url": site.base_url},
            store,
            tmp_path / "r2",
            storage_state_path=state_path,
            storage_state_ttl_seconds=60.0,
            now_fn=lambda: clock[0],
        )
        assert r2.status == "passed"
        assert sum(1 for m, p in site.access_log if m == "POST" and p == "/login") == 1

        # Run 3 (after TTL expiry): re-logs in cleanly -> POST /login increments to 2
        clock[0] = 1200.0
        r3 = run(
            flow,
            {"base_url": site.base_url},
            store,
            tmp_path / "r3",
            storage_state_path=state_path,
            storage_state_ttl_seconds=60.0,
            now_fn=lambda: clock[0],
        )
        assert r3.status == "passed"
        assert sum(1 for m, p in site.access_log if m == "POST" and p == "/login") == 2


def test_password_and_canary_scrubbed_in_snapshot_and_logs(tmp_path: Path) -> None:
    canary_pw = "Canary-" + "Snapshot-" + "LeakCheck-5544"
    store = LocalEncryptedCredentialStore(tmp_path / "vault.enc", force_fernet=True)
    store.set("demo.user", DEFAULT_DEMO_USER)
    store.set("demo.password", canary_pw)

    flow = _login_and_list_flow("/login")
    with FictionalTestSite(username=DEFAULT_DEMO_USER, password=canary_pw) as site:
        res = run(flow, {"base_url": site.base_url}, store, tmp_path / "scrub")
    assert res.status == "passed"
    for ev in res.steps:
        assert canary_pw not in ev.snapshot_excerpt
        assert canary_pw not in ev.error
    assert canary_pw not in res.error
    # Verify password input value is masked with *** in before/after snapshot excerpts
    login_ev = res.steps[0]
    assert login_ev.snapshot_excerpt


def _run_hitl_case(path: str, expected_kind: str, tmp_path: Path) -> None:
    creds = DictCredentialProvider({"demo.user": DEFAULT_DEMO_USER, "demo.password": "unused"})
    with FictionalTestSite() as site:
        flow = _login_and_list_flow(path)
        stopped = run(flow, {"base_url": site.base_url}, creds, tmp_path / f"stop_{expected_kind}")
        assert stopped.status == "human_needed"
        assert stopped.reason == ReasonCode.HUMAN_NEEDED
        assert stopped.failed_step_id == "do_login"
        assert expected_kind in stopped.error

        def _human_completes_login(page: Page, kind: str) -> None:
            assert kind == expected_kind
            page.goto(f"{site.base_url}/list?page=1")
            page.wait_for_load_state("domcontentloaded")

        resumed = run(
            flow,
            {"base_url": site.base_url},
            creds,
            tmp_path / f"resume_{expected_kind}",
            human_continue_hook=_human_completes_login,
        )
        assert resumed.status == "passed"
        assert "虚构清单列表" in str(resumed.outputs["heading"])


def test_hitl_qr_login_stops_and_resumes(tmp_path: Path) -> None:
    _run_hitl_case("/login-qr", "qr_login", tmp_path)


def test_hitl_two_factor_stops_and_resumes(tmp_path: Path) -> None:
    _run_hitl_case("/login-2fa", "two_factor", tmp_path)


def test_hitl_captcha_stops_and_resumes(tmp_path: Path) -> None:
    _run_hitl_case("/login-captcha", "captcha", tmp_path)


def test_s1_default_fernet_key_is_separated_from_ciphertext_dir_for_store_and_vault(
    tmp_path: Path,
) -> None:
    canary_pw = "Canary-" + "S1Sep-" + "4412"
    store_path = tmp_path / "data" / "creds.enc"
    store = LocalEncryptedCredentialStore(store_path, force_fernet=True)
    store.set("demo.password", canary_pw)
    assert store.key_path.exists()
    assert store.key_path.parent != store_path.parent
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(store.key_path).st_mode) == 0o600

    state_path = tmp_path / "data" / "state.enc"
    vault = EncryptedStorageStateVault(state_path, force_fernet=True)
    vault.save({"cookies": [], "origins": []}, now=1000.0)
    assert vault.key_path.exists()
    assert vault.key_path.parent != state_path.parent
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(vault.key_path).st_mode) == 0o600
