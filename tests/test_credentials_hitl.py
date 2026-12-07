"""W-04 tests: encrypted credential store, storageState TTL reuse, HITL, zero leakage."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from web_pilot.credentials import DictCredentialProvider, LocalEncryptedCredentialStore
from web_pilot.engine import ReasonCode, run
from web_pilot.flow import validate_flow_data
from web_pilot.testsite.server import DEFAULT_DEMO_USER, FictionalTestSite


def _login_and_list_flow(login_path: str = "/login") -> Any:
    return validate_flow_data(
        {
            "name": "auth-flow",
            "version": 1,
            "level": "readonly",
            "sites": ["127.0.0.1"],
            "inputs": {"base_url": "string"},
            "outputs": {"rows": "{steps.read_tbl.out}"},
            "steps": [
                {
                    "id": "s_login",
                    "intent": "登录系统",
                    "action": "login",
                    "url": "{input.base_url}" + login_path,
                    "username_target": [{"strategy": "label", "value": "账号"}],
                    "password_target": [{"strategy": "label", "value": "口令"}],
                    "submit_target": [{"strategy": "role", "role": "button", "name": "登录"}],
                    "username": "{cred:demo.user}",
                    "password": "{cred:demo.password}",
                },
                {
                    "id": "go_list",
                    "intent": "打开清单页",
                    "action": "goto",
                    "url": "{input.base_url}/list?page=1",
                    "expect": {"text_contains": "虚构清单列表"},
                },
                {
                    "id": "read_tbl",
                    "intent": "读取第一页表格",
                    "action": "read_table",
                    "target": [{"strategy": "test_id", "value": "items-table"}],
                    "max_pages": 1,
                },
            ],
        }
    )


def test_encrypted_credential_store_and_storage_state_ttl_reuse(tmp_path: Path) -> None:
    canary_pw = "Canary-" + "Vault-" + "Secret-9911"
    store_path = tmp_path / "vault.enc"
    store = LocalEncryptedCredentialStore(store_path, force_fernet=True)
    store.set("demo.user", DEFAULT_DEMO_USER)
    store.set("demo.password", canary_pw)

    # Plaintext password MUST NOT appear on disk!
    assert canary_pw.encode("utf-8") not in store_path.read_bytes()

    # Reloaded store decrypts cleanly
    reloaded = LocalEncryptedCredentialStore(store_path, force_fernet=True)
    assert reloaded.get("demo.password") == canary_pw

    flow = _login_and_list_flow("/login")
    state_path = tmp_path / "session.storage.enc"
    clock = [1000.0]

    with FictionalTestSite(username=DEFAULT_DEMO_USER, password=canary_pw) as site:
        # Run 1: performs POST /login and saves encrypted storageState
        r1 = run(
            flow,
            {"base_url": site.base_url},
            reloaded,
            tmp_path / "r1",
            storage_state_path=state_path,
            storage_state_ttl_seconds=60.0,
            now_fn=lambda: clock[0],
        )
        assert r1.status == "passed"
        assert sum(1 for m, p in site.access_log if m == "POST" and p == "/login") == 1
        assert state_path.exists()
        assert canary_pw.encode("utf-8") not in state_path.read_bytes()

        # Run 2 (within TTL): reuses storageState, ZERO new POST /login!
        clock[0] = 1030.0
        r2 = run(
            flow,
            {"base_url": site.base_url},
            reloaded,
            tmp_path / "r2",
            storage_state_path=state_path,
            storage_state_ttl_seconds=60.0,
            now_fn=lambda: clock[0],
        )
        assert r2.status == "passed"
        assert sum(1 for m, p in site.access_log if m == "POST" and p == "/login") == 1

        # Run 3 (after TTL expires): automatically re-logs in!
        clock[0] = 1100.0
        r3 = run(
            flow,
            {"base_url": site.base_url},
            reloaded,
            tmp_path / "r3",
            storage_state_path=state_path,
            storage_state_ttl_seconds=60.0,
            now_fn=lambda: clock[0],
        )
        assert r3.status == "passed"
        assert sum(1 for m, p in site.access_log if m == "POST" and p == "/login") == 2

    # Zero plaintext leakage in any step evidence / snapshot / error
    for r in (r1, r2, r3):
        assert canary_pw not in r.error
        for ev in r.steps:
            assert canary_pw not in ev.snapshot_excerpt
            assert canary_pw not in ev.error


def test_hitl_stops_on_qr_2fa_captcha_and_resumes_after_human(tmp_path: Path) -> None:
    creds = DictCredentialProvider({"demo.user": DEFAULT_DEMO_USER, "demo.password": "unused"})
    with FictionalTestSite() as site:
        for path, expected_kind in (
            ("/login-qr", "qr_login"),
            ("/login-2fa", "two_factor"),
            ("/login-captcha", "captcha"),
        ):
            flow = _login_and_list_flow(path)
            # Without human hook -> MUST stop at HUMAN_NEEDED
            stopped = run(
                flow, {"base_url": site.base_url}, creds, tmp_path / f"stop_{expected_kind}"
            )
            assert stopped.status == "human_needed"
            assert stopped.reason == ReasonCode.HUMAN_NEEDED
            assert stopped.failed_step_id == "s_login"
            assert expected_kind in stopped.error

            # Simulate human completing verification and clicking "continue" -> resumes & passes!
            seen_kinds: list[str] = []

            def _human_done(page: Any, kind: str, *, _seen: list[str] = seen_kinds) -> None:
                _seen.append(kind)
                page.goto(f"{site.base_url}/list?page=1")

            resumed = run(
                flow,
                {"base_url": site.base_url},
                creds,
                tmp_path / f"resume_{expected_kind}",
                human_continue_hook=_human_done,
            )
            assert resumed.status == "passed"
            assert seen_kinds == [expected_kind]
            assert len(resumed.outputs["rows"]) == 3
