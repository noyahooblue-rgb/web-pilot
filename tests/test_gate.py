"""W-01 acceptance tests: static gate (per forbidden category) and testsite (all 6 mutations)."""

from __future__ import annotations

import urllib.request
from pathlib import Path

from web_pilot.gate import scan_directory
from web_pilot.testsite import FictionalTestSite


def _fetch(url: str) -> str:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=5) as resp:
        return str(resp.read().decode("utf-8"))


def test_repo_passes_static_gate() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    violations = scan_directory(repo_root)
    assert violations == [], f"Unexpected gate violations: {violations}"


def test_gate_blocks_plaintext_password_in_flow(tmp_path: Path) -> None:
    (tmp_path / "bad_flow.yaml").write_text(
        "name: bad\npassword: 'plain-secret-value'\n", encoding="utf-8"
    )
    violations = scan_directory(tmp_path)
    assert any(v.rel_path == "bad_flow.yaml" and v.rule == "R4" for v in violations)


def test_gate_blocks_suspected_token_literal(tmp_path: Path) -> None:
    tok = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2"
    (tmp_path / "bad_tok.py").write_text(f"TOKEN = '{tok}'\n", encoding="utf-8")
    violations = scan_directory(tmp_path)
    assert any(v.rel_path == "bad_tok.py" and v.rule == "R4/R9" for v in violations)


def test_gate_blocks_non_rfc5737_ipv4_literal(tmp_path: Path) -> None:
    ip_lit = ".".join(["10", "24", "8", "99"])
    (tmp_path / "bad_ip.py").write_text(f"HOST = '{ip_lit}'\n", encoding="utf-8")
    violations = scan_directory(tmp_path)
    assert any(v.rel_path == "bad_ip.py" and v.rule == "R2/R9" for v in violations)


def test_gate_blocks_http_delete_request(tmp_path: Path) -> None:
    del_call = "httpx." + "delete('http://127.0.0.1/x')\n"
    (tmp_path / "bad_del.py").write_text(del_call, encoding="utf-8")
    violations = scan_directory(tmp_path)
    assert any(v.rel_path == "bad_del.py" and v.rule == "R1" for v in violations)


def test_gate_blocks_forbidden_artifact_registry_reference(tmp_path: Path) -> None:
    bad_ref = "jf" + "rog_upload()\n"
    (tmp_path / "bad_ref.py").write_text(bad_ref, encoding="utf-8")
    violations = scan_directory(tmp_path)
    assert any(v.rel_path == "bad_ref.py" for v in violations)


def test_testsite_mutation_button_rename() -> None:
    with FictionalTestSite() as site:
        assert ">执行<" in _fetch(f"{site.base_url}/form")
        site.set_mutations(button_rename=True)
        assert ">立即触发<" in _fetch(f"{site.base_url}/form")


def test_testsite_mutation_button_move() -> None:
    with FictionalTestSite() as site:
        site.set_mutations(button_move=True)
        moved = _fetch(f"{site.base_url}/form")
        assert "<div id='moved-toolbar'><button" in moved


def test_testsite_mutation_attr_change() -> None:
    with FictionalTestSite() as site:
        site.set_mutations(attr_change=True)
        changed = _fetch(f"{site.base_url}/form")
        assert "id='btn-trigger-v2'" in changed
        assert "data-testid='run-btn-v2'" in changed


def test_testsite_mutation_table_reorder() -> None:
    with FictionalTestSite() as site:
        assert "<th>编号</th><th>模块</th>" in _fetch(f"{site.base_url}/list?page=1")
        site.set_mutations(table_reorder=True)
        assert "<th>状态</th><th>版本标签</th>" in _fetch(f"{site.base_url}/list?page=1")


def test_testsite_mutation_modal_overlay() -> None:
    with FictionalTestSite() as site:
        assert "blocking-overlay" not in _fetch(f"{site.base_url}/form")
        site.set_mutations(modal_overlay=True)
        assert "blocking-overlay" in _fetch(f"{site.base_url}/form")


def test_testsite_mutation_feature_removed() -> None:
    with FictionalTestSite() as site:
        site.set_mutations(feature_removed=True)
        removed = _fetch(f"{site.base_url}/form")
        assert "onclick='submitDemoForm()'" not in removed
        assert "id='btn-execute'" not in removed


def test_testsite_access_log_records_methods_and_paths() -> None:
    with FictionalTestSite() as site:
        _fetch(f"{site.base_url}/form")
        _fetch(f"{site.base_url}/list?page=1")
        paths = site.access_log
        assert ("GET", "/form") in paths
        assert ("GET", "/list?page=1") in paths
