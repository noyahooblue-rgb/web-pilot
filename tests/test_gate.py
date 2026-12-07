"""W-01 acceptance tests: static gate violations + all 6 testsite mutation injections."""

from __future__ import annotations

import urllib.request
from pathlib import Path

from web_pilot.gate import scan_directory
from web_pilot.testsite import FictionalTestSite


def test_repo_passes_static_gate() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    violations = scan_directory(repo_root)
    assert violations == [], f"unexpected gate violations: {violations}"


def test_gate_blocks_each_forbidden_category(tmp_path: Path) -> None:
    # 1. Plaintext password in YAML flow
    (tmp_path / "bad_flow.yaml").write_text(
        "name: bad\npassword: 'plain-secret-value'\n", encoding="utf-8"
    )
    # 2. Suspected token literal (constructed dynamically so this test file stays clean)
    tok = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2"
    (tmp_path / "bad_tok.py").write_text(f"TOKEN = '{tok}'\n", encoding="utf-8")
    # 3. Non-RFC5737 hardcoded IPv4 literal
    ip_lit = ".".join(["10", "24", "8", "99"])
    (tmp_path / "bad_ip.py").write_text(f"HOST = '{ip_lit}'\n", encoding="utf-8")
    # 4. HTTP DELETE request
    del_call = "httpx." + "delete('http://127.0.0.1/x')\n"
    (tmp_path / "bad_del.py").write_text(del_call, encoding="utf-8")
    # 5. Forbidden artifact registry reference
    bad_ref = "jf" + "rog_upload()\n"
    (tmp_path / "bad_ref.py").write_text(bad_ref, encoding="utf-8")

    violations = scan_directory(tmp_path)
    by_file = {v.rel_path for v in violations}
    assert "bad_flow.yaml" in by_file
    assert "bad_tok.py" in by_file
    assert "bad_ip.py" in by_file
    assert "bad_del.py" in by_file
    assert "bad_ref.py" in by_file


def _fetch(url: str) -> str:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=5) as resp:
        return str(resp.read().decode("utf-8"))


def test_testsite_all_six_mutations_and_access_log() -> None:
    with FictionalTestSite() as site:
        # Baseline form & list
        base_form = _fetch(f"{site.base_url}/form")
        assert ">执行<" in base_form
        assert "id='btn-execute'" in base_form
        assert "blocking-overlay" not in base_form

        # 1. button_rename
        site.set_mutations(button_rename=True)
        assert ">立即触发<" in _fetch(f"{site.base_url}/form")
        site.reset_mutations()

        # 2. button_move
        site.set_mutations(button_move=True)
        moved = _fetch(f"{site.base_url}/form")
        assert "<div id='moved-toolbar'><button" in moved
        site.reset_mutations()

        # 3. attr_change
        site.set_mutations(attr_change=True)
        changed = _fetch(f"{site.base_url}/form")
        assert "id='btn-trigger-v2'" in changed and "data-testid='run-btn-v2'" in changed
        site.reset_mutations()

        # 4. table_reorder
        base_list = _fetch(f"{site.base_url}/list?page=1")
        assert "<th>编号</th><th>模块</th>" in base_list
        site.set_mutations(table_reorder=True)
        reordered = _fetch(f"{site.base_url}/list?page=1")
        assert "<th>状态</th><th>版本标签</th>" in reordered
        site.reset_mutations()

        # 5. modal_overlay
        site.set_mutations(modal_overlay=True)
        assert "blocking-overlay" in _fetch(f"{site.base_url}/form")
        site.reset_mutations()

        # 6. feature_removed
        site.set_mutations(feature_removed=True)
        removed = _fetch(f"{site.base_url}/form")
        assert "onclick='submitDemoForm()'" not in removed
        assert "id='btn-execute'" not in removed
        site.reset_mutations()

        # Access log recorded all requests
        paths = [p for _, p in site.access_log]
        assert "/form" in paths
        assert "/list?page=1" in paths
