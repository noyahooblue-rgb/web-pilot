"""WB0 (P1-WP1 / P2-WP4): the static gate must not be bypassable by comment markers, by a
repository location, or by an unusual workflow spelling; the package must import without
Playwright so the gate can run before any browser tooling is installed."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from web_pilot.gate import scan_directory

# Built by concatenation so this file never trips the gate it tests.
_MARKER = "gate:" + "allow-rule-def"
_DEL_CALL = "httpx." + "delete('http://127.0.0.1/x')"


def _write(root: Path, rel: str, text: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def _rules(root: Path) -> set[str]:
    return {v.rule for v in scan_directory(root)}


# --- P1-WP1: no exemption marker anywhere -----------------------------------------------------


def test_marker_does_not_hide_a_violation_in_ordinary_source(tmp_path: Path) -> None:
    _write(tmp_path, "src/app.py", f"{_DEL_CALL}  # {_MARKER}\n")
    violations = scan_directory(tmp_path)
    assert any(v.rule == "R1" and v.rel_path == "src/app.py" for v in violations)


def test_marker_itself_is_a_violation(tmp_path: Path) -> None:
    _write(tmp_path, "src/app.py", f"x = 1  # {_MARKER}\n")
    assert "R-GATE" in _rules(tmp_path)


def test_marker_has_no_effect_even_inside_a_file_named_like_the_gate(tmp_path: Path) -> None:
    _write(tmp_path, "src/web_pilot/gate.py", f"{_DEL_CALL}  # {_MARKER}\n")
    violations = scan_directory(tmp_path)
    assert any(v.rule == "R1" and v.rel_path == "src/web_pilot/gate.py" for v in violations)
    assert any(v.rule == "R-GATE" for v in violations)


def test_gate_file_is_scanned_like_any_other(tmp_path: Path) -> None:
    ip_lit = ".".join(["10", "24", "8", "99"])
    _write(tmp_path, "src/web_pilot/gate.py", f"HOST = '{ip_lit}'\n")
    assert any(v.rule == "R2/R9" for v in scan_directory(tmp_path))


def test_parent_directory_named_build_does_not_disable_the_scan(tmp_path: Path) -> None:
    root = tmp_path / "build" / "checkout"
    _write(root, "src/app.py", f"{_DEL_CALL}\n")
    assert any(v.rule == "R1" for v in scan_directory(root))


def test_env_style_files_are_scanned(tmp_path: Path) -> None:
    tok = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2"
    _write(tmp_path, ".env", f"TOKEN={tok}\n")
    assert any(v.rel_path == ".env" and v.rule == "R4/R9" for v in scan_directory(tmp_path))


# --- P1-WP1: workflows must not reference secrets (any spelling) ------------------------------

_SECRET_SPELLINGS = [
    "${{ secrets.DEMO_TOKEN }}",
    "${{secrets.DEMO_TOKEN}}",
    "${{ secrets['DEMO_TOKEN'] }}",
    '${{ secrets["DEMO_TOKEN"] }}',
    "${{ SECRETS.DEMO_TOKEN }}",
    "${{ toJSON(secrets) }}",
    "${{ format('{0}', secrets.DEMO_TOKEN) }}",
    "${{\n          secrets.DEMO_TOKEN }}",
]


@pytest.mark.parametrize("spelling", _SECRET_SPELLINGS)
def test_workflow_secret_reference_is_rejected(tmp_path: Path, spelling: str) -> None:
    wf = f"on: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    env:\n      A: {spelling}\n"
    _write(tmp_path, ".github/workflows/ci.yml", wf)
    assert "R9/CI" in _rules(tmp_path)


@pytest.mark.parametrize("key", ["secrets: inherit", "secrets:\n      token: x"])
def test_workflow_secrets_key_is_rejected(tmp_path: Path, key: str) -> None:
    wf = f"on: push\njobs:\n  j:\n    uses: ./.github/workflows/other.yml\n    {key}\n"
    _write(tmp_path, ".github/workflows/ci.yaml", wf)
    assert "R9/CI" in _rules(tmp_path)


def test_workflow_secret_reference_in_a_shell_comment_still_counts(tmp_path: Path) -> None:
    # Expressions are expanded before the shell sees the script, comment or not.
    wf = (
        "on: push\njobs:\n  j:\n    runs-on: x\n    steps:\n"
        "      - run: |\n          # ${{ secrets.X }}\n          echo hi\n"
    )
    _write(tmp_path, ".github/workflows/ci.yml", wf)
    assert "R9/CI" in _rules(tmp_path)


def test_composite_action_secret_reference_is_rejected(tmp_path: Path) -> None:
    body = "runs:\n  using: composite\n  steps: []\n# ${{ secrets.A }}\n"
    _write(tmp_path, ".github/actions/x/action.yml", body)
    assert "R9/CI" in _rules(tmp_path)


@pytest.mark.parametrize(
    "line",
    [
        "on:\n  pull_request_target:\n    branches: [main]\n",
        "jobs:\n  j:\n    runs-on: [self-hosted, linux]\n",
    ],
)
def test_fork_exposed_workflow_constructs_are_rejected(tmp_path: Path, line: str) -> None:
    _write(tmp_path, ".github/workflows/ci.yml", line)
    assert "R9/CI" in _rules(tmp_path)


def test_ordinary_workflow_passes(tmp_path: Path) -> None:
    wf = (
        "# This CI uses no secrets.\n"
        "on:\n  push:\n    branches: [main]\npermissions:\n  contents: read\n"
        "jobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n"
        "      - run: echo ${{ github.sha }}\n"
    )
    _write(tmp_path, ".github/workflows/ci.yml", wf)
    assert scan_directory(tmp_path) == []


# --- P2-WP4: the package imports without Playwright -------------------------------------------

_BLOCK_PLAYWRIGHT = "import sys; sys.modules['playwright'] = None; "


def test_gate_module_imports_without_playwright() -> None:
    proc = subprocess.run(
        [sys.executable, "-c", _BLOCK_PLAYWRIGHT + "import web_pilot.gate"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_gate_cli_runs_without_playwright(tmp_path: Path) -> None:
    code = (
        _BLOCK_PLAYWRIGHT
        + "import runpy, sys; sys.argv = ['gate', sys.argv[1]]; "
        + "runpy.run_module('web_pilot.gate', run_name='__main__')"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code, str(tmp_path)], capture_output=True, text=True, check=False
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert "PASS" in proc.stdout


def test_public_names_still_resolve_lazily() -> None:
    pytest.importorskip("playwright")  # resolving every public name imports the engine
    import importlib
    from typing import Any

    web_pilot: Any = importlib.import_module("web_pilot")
    for name in web_pilot.__all__:
        assert getattr(web_pilot, name) is not None, name
    assert callable(web_pilot.run)
    assert "run" in dir(web_pilot)
    with pytest.raises(AttributeError):
        _ = web_pilot.definitely_not_a_name
