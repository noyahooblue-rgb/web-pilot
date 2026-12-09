"""Static repository gate enforcing R1, R2, R4, and R9 on public repo content.

There is deliberately no exemption mechanism: no comment marker, no file name, no directory
silences a rule (WB0 / P1-WP1). The gate scans its own source like any other file; its patterns
are assembled so they do not match themselves.
"""

from __future__ import annotations

import ipaddress
import re
import sys
from dataclasses import dataclass
from pathlib import Path

SKIP_DIRS = {
    ".git",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".venv",
    "__pycache__",
    "build",
    "dist",
    "node_modules",
}

_ROOT_ONLY_SKIP_DIRS = frozenset({"build", "dist"})

SCAN_EXTS = {
    ".py",
    ".yaml",
    ".yml",
    ".json",
    ".toml",
    ".md",
    ".txt",
    ".html",
    ".js",
    ".css",
    ".sh",
    ".ps1",
    ".bat",
    ".cmd",
    ".ini",
    ".cfg",
    ".xml",
    ".properties",
}

# Files scanned by exact name or prefix although their suffix is empty or unusual.
SCAN_NAMES = {"Dockerfile", "Makefile"}
SCAN_NAME_PREFIXES = (".env",)

# Allowed RFC 5737 documentation/test IPv4 ranges and loopback/unspecified.
ALLOWED_IPV4_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)

_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_TOKEN_RE = re.compile(
    r"(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})"
)
_PLAINTEXT_CRED_RE = re.compile(
    r"""(?ix)
    (?:^|[\s,{])
    (?:password|passwd|api_secret|client_secret|access_token)
    \s*[:=]\s*
    ["']
    (?!\{cred:)
    (?!\*\*\*)
    (?!<)
    (?![A-Za-z0-9_.-]*placeholder)
    ([^"'\n]{4,})
    ["']
    """
)
_HTTP_DELETE_RE = re.compile(
    r"""(?x)
    (?:
      \bmethod\s*=\s*["']DELETE["']
      |\b(?:requests|httpx|session|client)\.delete\s*\(
      |\bcurl\b[^\n]*(?:-X\s*|--request[\s=]+)["']?DELETE\b
      |\.request\s*\(\s*["']DELETE["']
    )
    """
)
_FORBIDDEN_ARTIFACT_RE = re.compile(r"(?:jf" + r"rog|arti" + r"factory)", re.IGNORECASE)

# The old per-line exemption marker. It no longer exempts anything; seeing it is a violation.
# Assembled in two pieces so this file does not contain the marker text itself.
_EXEMPTION_MARKER = "gate:" + "allow-rule-def"

# CI hygiene (R9: public repository, zero secrets, nothing exposed to fork PRs).
# An expression is any ${{ ... }}; the tempered dot stops at the closing braces, so the word
# in a later, unrelated place does not count, and a multi-line expression still does.
_WF_SECRET_EXPR_RE = re.compile(r"\$\{\{(?:(?!\}\}).)*?\bsecrets\b", re.IGNORECASE | re.DOTALL)
_WF_SECRETS_KEY_RE = re.compile(r"^[ \t]*(?:-[ \t]*)?secrets[ \t]*:", re.IGNORECASE | re.MULTILINE)
_WF_FORK_RISK_RE = re.compile(r"\b(?:pull_request_target|self-hosted)\b", re.IGNORECASE)


@dataclass(frozen=True)
class GateViolation:
    rule: str
    rel_path: str
    line_no: int
    detail: str


def _is_allowed_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if not isinstance(addr, ipaddress.IPv4Address):
        return True
    return any(addr in net for net in ALLOWED_IPV4_NETS)


def read_for_scan(path: Path) -> tuple[str | None, str | None]:
    """(text, finding) for a file the gate has to judge. Never silently skips a file.

    UTF-8 (with or without BOM) is the normal case and has no finding. Anything else is still
    decoded so that its rules are applied, and is reported as a finding of its own: UTF-16/32
    with a BOM, GB18030/GBK, or text with NUL bytes (UTF-16 without a BOM). A file that no
    decoder understands is returned as (None, finding): that is a failure, not a pass.
    """
    try:
        raw = path.read_bytes()
    except OSError as exc:
        return None, f"file cannot be read: {exc.__class__.__name__}"
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = None
    if text is not None:
        if "\x00" in text:
            return text.replace("\x00", ""), "text file contains NUL bytes (UTF-16 without a BOM?)"
        return text, None
    for bom, codec in (
        (b"\xff\xfe\x00\x00", "utf-32"),
        (b"\x00\x00\xfe\xff", "utf-32"),
        (b"\xff\xfe", "utf-16"),
        (b"\xfe\xff", "utf-16"),
    ):
        if raw.startswith(bom):
            try:
                return raw.decode(codec), f"file is {codec.upper()} encoded, not UTF-8"
            except UnicodeDecodeError:
                break
    try:
        return raw.decode("gb18030"), "file is not UTF-8 (decoded as GB18030)"
    except UnicodeDecodeError:
        return None, "file cannot be decoded (not UTF-8, UTF-16/32 or GB18030)"


def scan_file(path: Path, rel_path: str) -> list[GateViolation]:
    """Scan a single text file for R1/R2/R4/R9 violations."""
    violations: list[GateViolation] = []
    text, finding = read_for_scan(path)
    if finding is not None:
        violations.append(GateViolation("R-GATE", rel_path, 0, finding))
    if text is None:
        return violations

    is_yaml_or_flow = path.suffix.lower() in {".yaml", ".yml"}
    for idx, line in enumerate(text.splitlines(), start=1):
        if _EXEMPTION_MARKER in line:
            violations.append(
                GateViolation("R-GATE", rel_path, idx, "gate exemption markers are not permitted")
            )

        if _TOKEN_RE.search(line):
            violations.append(
                GateViolation("R4/R9", rel_path, idx, "suspected secret token literal")
            )

        if _HTTP_DELETE_RE.search(line):
            violations.append(GateViolation("R1", rel_path, idx, "HTTP DELETE request forbidden"))

        if _FORBIDDEN_ARTIFACT_RE.search(line):
            violations.append(
                GateViolation("R1", rel_path, idx, "forbidden external artifact registry reference")
            )

        if is_yaml_or_flow and _PLAINTEXT_CRED_RE.search(line):
            violations.append(
                GateViolation("R4", rel_path, idx, "plaintext credential in YAML/flow file")
            )

        for m in _IPV4_RE.finditer(line):
            ip_str = m.group(1)
            # Skip version-like dotted quads when preceded by 'v' or 'version'
            prefix = line[: m.start()].lower()
            if prefix.endswith("v") or "version" in prefix[-12:]:
                continue
            if not _is_allowed_ip(ip_str):
                violations.append(
                    GateViolation(
                        "R2/R9", rel_path, idx, f"non-documentation IPv4 literal: {ip_str}"
                    )
                )

    return violations


def _is_workflow_path(rel_path: str) -> bool:
    return rel_path.startswith(".github/") and rel_path.endswith((".yml", ".yaml"))


def scan_workflow(text: str, rel_path: str) -> list[GateViolation]:
    """R9 CI rules for workflow and composite-action files: no secrets, no fork exposure."""
    found: list[GateViolation] = []

    def _line_of(pos: int) -> int:
        return text.count("\n", 0, pos) + 1

    for m in _WF_SECRET_EXPR_RE.finditer(text):
        found.append(
            GateViolation("R9/CI", rel_path, _line_of(m.start()), "CI must not reference secrets")
        )
    for m in _WF_SECRETS_KEY_RE.finditer(text):
        found.append(
            GateViolation("R9/CI", rel_path, _line_of(m.start()), "CI must not pass secrets")
        )
    for m in _WF_FORK_RISK_RE.finditer(text):
        found.append(
            GateViolation(
                "R9/CI",
                rel_path,
                _line_of(m.start()),
                f"fork-exposed workflow construct: {m.group(0).lower()}",
            )
        )
    return found


def _is_scanned(path: Path, rel_parts: tuple[str, ...]) -> bool:
    # Only directories BELOW the scan root count: a checkout that happens to live under a
    # directory called "build" must still be scanned.
    dirs = rel_parts[:-1]
    if any(part in SKIP_DIRS - _ROOT_ONLY_SKIP_DIRS for part in dirs):
        return False
    # build/ and dist/ hold generated output only at the top of the tree; anywhere deeper they
    # are ordinary source directories and are scanned like any other.
    if dirs and dirs[0] in _ROOT_ONLY_SKIP_DIRS:
        return False
    name = path.name
    return (
        path.suffix.lower() in SCAN_EXTS
        or name in SCAN_NAMES
        or name.lower().startswith(SCAN_NAME_PREFIXES)
    )


def scan_directory(root: Path) -> list[GateViolation]:
    """Recursively scan a repository directory for R1/R2/R4/R9 gate violations."""
    root = root.resolve()
    violations: list[GateViolation] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel_path_obj = path.relative_to(root)
        if not _is_scanned(path, rel_path_obj.parts):
            continue
        rel = rel_path_obj.as_posix()
        violations.extend(scan_file(path, rel))
        if _is_workflow_path(rel):
            text, _finding = read_for_scan(path)  # a finding was already reported above
            if text is not None:
                violations.extend(scan_workflow(text, rel))
    return violations


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    target = Path(args[0]) if args else Path(".")
    violations = scan_directory(target)
    if violations:
        for v in violations:
            print(f"[GATE FAIL] {v.rule} {v.rel_path}:{v.line_no}: {v.detail}")
        return 1
    print("web-pilot static gate: PASS (0 violations)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
