"""Static repository gate enforcing R1, R2, R4, and R9 on public repo content."""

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
}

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
      |\bcurl\b[^\n]*-X\s+DELETE\b
    )
    """
)
_FORBIDDEN_ARTIFACT_RE = re.compile(r"(?:jf" + r"rog|arti" + r"factory)", re.IGNORECASE)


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


def scan_file(path: Path, rel_path: str) -> list[GateViolation]:
    """Scan a single text file for R1/R2/R4/R9 violations."""
    violations: list[GateViolation] = []
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return violations

    is_yaml_or_flow = path.suffix.lower() in {".yaml", ".yml"}
    for idx, line in enumerate(text.splitlines(), start=1):
        # Allow gate's own regex definitions and explicit test-fixture markers.
        if "gate:allow-rule-def" in line:
            continue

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


def scan_directory(root: Path) -> list[GateViolation]:
    """Recursively scan a repository directory for R1/R2/R4/R9 gate violations."""
    root = root.resolve()
    violations: list[GateViolation] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() not in SCAN_EXTS:
            continue
        rel = path.relative_to(root).as_posix()
        # Exclude this gate implementation itself from self-matching its own patterns.
        if rel == "src/web_pilot/gate.py":
            continue
        violations.extend(scan_file(path, rel))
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
