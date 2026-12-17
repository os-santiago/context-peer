"""Deterministic regex scanner that refuses content that looks like a credential.

It is a guard rail, not a guarantee: it catches common token formats so that an
agent does not paste them into a shared channel by accident. Matched values are
never echoed back; findings report only the rule name and line number.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .errors import SecretDetectedError

RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("github-fine-grained-pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}")),
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")),
    (
        "aws-secret-access-key",
        re.compile(r"(?i)aws_secret_access_key\s*[=:]\s*['\"]?[A-Za-z0-9/+=]{40}"),
    ),
    ("private-key-block", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("nats-nkey-seed", re.compile(r"\bS[UOANCX][A-Z2-7]{56}\b")),
    ("slack-token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("kubeconfig-client-key-data", re.compile(r"client-key-data\s*:\s*\S+")),
    (
        "secret-assignment",
        re.compile(
            r"(?i)\b(?:password|passwd|pwd|token|secret|api[_-]?key|access[_-]?key)\s*=\s*['\"]?[^\s'\"]{3,}"
        ),
    ),
    (
        "secret-quoted-field",
        re.compile(
            r"(?i)['\"]?\b(?:password|passwd|token|secret|api[_-]?key)['\"]?\s*:\s*['\"][^'\"\s]{3,}['\"]"
        ),
    ),
)


@dataclass(frozen=True)
class Finding:
    rule: str
    line: int


def scan(text: str) -> list[Finding]:
    """Return one finding per (rule, line) that matches. Values are not included."""
    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    for name, pattern in RULES:
        for match in pattern.finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            if (name, line) not in seen:
                seen.add((name, line))
                findings.append(Finding(name, line))
    return sorted(findings, key=lambda f: (f.line, f.rule))


def ensure_clean(text: str, where: str = "content") -> None:
    """Raise SecretDetectedError if the text looks like it carries a credential."""
    findings = scan(text)
    if findings:
        detail = ", ".join(f"{f.rule} (line {f.line})" for f in findings)
        raise SecretDetectedError(
            f"refused: {where} looks like it contains a secret: {detail}. "
            "Secrets must never travel through context-peer; remove the value and refer to it "
            "by name or location instead."
        )
