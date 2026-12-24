"""Best-effort, deterministic regex scanner that refuses content that looks like a credential.

It is a guard rail, not a guarantee: it catches common token formats so that an agent does not
paste them into a shared channel by accident. Text is NFKC-normalised and stripped of zero-width
characters before scanning, so fullwidth or zero-width-split tokens are still caught. Matched
values are never echoed back; findings report only the rule name and line number.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable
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
    # A one-time onboarding invite (cpeer admin invite): its id alone is enough to catch a paste.
    # Not \b: Markdown emphasis (_cpinv1..._) puts a word character right before it.
    ("context-peer-invite", re.compile(r"(?<![A-Za-z0-9])cpinv1\.[0-9a-f]{16}\.")),
    ("slack-token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("kubeconfig-client-key-data", re.compile(r"client-key-data\s*:\s*\S+")),
    (
        "secret-assignment",
        re.compile(
            r"(?i)\b(?:password|passwd|pwd|token|secret|api[_-]?key|access[_-]?key)\s*=\s*['\"]?[^\s'\"]{3,}"
        ),
    ),
    (
        "secret-yaml-field",
        re.compile(
            r"(?im)^[ \t-]*['\"]?(?:password|passwd|pwd|token|secret|api[_-]?key|access[_-]?key|"
            r"client[_-]?secret)['\"]?[ \t]*:[ \t]*(?![<${*])[^\s'\"#]{6,}"
        ),
    ),
    (
        "authorization-header",
        re.compile(r"(?i)\bauthorization\s*:\s*(?:bearer|basic|token)\s+[A-Za-z0-9._~+/-]{8,}"),
    ),
    ("bearer-token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{20,}")),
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


_ZERO_WIDTH = re.compile("[\u00ad\u180e\u200b-\u200d\u2060-\u2064\ufeff]")


def normalize(text: str) -> str:
    return _ZERO_WIDTH.sub("", unicodedata.normalize("NFKC", text))


def scan(text: str) -> list[Finding]:
    """Return one finding per (rule, line) that matches. Values are not included."""
    text = normalize(text)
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
    ensure_clean_parts([text], where)


def ensure_clean_parts(parts: Iterable[str], where: str = "content") -> None:
    """Scan each part on its own, then every run of consecutive parts concatenated from each part
    onwards. A token split across fields is caught even when the field before it would otherwise
    glue onto the token's prefix (for example 'see' + 'ghp_...' + '...')."""
    parts = list(parts)
    findings = {f for part in parts for f in scan(part)}
    if len(parts) > 1:
        seen = {f.rule for f in findings}
        for start in range(len(parts) - 1):
            findings |= {Finding(f.rule, 0) for f in scan("".join(parts[start:])) if f.rule not in seen}
    findings = sorted(findings, key=lambda f: (f.line, f.rule))
    if findings:
        detail = ", ".join(
            f"{f.rule} (line {f.line})" if f.line else f"{f.rule} (across fields)" for f in findings
        )
        raise SecretDetectedError(
            f"refused: {where} looks like it contains a secret: {detail}. "
            "Secrets must never travel through context-peer; remove the value and refer to it "
            "by name or location instead."
        )
