"""Deterministic helpers for issue-driven coordination (docs/ai-sdlc-protocol.md).

One thread per GitHub issue, named ``<project>-<issue number>``. These helpers only parse URLs and
name threads; they never call GitHub and never decide anything. GitHub stays the source of truth.
"""

from __future__ import annotations

import re

from .envelope import check_token
from .errors import CpeerError

_ISSUE_RE = re.compile(
    r"https://github\.com/([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100})/issues/([1-9][0-9]{0,8})"
)
_PR_RE = re.compile(
    r"https://github\.com/([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100})/pull/([1-9][0-9]{0,8})"
)


def parse_issue(url: str) -> tuple[str, str, int]:
    """(owner, repo, number) of a GitHub issue URL, exactly https://github.com/OWNER/REPO/issues/N."""
    m = _ISSUE_RE.fullmatch(url.strip())
    if not m:
        raise CpeerError(f"not a GitHub issue URL (https://github.com/OWNER/REPO/issues/N): {url!r}")
    return m.group(1), m.group(2), int(m.group(3))


def parse_pr(url: str) -> tuple[str, str, int]:
    m = _PR_RE.fullmatch(url.strip())
    if not m:
        raise CpeerError(f"not a GitHub pull request URL (https://github.com/OWNER/REPO/pull/N): {url!r}")
    return m.group(1), m.group(2), int(m.group(3))


def thread_for(project: str, issue_url: str) -> str:
    """The thread of an issue: <project>-<number>, for example ai-sdlc-1405."""
    _, _, number = parse_issue(issue_url)
    return check_token(f"{check_token(project, 'project')}-{number}", "thread")


def presence_note(thread: str, note: str | None, default: str) -> str:
    text = f"{thread}: {(note or default).strip()}"
    return text if len(text) <= 200 else text[:199] + "…"
