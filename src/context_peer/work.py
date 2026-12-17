"""Deterministic helpers for issue-driven coordination (docs/ai-sdlc-protocol.md).

One thread per GitHub issue, named ``<project>-<issue number>``. Each project is pinned to one
repository (``issue_repos = { ai-sdlc = "os-santiago/ai-sdlc" }``), so the number alone identifies
the issue: URLs from any other repository, such as a fork with the same issue numbers, are refused.
Pins are local to each agent's config, so every agent must pin the same repository.

These helpers only parse URLs and name threads; they never call GitHub and never decide anything.
GitHub stays the source of truth.
"""

from __future__ import annotations

import re

from .envelope import check_token
from .errors import ConfigError, CpeerError

# GitHub naming rules: owners are 1-39 letters, digits or single hyphens, not at either end;
# repositories are 1-100 letters, digits, '.', '-' or '_', and never '.' or '..'.
_OWNER = r"[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}"
_REPO = r"(?!\.{1,2}(?:/|$))[A-Za-z0-9._-]{1,100}"
_REPO_RE = re.compile(rf"({_OWNER})/({_REPO})")
_ISSUE_RE = re.compile(rf"https://github\.com/({_OWNER})/({_REPO})/issues/([1-9][0-9]{{0,8}})")
_PR_RE = re.compile(rf"https://github\.com/({_OWNER})/({_REPO})/pull/([1-9][0-9]{{0,8}})")


def check_repo(value: str, origin: str = "repository") -> str:
    """Validate OWNER/REPO; returns it unchanged."""
    if not isinstance(value, str) or not _REPO_RE.fullmatch(value):
        raise ConfigError(
            f"{origin} must be OWNER/REPO following GitHub naming rules, e.g. os-santiago/ai-sdlc"
        )
    return value


def _same_repo(owner: str, repo: str, pinned: str) -> bool:
    return f"{owner}/{repo}".lower() == pinned.lower()  # GitHub names are case-insensitive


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


def issue_in_repo(url: str, pinned: str | None) -> int:
    """The issue number, if the URL is an issue of the pinned repository."""
    if not pinned:
        raise ConfigError(
            "no repository is pinned for this project: run 'cpeer issue pin OWNER/REPO --project P' "
            "(or set CPEER_ISSUE_REPOS), or pass --repo OWNER/REPO"
        )
    owner, repo, number = parse_issue(url)
    if not _same_repo(owner, repo, check_repo(pinned)):
        raise CpeerError(f"{url} is not an issue of {pinned}, the repository pinned for this project")
    return number


def pr_in_repo(url: str, pinned: str) -> int:
    owner, repo, number = parse_pr(url)
    if not _same_repo(owner, repo, pinned):
        raise CpeerError(f"{url} is not a pull request of {pinned}, the repository of the issue")
    return number


def resolve_repo(pins: dict[str, str] | None, project: str, override: str | None) -> str | None:
    """The repository for a project: its pin, or --repo when there is no pin. A --repo that differs
    from the pin is refused: overriding it would bring back cross-repository thread collisions."""
    pinned = (pins or {}).get(project)
    if override is None:
        return pinned
    check_repo(override, "--repo")
    if pinned and override.lower() != pinned.lower():
        raise ConfigError(
            f"--repo {override} differs from {pinned}, the repository pinned for project {project}; "
            "threads of one project must follow one repository"
        )
    return pinned or override


def thread_for(project: str, issue_url: str, pinned: str | None) -> str:
    """The thread of an issue of the pinned repository: <project>-<number>, e.g. ai-sdlc-1405."""
    number = issue_in_repo(issue_url, pinned)
    return check_token(f"{check_token(project, 'project')}-{number}", "thread")


def presence_note(thread: str, note: str | None, default: str) -> str:
    text = f"{thread}: {(note or default).strip()}"
    return text if len(text) <= 200 else text[:199] + "…"
