"""Handoff Markdown template and validation."""

from __future__ import annotations

import re

from . import textsafe
from .errors import ValidationError

SECTIONS = (
    "Objetivo",
    "Estado confirmado",
    "Cambios realizados",
    "Evidencia",
    "Decisiones",
    "Riesgos o dudas",
    "Siguiente acción",
    "No hacer",
)

MAX_BYTES = 64 * 1024

TEMPLATE = "# Handoff\n\n" + "".join(f"## {s}\n\n-\n\n" for s in SECTIONS)

_HEADING_RE = re.compile(r"^##[ \t]+(.+?)[ \t]*#*[ \t]*$", re.MULTILINE)


def missing_sections(markdown: str) -> list[str]:
    headings = {h.strip() for h in _HEADING_RE.findall(markdown)}
    return [s for s in SECTIONS if s not in headings]


def validate(markdown: str) -> str:
    """Validate a handoff and return it with CRLF line endings normalised to LF."""
    markdown = markdown.replace("\r\n", "\n")
    if not markdown.strip():
        raise ValidationError("handoff is empty")
    if len(markdown.encode("utf-8")) > MAX_BYTES:
        raise ValidationError(f"handoff is larger than {MAX_BYTES} bytes")
    textsafe.check(markdown, "handoff", multiline=True)
    missing = missing_sections(markdown)
    if missing:
        raise ValidationError(
            "handoff is missing required sections: " + ", ".join(f"'## {s}'" for s in missing)
        )
    return markdown
