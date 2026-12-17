"""Control-character policy for untrusted text.

Input side: reject control characters, ANSI escapes and bidirectional overrides in fields that end
up on a terminal or in a model's context. Output side: neutralise them again (defence in depth),
so content written by an older client or injected some other way still renders inert.
"""

from __future__ import annotations

import re
from typing import Any

from .errors import ValidationError

# Bidirectional embedding/override/isolate controls and marks ("Trojan Source"), plus line/paragraph
# separators that terminals or models may treat as line breaks.
_BIDI = "\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069"
_SEPARATORS = "\u2028\u2029"

# Multi-line text may contain \t and \n only; single-line text no control characters at all.
UNSAFE_MULTILINE = re.compile(f"[\x00-\x08\x0b-\x1f\x7f-\x9f{_BIDI}{_SEPARATORS}]")
UNSAFE_LINE = re.compile(f"[\x00-\x1f\x7f-\x9f{_BIDI}{_SEPARATORS}]")


def check(text: str, what: str, *, multiline: bool) -> str:
    pattern = UNSAFE_MULTILINE if multiline else UNSAFE_LINE
    match = pattern.search(text)
    if match:
        raise ValidationError(
            f"{what} contains a control or bidirectional character (U+{ord(match.group()):04X}); "
            "remove it" + ("" if multiline else " (single line only)")
        )
    return text


def _escape(match: re.Match[str]) -> str:
    code = ord(match.group())
    return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}"


def neutralize(text: str, *, multiline: bool = True) -> str:
    """Replace unsafe characters with visible escapes such as ``\\x1b``. ``\\r\\n`` becomes ``\\n``."""
    if multiline:
        text = text.replace("\r\n", "\n")
    return (UNSAFE_MULTILINE if multiline else UNSAFE_LINE).sub(_escape, text)


def neutralize_obj(obj: Any) -> Any:
    """Neutralise every string inside a JSON-like structure (for MCP tool output)."""
    if isinstance(obj, str):
        return neutralize(obj)
    if isinstance(obj, list | tuple):  # tuples too: ctx_get and handoff_latest return them
        return [neutralize_obj(v) for v in obj]
    if isinstance(obj, dict):
        return {k: neutralize_obj(v) for k, v in obj.items()}
    return obj
