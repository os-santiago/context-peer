import pytest

from context_peer import handoff
from context_peer.errors import ValidationError


def test_template_is_valid():
    assert handoff.validate(handoff.TEMPLATE)
    assert handoff.missing_sections(handoff.TEMPLATE) == []


def test_template_contains_sections_in_order():
    positions = [handoff.TEMPLATE.index(f"## {s}\n") for s in handoff.SECTIONS]
    assert positions == sorted(positions)


def test_missing_sections_are_listed():
    text = "## Objetivo\nx\n## Evidencia\ny\n"
    missing = handoff.missing_sections(text)
    assert "Objetivo" not in missing and "Evidencia" not in missing
    assert "No hacer" in missing
    with pytest.raises(ValidationError, match="'## No hacer'"):
        handoff.validate(text)


def test_heading_level_matters():
    text = handoff.TEMPLATE.replace("## No hacer", "### No hacer")
    assert handoff.missing_sections(text) == ["No hacer"]


def test_trailing_spaces_and_closing_hashes_are_tolerated():
    text = handoff.TEMPLATE.replace("## Evidencia\n", "## Evidencia ##  \n")
    assert handoff.missing_sections(text) == []


def test_inline_mention_is_not_a_section():
    text = handoff.TEMPLATE.replace("## Decisiones\n", "Decisiones: none\n")
    assert handoff.missing_sections(text) == ["Decisiones"]


def test_empty_and_oversized_rejected():
    with pytest.raises(ValidationError, match="empty"):
        handoff.validate("  \n")
    with pytest.raises(ValidationError, match="larger"):
        handoff.validate(handoff.TEMPLATE + "x" * handoff.MAX_BYTES)


def test_control_characters_rejected_and_crlf_normalized():
    with pytest.raises(ValidationError, match="control"):
        handoff.validate(handoff.TEMPLATE + "\x1b[2K")
    crlf = handoff.TEMPLATE.replace("\n", "\r\n")
    assert handoff.validate(crlf) == handoff.TEMPLATE
