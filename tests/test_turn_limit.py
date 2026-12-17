import pytest

from context_peer.client import check_turn_limit
from context_peer.config import DEFAULT_MAX_THREAD_MESSAGES
from context_peer.errors import TurnLimitError


def test_default_limit_is_40():
    assert DEFAULT_MAX_THREAD_MESSAGES == 40


def test_below_limit_is_allowed():
    check_turn_limit(0, 40, "t")
    check_turn_limit(39, 40, "t")


@pytest.mark.parametrize("count", [40, 41, 100])
def test_at_or_above_limit_is_refused(count):
    with pytest.raises(TurnLimitError, match="limit 40"):
        check_turn_limit(count, 40, "t")
