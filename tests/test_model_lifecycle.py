# SPDX-License-Identifier: EUPL-1.2
"""Decision 0035: the external-user lifecycle model on every run. The rule as drafted, with the adversarial review's
organisation rules, is explored exhaustively and holds every property; each broken variant is explored until it has
broken the properties it names, starting with the fault the adoption walk found (expiry only from recertification)."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from model_lifecycle import CASES, STATE_PROPS, STEP_PROPS, Model, broke_as_intended  # noqa: E402


@pytest.mark.parametrize("name", list(CASES))
def test_the_rule_holds_and_each_broken_variant_breaks_its_property(name):
    bad, must_break = CASES[name]
    assert bad is None or must_break, "a broken variant names what it breaks, or it would be explored in full and prove nothing"
    states, found = Model(bad).explore(until=must_break)
    assert bad is not None or states > 1000          # the rule itself: every reachable state, never stopped early
    assert broke_as_intended(bad, must_break, found), sorted(found)


def test_every_property_is_broken_by_at_least_one_variant():
    named = {p for bad, must in CASES.values() if bad for p in must}
    assert set(STATE_PROPS) | set(STEP_PROPS) <= named, sorted(set(STATE_PROPS) | set(STEP_PROPS) - named)
