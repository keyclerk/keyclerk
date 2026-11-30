# SPDX-License-Identifier: EUPL-1.2
"""Decision 0035 D5, N47 to N51: a pool seat or a direct seat to one application. The honest model breaks
none and every broken variant breaks the property it should (tools/model_routes.py)."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import model_routes as m  # noqa: E402


def test_the_honest_model_breaks_nothing():
    states, found = m.Model().explore()
    assert states > 100 and not found, found


@pytest.mark.parametrize("name", sorted(m.VARIANTS))
def test_each_broken_variant_breaks_its_property(name):
    bad, must = m.VARIANTS[name]
    _, found = m.Model(bad).explore()
    assert all(n in found for n in must), (name, sorted(found))
