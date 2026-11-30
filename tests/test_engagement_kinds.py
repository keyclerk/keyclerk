# SPDX-License-Identifier: EUPL-1.2
"""Decision 0038 point 5: engagement kinds are signed head data, read through hard floors: a kind that is not internal
always needs an end and never sponsors, whatever the head says (review M1)."""
from keyclerk import engagements as G


def _kind(**kw):
    base = {"internal": False, "sponsored": True, "may_sponsor": False, "end_required": True, "max_days": 90,
            "review_before_days": 30, "sponsor_grace_days": 14, "holds": ["leases"]}
    return {**base, **kw}


def test_without_a_head_the_example_kinds_hold_and_outsiders_are_floored():
    k = G.kinds({})
    assert set(k) == {"employee", "contractor", "partner_staff", "coordinator", "visitor"}
    assert k["employee"]["may_sponsor"] and not k["employee"]["end_required"]
    assert all(v["end_required"] and not v["may_sponsor"] for n, v in k.items() if n != "employee")


def test_the_floors_hold_whatever_the_head_says():
    doc = {"engagement_kinds": {"staff": _kind(internal=True, end_required=False, may_sponsor=True),
                                "friend": _kind(end_required=False, may_sponsor=True)}}     # an outsider made a sponsor
    assert G.kind_errors(doc) == []
    k = G.kinds(doc)
    assert k["friend"]["end_required"] and not k["friend"]["may_sponsor"]
    assert k["staff"]["may_sponsor"] and not k["staff"]["end_required"]


def test_malformed_kinds_are_named():
    errs = G.kind_errors({"engagement_kinds": {"x y": _kind(), "guest": {**_kind(), "holds": ["root_powers"]},
                                               "temp": {**_kind(), "max_days": -1}}})
    assert any("not a kind name" in e for e in errs)
    assert any("guest.holds" in e for e in errs)
    assert any("temp.max_days" in e for e in errs)
    assert any("at least one internal kind" in e for e in errs)
