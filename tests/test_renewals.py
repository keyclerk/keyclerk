# SPDX-License-Identifier: EUPL-1.2
"""Decision 0043: the sponsor renews an engagement; once half the review window passed without them, their deputy
(named before the window opened) renews once and briefly; never the person; never past the kind's cap."""
from datetime import timedelta

import pytest

from keyclerk import engagements as G
from keyclerk import lifecycle as L
from keyclerk.desk import Refusal

from test_invitations import ANN, DIRK, HUGO, OWNER, W, _invited, desk  # noqa: F401  (desk is a fixture)

STRONG = {"amr": ["pwd", "otp"]}


def S(a):
    return {**W(a), **STRONG}


@pytest.fixture
def world(desk, monkeypatch):  # noqa: F811
    from keyclerk import clock
    monkeypatch.setattr(clock, "now", lambda: desk.clock())       # the signer judges on the desk's clock here
    doc = desk.store.load()                                       # ANN may sponsor: an employee engagement
    ann = desk._anchor(ANN)
    e = G.make(desk.store, ann, {"kind": "employee", "organisation": "home", "start": _iso(desk.clock() - timedelta(
        days=1)), "by": ann, "approved_by": []})
    doc["engagements"].append(e)
    desk.store.commit(doc, {"change_id": "C-seed-ann", "action": "seed", "actor": desk._anchor(OWNER),
                            "outcome": "applied"})
    iid, token, code = _invited(desk)
    out = desk.propose(HUGO, {"action": "redeem_invitation", "invitation": iid, "token": token, "code": code})
    assert out["outcome"] == "applied", out
    eid = desk.store.load()["invitations"][-1]["engagement"]
    return desk, eid


def _iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def _end(desk, eid):
    rec = next(e for e in desk.store.load()["engagements"] if e["engagement_id"] == eid)
    return G._ts(G.details(desk.store, rec)["end"])


def _renew(desk, who, eid, end):
    return desk.propose(who, {"action": "renew_engagement", "engagement": eid, "end": _iso(end)})


def test_the_sponsor_renews_and_nobody_renews_their_own(world):
    desk, eid = world
    old = _end(desk, eid)
    with pytest.raises(Refusal, match="only the sponsor renews it now"):
        _renew(desk, {**HUGO}, eid, old + timedelta(days=30))
    with pytest.raises(Refusal, match="only the sponsor renews it now"):
        _renew(desk, S(ANN), eid, old + timedelta(days=30))
    out = _renew(desk, S(DIRK), eid, old + timedelta(days=30))
    assert out["outcome"] == "applied", out
    assert _end(desk, eid) == old + timedelta(days=30)
    r = desk.store.load()["engagement_renewals"][-1]
    assert r["as"] == "sponsor" and G._ts(r["from"]) == old
    assert L.derive(desk.store.load(), desk.store, eid, desk.clock())["access"]


def test_a_renewal_needs_a_second_factor_and_stays_within_the_kinds_cap(world):
    desk, eid = world
    old = _end(desk, eid)
    out = _renew(desk, W(DIRK), eid, old + timedelta(days=30))                  # no second factor at the sign-in
    assert out["outcome"] == "refused" and any("second factor" in r for r in out["reasons"]), out
    out = _renew(desk, S(DIRK), eid, desk.clock() + timedelta(days=400))      # past start + 366 days
    assert out["outcome"] == "refused" and any("shortest cap" in r for r in out["reasons"]), out


def test_a_silent_sponsor_escalates_once_to_the_deputy_named_before_the_window(world):
    desk, eid = world
    out = desk.propose(S(DIRK), {"action": "name_sponsor_deputy", "deputy": ANN, "end": _iso(desk.clock()
                                                                                              + timedelta(days=200))})
    assert out["outcome"] == "applied", out
    end = _end(desk, eid)                                                       # 90 days on; window 90, half 45
    desk.clock.t = end - timedelta(days=50)
    with pytest.raises(Refusal, match="half the review window"):
        _renew(desk, S(ANN), eid, end + timedelta(days=30))
    desk.clock.t = end - timedelta(days=40)                                     # past the escalation point
    out = _renew(desk, S(ANN), eid, end + timedelta(days=120))                 # longer than the window: refused
    assert out["outcome"] == "refused" and any("escalated renewal" in r for r in out["reasons"]), out
    out = _renew(desk, S(ANN), eid, end + timedelta(days=60))
    assert out["outcome"] == "applied", out
    assert desk.store.load()["engagement_renewals"][-1]["as"] == "deputy"
    end2 = _end(desk, eid)
    desk.clock.t = end2 - timedelta(days=10)
    with pytest.raises(Refusal, match="once"):                                 # the next one is the sponsor's
        _renew(desk, S(ANN), eid, end2 + timedelta(days=20))
    out = _renew(desk, S(DIRK), eid, end2 + timedelta(days=20))
    assert out["outcome"] == "applied", out


def test_a_deputy_is_named_by_the_sponsor_with_an_end_and_may_sponsor(world):
    desk, _ = world
    with pytest.raises(Refusal, match="end"):
        desk.propose(S(DIRK), {"action": "name_sponsor_deputy", "deputy": ANN})
    with pytest.raises(Refusal):                                               # HUGO is an external: may not sponsor
        desk.propose(S(DIRK), {"action": "name_sponsor_deputy", "deputy": HUGO["anchor"],
                               "end": _iso(desk.clock() + timedelta(days=30))})
    with pytest.raises(Refusal, match="another person"):
        desk.propose(S(DIRK), {"action": "name_sponsor_deputy", "deputy": DIRK,
                               "end": _iso(desk.clock() + timedelta(days=30))})


def test_a_refused_renewal_leaves_the_details_the_log_vouches_for(world):
    desk, eid = world
    old = _end(desk, eid)
    out = _renew(desk, W(DIRK), eid, old + timedelta(days=30))                  # refused: no second factor
    assert out["outcome"] == "refused"
    assert _end(desk, eid) == old                                              # the staged copy never took over


def test_my_reviews_shows_deputies_both_ways_and_the_renewals_due(world):
    import jsonschema
    from keyclerk import api
    desk, eid = world
    schema = {"$ref": "#/components/schemas/MyReviews", "components": api.contract()["components"]}
    mine = desk.my_reviews(S(DIRK))
    assert mine["may_name"] and any(c["anchor"] == desk._anchor(ANN) for c in mine["candidates"]), mine
    assert not any(c["anchor"] == desk._anchor(DIRK) for c in mine["candidates"])
    desk.propose(S(DIRK), {"action": "name_sponsor_deputy", "deputy": ANN, "end": _iso(desk.clock() + timedelta(days=200))})
    mine = desk.my_reviews(S(DIRK))
    assert [x["deputy_name"] for x in mine["deputies"]]                              # a 90-day window: due at once
    theirs = desk.my_reviews(S(ANN))
    assert len(theirs["deputy_for"]) == 1 and not theirs["may_name"]                 # one level: a deputy names none
    end = _end(desk, eid)
    desk.clock.t = end - timedelta(days=50)                                          # in the window, before escalation
    assert [r["as"] for r in desk.my_reviews(S(DIRK))["due"]] == ["sponsor"]
    assert desk.my_reviews(S(ANN))["due"] == []
    desk.clock.t = end - timedelta(days=40)                                          # past the escalation point
    due = desk.my_reviews(S(ANN))["due"]
    assert [r["as"] for r in due] == ["deputy"] and due[0]["renew_until"], due
    for who in (DIRK, ANN):
        jsonschema.validate(desk.my_reviews(S(who)), schema)
