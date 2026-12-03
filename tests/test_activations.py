# SPDX-License-Identifier: EUPL-1.2
"""Decision 0038 slice 1b: an invitation (an engagement with accept_by) gives no access until its own person accepts
it, once, before accept_by, with a second factor at sign-in, while the engagement still holds (N19, N20, N22); the
engagement's state is derived from the records and the clock, never stored (section 4, N24's precedence)."""
from datetime import timedelta

import pytest

from keyclerk import delegation as D
from keyclerk import engagements as G
from keyclerk import lifecycle as L
from keyclerk.desk import Refusal

from test_end_engagement import _put, rig  # noqa: F401  (rig is a fixture)
from test_engagement_handover import rig as _rig  # noqa: F401  (the fixture rig wraps)
from test_engagement_handover import ANN, BASE, CARLA, DIRK, OWNER, STAFF, day  # noqa: F401

MFA = {"anchor": CARLA, "roles": [], "amr": ["pwd", "otp", "mfa"], "acr": "1"}
INVITE = {**BASE, "accept_by": day(7), "end": day(200)}   # outside its 90-day review


def _invite(desk, details=INVITE):
    ann = desk._anchor(ANN)                       # the sponsor holds an employee engagement first (point 20)
    if not any(D.same(desk.store.load(), x["person"], ann) for x in desk.store.load().get("engagements", [])):
        _put(desk, ANN, {**STAFF, "by": ann}, membership=False)
    e = _put(desk, CARLA, {**details, "sponsor": ann, "by": ann}, membership=False)
    # a record resting on the invitation (an external's lease, say): judged, not signed, so the bound alone is seen
    m = {"lease_id": "L-invited", "start": day(0), "end": day(20), "engagement": e["engagement_id"]}
    doc = desk.store.load()
    assert L.n60_errors(doc, desk.store, {"leases": [m]}, desk.clock()) == []   # N60 is not held by the invitation
    return e, m


def _state(desk, e):
    return L.derive(desk.store.load(), desk.store, e["engagement_id"], desk.clock())


def test_an_invitation_gives_no_access_until_its_person_accepts_it(rig):          # noqa: F811
    desk, _ = rig
    e, m = _invite(desk)
    st = _state(desk, e)
    assert st["state"] == "invited" and not st["access"]
    doc = desk.store.load()
    assert L.effective_end(doc, desk.store, "leases", m, desk.clock()) <= desk.clock()
    out = desk.propose(MFA, {"action": "accept_invitation", "engagement": e["engagement_id"]})
    assert out["outcome"] == "applied", out
    st = _state(desk, e)
    assert st["state"] == "active" and st["access"]
    doc = desk.store.load()
    acc = next(a for a in doc["activations"] if a["engagement"] == e["engagement_id"])
    assert "mfa" in acc["amr"] and acc["anchor"] == desk._anchor(CARLA)                    # the sign-in is on record (N19)
    assert L.effective_end(doc, desk.store, "leases", m, desk.clock()) > desk.clock()
    with pytest.raises(Refusal, match="accepted already"):
        desk.propose(MFA, {"action": "accept_invitation", "engagement": e["engagement_id"]})


def test_an_invitation_is_accepted_with_a_second_factor(rig):                       # noqa: F811
    desk, _ = rig
    e, _ = _invite(desk)
    out = desk.propose({**MFA, "amr": ["pwd"], "acr": "1"}, {"action": "accept_invitation",
                                                              "engagement": e["engagement_id"]})
    assert out["outcome"] == "refused" and any("second factor" in r for r in out["reasons"]), out
    assert _state(desk, e)["state"] == "invited"


def test_only_the_invited_person_accepts(rig):                                      # noqa: F811
    desk, _ = rig
    e, _ = _invite(desk)
    for who in ({**MFA, "anchor": DIRK}, {**MFA, "anchor": OWNER}):
        with pytest.raises(Refusal, match="of your own"):
            desk.propose(who, {"action": "accept_invitation", "engagement": e["engagement_id"]})


def test_an_engagement_without_an_invitation_needs_no_acceptance(rig):              # noqa: F811
    desk, _ = rig
    e = _put(desk, DIRK, STAFF)
    assert _state(desk, e)["state"] == "active"
    with pytest.raises(Refusal, match="not an invitation"):
        desk.propose({**MFA, "anchor": DIRK}, {"action": "accept_invitation", "engagement": e["engagement_id"]})


def test_an_invitation_past_its_deadline_has_expired_and_is_not_accepted(rig):     # noqa: F811
    desk, _ = rig
    e, _ = _invite(desk)
    desk.clock.t = desk.clock.t + timedelta(days=8)
    st = _state(desk, e)
    assert st["state"] == "expired" and "not accepted by" in st["reasons"][0][1]
    acts = [{"activation_id": "AC-1", "engagement": e["engagement_id"], "anchor": CARLA,
             "at": desk.clock().strftime("%Y-%m-%dT%H:%M:%SZ"), "amr": ["mfa"]}]
    doc = desk.store.load()
    errs = G.activation_errors({**doc, "activations": acts}, acts, lambda eid: G.details(desk.store, e), desk.store,
                               desk.clock())
    assert any("(N22)" in x for x in errs), errs


def test_a_suspended_person_does_not_accept_and_suspension_wins_the_state(rig):    # noqa: F811
    desk, _ = rig
    e, _ = _invite(desk)
    desk.propose({**MFA}, {"action": "accept_invitation", "engagement": e["engagement_id"]})
    doc = desk.store.load()
    person = next(x["person"] for x in doc["engagements"] if x["engagement_id"] == e["engagement_id"])
    sus = {"suspension_id": "S-1", "anchor": person, "at": (desk.clock() - timedelta(minutes=1)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"), "by": OWNER}
    doc2 = {**doc, "suspensions": [*doc.get("suspensions", []), sus]}
    st = L.derive(doc2, desk.store, e["engagement_id"], desk.clock())
    assert st["state"] == "suspended" and not st["access"]
    assert {r[0] for r in st["reasons"]} == {"suspended"}                    # active is not listed beside a deny
    acts = [{"activation_id": "AC-2", "engagement": e["engagement_id"], "anchor": CARLA,
             "at": desk.clock().strftime("%Y-%m-%dT%H:%M:%SZ"), "amr": ["mfa"]}]
    errs = G.activation_errors({**doc2, "activations": acts}, acts, lambda eid: G.details(desk.store, e), desk.store,
                               desk.clock())
    assert any("suspended" in x for x in errs), errs


def test_the_state_follows_n24_precedence_and_recert_comes_before_the_end(rig):   # noqa: F811
    desk, _ = rig
    e, _ = _invite(desk, {**INVITE, "end": day(30)})
    desk.propose(MFA, {"action": "accept_invitation", "engagement": e["engagement_id"]})
    assert _state(desk, e)["state"] == "recert"                  # a contractor's review opens 90 days before the end
    desk.clock.t = desk.clock.t + timedelta(days=31)
    st = _state(desk, e)
    assert st["state"] == "expired" and not st["access"]
    assert L.PRECEDENCE.index("offboarded") < L.PRECEDENCE.index("suspended") < L.PRECEDENCE.index("expired") \
        < L.PRECEDENCE.index("recert") < L.PRECEDENCE.index("active")


def test_a_strong_sign_in_is_an_amr_second_factor_or_the_passkey_acr():
    assert G.strong_sign_in(["pwd", "otp"], None) and G.strong_sign_in(["hwk"], None)
    assert not G.strong_sign_in(["pwd"], "1") and not G.strong_sign_in(None, None)
    assert G.strong_sign_in(["pwd"], "passkey", "passkey") and not G.strong_sign_in(["pwd"], "1", "passkey")


def test_the_person_page_shows_the_invitation_and_only_its_person_may_accept(rig):  # noqa: F811
    desk, _ = rig
    e, _ = _invite(desk)
    doc, now = desk.store.load(), desk.clock()
    carla = desk._anchor(CARLA)
    mine = next(x for x in desk._engagements_of(doc, carla, carla, now) if x["engagement"] == e["engagement_id"])
    assert mine["state"] == "invited" and mine["may_accept"] and mine["accept_by"]
    other = next(x for x in desk._engagements_of(doc, carla, desk._anchor(OWNER), now)
                 if x["engagement"] == e["engagement_id"])
    assert not other["may_accept"]
