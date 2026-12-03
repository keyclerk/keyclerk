# SPDX-License-Identifier: EUPL-1.2
"""Review R16, decision 0038 point 6: an engagement ends early by moving its end to now. The changed details wait
staged beside the ones the log vouches for, so a change the signer refuses or that waits leaves the engagement as it
is; once signed, the staged version is the engagement's. The root, the security officer, the sponsor or the person
ends it; nobody else, and never twice."""
import pytest

from keyclerk import engagements as G
from keyclerk.desk import Refusal

from test_engagement_handover import ANN, BASE, CARLA, DIRK, OWNER, STAFF, _commit, _membership  # noqa: F401
from test_engagement_handover import rig as _rig  # noqa: F401
from test_seats import W


@pytest.fixture
def rig(_rig):
    """The handover rig, its desk on the wall clock: the signer judges a change's times on its own (real) clock."""
    from datetime import datetime, timezone
    _rig[0].clock.t = datetime.now(timezone.utc).replace(microsecond=0)
    return _rig


def _put(desk, person, details, membership=True):
    doc = desk.store.load()
    e = G.make(desk.store, person, details)
    doc.setdefault("engagements", []).append(e)
    if membership:
        doc["memberships"].append(_membership(doc, e["engagement_id"]))
    _commit(desk, doc)
    return e


def _now(desk):
    return G.details(desk.store, next(x for x in desk.store.load()["engagements"]))


def test_the_root_ends_an_engagement_and_the_signer_keeps_the_new_end(rig):
    desk, signer = rig
    e = _put(desk, DIRK, STAFF)
    out = desk.propose(W(OWNER), {"action": "end_engagement", "engagement": e["engagement_id"], "reason": "left us"})
    assert out["outcome"] == "applied", out
    rec = next(x for x in desk.store.load()["engagements"] if x["engagement_id"] == e["engagement_id"])
    d = G.details(desk.store, rec)
    assert d is not None and d["end"] and G._ts(d["end"]) <= desk.clock()
    assert desk.store.aside_get("engagement_details", G.staged_key(e["engagement_id"], rec["digest"])) is None  # promoted
    kept = signer.replica.side_get("engagement_details", e["engagement_id"])
    assert G.digest(kept) == rec["digest"]                                     # the signer's copy is the ended one
    from keyclerk import lifecycle
    doc = desk.store.load()
    m = next(x for x in doc["memberships"] if x.get("engagement") == e["engagement_id"])
    assert lifecycle.effective_end(doc, desk.store, "memberships", m, desk.clock()) <= desk.clock()   # ends with it
    with pytest.raises(Refusal, match="ended already"):
        desk.propose(W(OWNER), {"action": "end_engagement", "engagement": e["engagement_id"], "reason": "again"})


def test_a_staged_end_that_is_never_signed_changes_nothing(rig):
    desk, _ = rig
    e = _put(desk, DIRK, STAFF)
    old = G.details(desk.store, e)
    G.stage(desk.store, old, {"end": "2026-01-01T00:00:00Z"})                 # staged, never proposed
    assert G.details(desk.store, e) == old                                     # the log still vouches for the old one
    with pytest.raises(ValueError, match="only moves earlier"):
        G.stage(desk.store, {**old, "end": "2026-01-01T00:00:00Z"}, {"end": None})


def test_the_sponsor_and_the_person_may_end_it_and_nobody_else(rig):
    desk, _ = rig
    ann = desk._anchor(ANN)                       # details name people by internal anchor (0028)
    _put(desk, ANN, {**STAFF, "by": ann}, membership=False)
    e = _put(desk, CARLA, {**BASE, "sponsor": ann, "by": ann}, membership=False)
    with pytest.raises(Refusal, match="only the root"):
        desk.propose(W(DIRK), {"action": "end_engagement", "engagement": e["engagement_id"], "reason": "not mine"})
    with pytest.raises(Refusal, match="reason"):
        desk.propose(W(ANN), {"action": "end_engagement", "engagement": e["engagement_id"], "reason": ""})
    out = desk.propose(W(ANN), {"action": "end_engagement", "engagement": e["engagement_id"],
                                "reason": "the contract was cut short"})
    assert out["outcome"] == "applied", out
    e2 = _put(desk, CARLA, {**BASE, "sponsor": ann, "by": ann}, membership=False)
    out = desk.propose(W(CARLA), {"action": "end_engagement", "engagement": e2["engagement_id"], "reason": "I leave"})
    assert out["outcome"] == "applied", out


def test_the_person_page_lists_engagements_and_who_may_end_them(rig):
    desk, _ = rig
    ann = desk._anchor(ANN)
    _put(desk, ANN, {**STAFF, "by": ann}, membership=False)
    e = _put(desk, CARLA, {**BASE, "sponsor": ann, "by": ann}, membership=False)
    page = desk.person(W(OWNER), CARLA)
    got = next(x for x in page["engagements"] if x["engagement"] == e["engagement_id"])
    assert got["kind"] == "contractor" and got["state"] in ("active", "recert", "not_started") and got["may_end"] is True
    assert got["sponsor"] and got["organisation"]
    assert desk.person(W(CARLA), CARLA)["engagements"][0]["may_end"] is True                # her own
    desk.propose(W(OWNER), {"action": "end_engagement", "engagement": e["engagement_id"], "reason": "contract ended"})
    got = next(x for x in desk.person(W(OWNER), CARLA)["engagements"] if x["engagement"] == e["engagement_id"])
    assert got["state"] == "ended" and got["may_end"] is False
