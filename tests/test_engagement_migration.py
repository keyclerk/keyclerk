# SPDX-License-Identifier: EUPL-1.2
"""Decision 0038 point 26 (Q3, review H6): the migration makes an engagement per person with live access, each
unconfirmed: it gives no power (no sponsoring, nothing new rests on it) until someone other than its person, the root
or a holder of a confirmed internal engagement, confirms it, one at a time. Existing records are left as they are
(operator, 2026-11-30): they keep today's rules under warn."""
import pytest

from keyclerk import engagements as G
from keyclerk.desk import Refusal

from test_seats import ANN, W, rig  # noqa: F401 - rig is the fixture

ROOT, BERT = W("idp:2b9e-owner"), W("idp:91d0-bert")


def _eid(desk, who):
    doc = desk.store.load()
    from keyclerk import delegation as D
    return next(e["engagement_id"] for e in doc["engagements"] if D.same(doc, e["person"], desk._anchor(who["anchor"])))


def test_the_plan_covers_people_with_live_access_and_changes_nothing(rig):
    desk, clock = rig
    before = desk.store.revision()
    m = desk.migration(ROOT)
    names = {r["person"] for r in m["to_make"]}
    assert {"ann", "bert"} <= names and all(r["kind"] == "employee" for r in m["to_make"] if r["person"] in ("ann", "bert"))
    ends = sorted(r["end"] for r in m["to_make"])
    assert ends[0] < ends[-1]                                                  # reviews spread over the months
    assert desk.store.revision() == before and m["unconfirmed"] == []
    with pytest.raises(PermissionError):
        desk.migration(BERT)


def test_migrated_engagements_give_no_power_until_someone_else_confirms_them(rig):
    desk, clock = rig
    with pytest.raises(Refusal, match="only the root"):
        desk.propose(ANN, {"action": "migrate_engagements"})
    r = desk.propose(ROOT, {"action": "migrate_engagements"})
    assert r["outcome"] == "applied", r
    m = desk.migration(ROOT)
    assert m["to_make"] == [] and {u["person"] for u in m["unconfirmed"]} >= {"ann", "bert"}
    doc = desk.store.load()

    def details_of(eid):
        rec = next(e for e in doc["engagements"] if e["engagement_id"] == eid)
        return G.details(desk.store, rec)
    ann, bert = desk._anchor(ANN["anchor"]), desk._anchor(BERT["anchor"])
    assert any("may sponsor" in e for e in G.sponsor_errors(doc, details_of, ann, bert, "home", None, clock()))
    out = desk.propose(ANN, {"action": "confirm_engagement", "engagement": _eid(desk, ANN)})
    assert out["outcome"] == "refused" and any("own engagement" in x for x in out["reasons"])
    out = desk.propose(BERT, {"action": "confirm_engagement", "engagement": _eid(desk, ANN)})
    assert out["outcome"] == "refused" and any("named approver" in x for x in out["reasons"])   # R19: point 26's text
    assert desk.propose(ROOT, {"action": "confirm_engagement", "engagement": _eid(desk, ANN)})["outcome"] == "applied"
    out = desk.propose(ANN, {"action": "confirm_engagement", "engagement": _eid(desk, BERT)})
    assert out["outcome"] == "refused"                       # confirmed staff, but not a named approver
    assert desk.propose(ROOT, {"action": "confirm_engagement", "engagement": _eid(desk, BERT)})["outcome"] == "applied"
    with pytest.raises(Refusal, match="confirmed already"):
        desk.propose(ROOT, {"action": "confirm_engagement", "engagement": _eid(desk, BERT)})
    doc = desk.store.load()
    assert G.sponsor_errors(doc, details_of, ann, desk._anchor("idp:44aa-dirk"), "home", None, clock()) == []
    assert all(r.get("engagement") is None for r in doc.get("memberships", []))   # old records left as they were


def test_the_signer_itself_refuses_a_confirmation_of_ones_own_engagement(rig):
    desk, clock = rig
    if not getattr(desk.store, "scoped_judging", False):
        pytest.skip("the checking signer judges the change log's changes")
    from keyclerk.signer import SignerRefused
    assert desk.propose(ROOT, {"action": "migrate_engagements"})["outcome"] == "applied"
    doc = desk.store.load()
    ann = desk._anchor(ANN["anchor"])
    doc.setdefault("engagement_confirmations", []).append(
        {"confirm_id": "EC-self", "engagement": _eid(desk, ANN), "by": ann, "at": clock().strftime("%Y-%m-%dT%H:%M:%SZ")})
    with pytest.raises(SignerRefused, match="own engagement"):
        desk.store.commit(doc, {"action": "test", "actor": None, "outcome": "applied"})


def test_nobody_suspended_confirms_or_is_confirmed():
    """Review R11, on engagements.confirm_errors directly."""
    doc = {"engagements": [{"engagement_id": "E-1", "person": "idp:91d0-bert", "digest": "x"}],
           "engagement_confirmations": [], "persons": [{"person": "bert", "kind": "tenant", "anchors": ["idp:91d0-bert"]},
                                                       {"person": "owner", "kind": "tenant", "anchors": ["idp:2b9e-owner"]}],
           "root": {"holders": [{"anchor": "idp:2b9e-owner", "from": "2026-01-01T00:00:00Z"}]},
           "suspensions": [{"suspension_id": "S-1", "anchor": "idp:91d0-bert", "at": "2026-11-01T00:00:00Z",
                            "by": "idp:2b9e-owner"}]}
    from datetime import datetime, timezone
    d = {"engagement_id": "E-1", "kind": "employee", "organisation": "home", "migrated": True,
         "start": "2026-11-01T00:00:00Z", "salt": "0" * 32, "by": "x", "approved_by": []}
    errs = G.confirm_errors(doc, [{"confirm_id": "EC-1", "engagement": "E-1", "by": "idp:2b9e-owner"}],
                            lambda eid: d, datetime(2026, 11, 28, tzinfo=timezone.utc))
    assert any("nobody suspended" in e for e in errs), errs
