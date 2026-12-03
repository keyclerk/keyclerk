# SPDX-License-Identifier: EUPL-1.2
"""Decision 0038 point 4, slice 1a step 3, with the review's fixes (R1 to R5, R11, R15): the desk hands an
engagement's details to the checking signer with the change; the signer checks them against the digest the log
carries, keeps them in its own side table, and judges on them the records that rest on the engagement and the
engagement itself. Times are relative to now: the signer judges at its own clock."""
import copy
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from keyclerk import engagements as G
from keyclerk.desk import Desk
from keyclerk.signer import Signer, SignerRefused

from test_seats import Clock, _seed

ORG = "https://login.partnerworks.example/realms/staff"
ANN, CARLA, DIRK, OWNER = "idp:7c1f-ann", "ext:3a71-carla", "idp:44aa-dirk", "idp:2b9e-owner"


def day(n: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=n)).strftime("%Y-%m-%dT00:00:00Z")


STAFF = {"kind": "employee", "organisation": "home", "start": day(-1), "by": ANN, "approved_by": []}
BASE = {"kind": "contractor", "organisation": ORG, "start": day(0), "end": day(90), "sponsor": ANN, "by": ANN,
        "approved_by": []}


@pytest.fixture
def rig(tmp_path):
    from keyclerk.store.log_desk import LogStore
    signer = Signer(Ed25519PrivateKey.generate(), tmp_path / "signer")
    d = Desk(LogStore(tmp_path / "store", signer, _seed(tmp_path)), clock=Clock())
    yield d, signer
    d.store.close()
    signer.close()


def _membership(doc, eid, start=None, end=None, mid="M-handover1"):
    m = copy.deepcopy(next(x for x in doc["memberships"] if x.get("group") == "office-staff"))
    m.update(membership_id=mid, member={"anchor": DIRK}, start=start or day(2), end=end or day(60), engagement=eid)
    for k in ("reason", "reason_code", "reason_digest"):
        m.pop(k, None)
    return m


def _commit(desk, doc, actor=OWNER):
    """Straight to the store: the desk's own judgement is skipped, so any refusal is the signer's."""
    return desk.store.commit(doc, {"action": "test", "actor": desk._anchor(actor) if actor else None,
                                   "outcome": "applied"})


def test_the_signer_keeps_the_details_it_checked_and_judges_on_them(rig):
    desk, signer = rig
    doc = desk.store.load()
    e = G.make(desk.store, DIRK, STAFF)
    doc.setdefault("engagements", []).append(e)
    doc["memberships"].append(_membership(doc, e["engagement_id"]))
    _commit(desk, doc)
    kept = signer.replica.side_get("engagement_details", e["engagement_id"])
    assert kept is not None and G.digest(kept) == e["digest"]                    # the signer's own copy, vouched


def test_details_that_do_not_match_the_digest_are_refused(rig):
    old = {**BASE, "engagement_id": "E-1", "salt": "0" * 32}
    forged = {**old, "end": day(4000)}
    errs, _ = G.handover_errors([{"op": "put", "kind": "engagements", "key": "E-1", "record": {"digest": G.digest(old)}}],
                                [forged], lambda eid: None)
    assert any("digest vouches" in e for e in errs)
    desk, _ = rig                                 # end to end: details altered beside the desk never reach the signer
    doc = desk.store.load()
    e = G.make(desk.store, DIRK, STAFF)
    key = G.staged_key(e["engagement_id"], e["digest"])           # where it waits until the log vouches (R18)
    desk.store.aside_put("engagement_details", key, {**desk.store.aside_get("engagement_details", key), "end": day(4000)})
    doc.setdefault("engagements", []).append(e)
    with pytest.raises(SignerRefused, match="with its details"):
        _commit(desk, doc)


def test_an_engagement_without_its_details_is_refused():
    errs, _ = G.handover_errors([{"op": "put", "kind": "engagements", "key": "E-1", "record": {"digest": "a" * 64}}],
                                [], lambda eid: None)
    assert errs and "with its details" in errs[0]


def test_a_changed_engagement_only_shortens_its_end_and_nothing_else_moves():
    """Point 6 and review R1: the end only earlier; migrated, sponsor, by and approved_by never change."""
    old = {**BASE, "engagement_id": "E-1", "salt": "0" * 32, "migrated": True}

    def errs_for(new):
        return G.handover_errors([{"op": "put", "kind": "engagements", "key": "E-1", "record": {"digest": G.digest(new)}}],
                                 [new], lambda eid: old)
    assert any("only moves earlier" in e for e in errs_for({**old, "end": day(400)})[0])
    assert any("migrated never changes" in e for e in errs_for({k: v for k, v in old.items() if k != "migrated"})[0])
    assert any("sponsor never changes" in e for e in errs_for({**old, "sponsor": "kc:someone-else"})[0])
    errs, side = errs_for({**old, "end": day(30)})
    assert errs == [] and side[0][0] == "engagement_details"


def test_a_record_its_engagement_may_not_hold_or_that_starts_outside_it_is_refused(rig):
    desk, _ = rig
    doc = desk.store.load()
    v = G.make(desk.store, DIRK, {**STAFF, "kind": "visitor", "organisation": "individual", "sponsor": desk._anchor(ANN),
                                  "end": day(10)})                                     # holds leases only
    doc.setdefault("engagements", []).append(v)
    doc["memberships"].append(_membership(doc, v["engagement_id"], end=day(5)))
    with pytest.raises(SignerRefused, match="does not hold memberships"):
        _commit(desk, doc)
    doc = desk.store.load()
    e = G.make(desk.store, DIRK, STAFF)
    doc.setdefault("engagements", []).append(e)
    doc["memberships"].append(_membership(doc, e["engagement_id"], start=day(-30), mid="M-handover2"))
    with pytest.raises(SignerRefused, match="starts outside its engagement"):
        _commit(desk, doc)


def test_the_signer_itself_refuses_access_past_its_engagement_n60(rig):
    """Point 14: the signer recomputes the end before it signs, for a record added and (R4) for one rewritten."""
    desk, _ = rig
    doc = desk.store.load()
    e = G.make(desk.store, DIRK, {**STAFF, "end": day(30)})
    doc.setdefault("engagements", []).append(e)
    doc["memberships"].append(_membership(doc, e["engagement_id"], end=day(60), mid="M-handover3"))
    with pytest.raises(SignerRefused, match=r"\(N60\)"):
        _commit(desk, doc)
    assert G.details(desk.store, e) is None                     # R18: a refused change leaves no details behind
    doc["engagements"][-1] = e = G.make(desk.store, DIRK, {**STAFF, "end": day(30)})
    doc["memberships"][-1]["engagement"] = e["engagement_id"]
    doc["memberships"][-1]["end"] = day(20)
    _commit(desk, doc)
    doc = desk.store.load()
    m = next(x for x in doc["memberships"] if x["membership_id"] == "M-handover3")
    m["end"] = day(60)                                                    # R4: the same record, lengthened
    with pytest.raises(SignerRefused, match=r"\(N60\)"):
        _commit(desk, doc)


def test_the_signer_itself_refuses_raising_a_suspended_persons_access_n61(rig):
    desk, _ = rig
    doc = desk.store.load()
    doc.setdefault("suspensions", []).append({"suspension_id": "S-handover", "anchor": DIRK, "at": day(-3),
                                              "by": OWNER})
    _commit(desk, doc)
    doc = desk.store.load()
    m = _membership(doc, None, start=day(-2), mid="M-handover4")       # in force at the signer's moment
    m.pop("engagement")
    doc["memberships"].append(m)
    with pytest.raises(SignerRefused, match=r"\(N61\)"):
        _commit(desk, doc)


def test_only_the_root_makes_an_engagement_and_not_backdated(rig):
    """Review R2 and R5, until point 19's proposal flow exists."""
    desk, _ = rig
    doc = desk.store.load()
    doc.setdefault("engagements", []).append(G.make(desk.store, DIRK, STAFF))
    with pytest.raises(SignerRefused, match="only the root makes an engagement"):
        _commit(desk, doc, actor=ANN)
    doc = desk.store.load()
    doc.setdefault("engagements", []).append(G.make(desk.store, DIRK, {**STAFF, "start": day(-30)}))
    with pytest.raises(SignerRefused, match="starts more than 7 days"):
        _commit(desk, doc)


def test_a_sponsor_holds_an_active_engagement_that_may_sponsor(rig):
    """Point 20, judged by the signer at signing (R5): ann sponsors carla's contractor engagement only once ann holds
    an employee engagement; nobody sponsors themself; the organisation fits the kind (R15)."""
    desk, _ = rig
    ann = desk._anchor(ANN)                       # details name people as the log does: by internal anchor (0028)
    base = {**BASE, "sponsor": ann, "by": ann}
    doc = desk.store.load()
    doc.setdefault("engagements", []).append(G.make(desk.store, CARLA, base))   # ann holds nothing yet
    with pytest.raises(SignerRefused, match="may sponsor"):
        _commit(desk, doc)
    doc = desk.store.load()
    doc.setdefault("engagements", []).append(G.make(desk.store, ANN, {**STAFF, "by": ann}))
    _commit(desk, doc)
    doc = desk.store.load()
    doc["engagements"].append(G.make(desk.store, CARLA, base))
    _commit(desk, doc)
    doc = desk.store.load()
    doc["engagements"].append(G.make(desk.store, ANN, {**base, "organisation": "individual"}))
    with pytest.raises(SignerRefused, match="does not sponsor themself"):
        _commit(desk, doc)
    doc = desk.store.load()
    doc["engagements"].append(G.make(desk.store, CARLA, {**base, "organisation": "somewhere-else"}))
    with pytest.raises(SignerRefused, match="connected organisation's issuer or individual"):
        _commit(desk, doc)


def test_the_kinds_are_fixed_once_an_engagement_exists(rig):
    """Review R3: a widened flag would apply to every engagement of that kind at once."""
    desk, _ = rig
    doc = desk.store.load()
    doc.setdefault("engagements", []).append(G.make(desk.store, DIRK, STAFF))
    _commit(desk, doc)
    doc = desk.store.load()
    kinds = copy.deepcopy(G.DEFAULT_KINDS)
    kinds["visitor"].update(internal=True, may_sponsor=True)
    doc["engagement_kinds"] = kinds
    with pytest.raises(SignerRefused, match="engagement_kinds change only before"):
        _commit(desk, doc)


def test_a_new_engagement_respects_its_kinds_cap():
    doc = {"engagements": [{"engagement_id": "E-1", "person": CARLA, "digest": "x"}]}
    d = {**BASE, "kind": "visitor", "end": day(120), "engagement_id": "E-1", "salt": "0" * 32}
    errs = G.new_engagement_errors(doc, ["E-1"], lambda eid: d, None)
    assert any("at most 31 days" in e for e in errs)


def test_a_record_names_an_engagement_made_in_an_earlier_change(rig):
    """Review R12: the scoped check's working records carry the engagements, so N59 finds one made before."""
    desk, _ = rig
    doc = desk.store.load()
    e = G.make(desk.store, DIRK, STAFF)
    doc.setdefault("engagements", []).append(e)
    _commit(desk, doc)
    doc = desk.store.load()
    doc["memberships"].append(_membership(doc, e["engagement_id"], mid="M-handover5"))
    _commit(desk, doc)
    assert any(m.get("engagement") == e["engagement_id"] for m in desk.store.load()["memberships"])


def test_n61_counts_anchors_a_change_adds_and_suspended_anchors_without_a_person():
    """Review R9 and R10, on keyclerk.lifecycle.n61_errors directly."""
    from keyclerk import config, lifecycle
    import yaml
    from pathlib import Path
    config.configure(str(Path(__file__).resolve().parent / "fixtures" / "config.yaml"))
    old = yaml.safe_load((Path(__file__).resolve().parent / "fixtures" / "records.yaml").read_text(encoding="utf-8"))
    at = datetime(2026, 11, 28, tzinfo=timezone.utc)
    old.setdefault("suspensions", []).append({"suspension_id": "S-1", "anchor": DIRK, "at": "2026-11-01T00:00:00Z",
                                              "by": OWNER})
    new = copy.deepcopy(old)
    for p in new["persons"]:
        if DIRK in p["anchors"]:
            p["anchors"].append("idp:44aa-dirk-admin")                 # R10: an anchor the change adds
    m = copy.deepcopy(next(x for x in old["memberships"] if x.get("group") == "office-staff"))
    m.update(membership_id="M-r10", member={"anchor": "idp:44aa-dirk-admin"}, start="2026-11-20T00:00:00Z",
             end="2026-12-20T00:00:00Z")
    new["memberships"].append(m)
    assert any("(N61)" in e for e in lifecycle.n61_errors(old, new, at))
