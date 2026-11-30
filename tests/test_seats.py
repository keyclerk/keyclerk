# SPDX-License-Identifier: EUPL-1.2
"""Decision 0035 D3: a partner's account manager gives her own colleagues seats, behind the broker, on both stores."""
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from keyclerk import delegation as D
from keyclerk.desk import Desk, Refusal, Store

FIXTURES = Path(__file__).resolve().parent / "fixtures"
ORG = "https://login.partnerworks.example/realms/staff"
W = lambda a: {"anchor": a, "roles": []}   # noqa: E731
ANN = W("idp:7c1f-ann")                                   # the sponsor: a deputy over office
CARLA, DINA, ELI, FAY = W("ext:3a71-carla"), W("ext:d1a0-dina"), W("ext:e110-eli"), W("ext:fa77-fay")
OTTO = W("ext:0770-otto")                                 # another organisation's external


class Clock:
    def __init__(self):
        self.t = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.t


def _seed(tmp_path: Path) -> Path:
    doc = yaml.safe_load((FIXTURES / "records.yaml").read_text(encoding="utf-8"))
    for p in doc["persons"]:
        if p["person"] == "carla":
            p["organisation"] = ORG
    doc["persons"] += [{"person": "dina", "kind": "external", "anchors": [DINA["anchor"]], "organisation": ORG},
                       {"person": "eli", "kind": "external", "anchors": [ELI["anchor"]], "organisation": ORG},
                       {"person": "fay", "kind": "external", "anchors": [FAY["anchor"]], "organisation": ORG},
                       {"person": "otto", "kind": "external", "anchors": [OTTO["anchor"]],
                        "organisation": "https://login.other.example/realms/x"}]
    doc["connected_organisations"].append({"name": "Other", "issuer": "https://login.other.example/realms/x",
                                           "contact": "idp:2b9e-owner"})
    out = tmp_path / "seed.yaml"
    out.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return out


@pytest.fixture(params=["yaml", "sqlite"])
def rig(request, tmp_path):
    clock, seed = Clock(), _seed(tmp_path)
    if request.param == "sqlite":
        from keyclerk.signer import Signer
        from keyclerk.store.log_desk import LogStore
        signer = Signer(Ed25519PrivateKey.generate(), tmp_path / "signer")
        d = Desk(LogStore(tmp_path / "store", signer, seed), clock=clock)
        yield d, clock
        d.store.close()
        signer.close()
        return
    key = tmp_path / "key"
    key.write_text(Ed25519PrivateKey.generate().private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex(),
                   encoding="utf-8")
    yield Desk(Store(tmp_path / "store", key, seed), clock=clock), clock


def pool(desk, group="office-staff", size=2, **kw):
    r = desk.propose(ANN, {"action": "create_pool", "group": group, "organisation": ORG, "manager": CARLA["anchor"],
                           "size": size, "max_seat_days": 90, "title": "Media archive", **kw})
    assert r["outcome"] == "applied", r
    return r["records"]["seat_pools"][0]["pool_id"]


def member(desk, clock, who, group="office-staff"):
    doc = desk.store.load()                               # the change log keeps internal anchors (decision 0028)
    a = desk._anchor(who["anchor"])
    return any(D.same(doc, x, a) for x in D.effective_members(doc, group, clock()))


def test_the_manager_gives_her_colleagues_seats_up_to_the_size(rig):
    desk, clock = rig
    pid = pool(desk)
    for w in (DINA, ELI):
        assert desk.propose(CARLA, {"action": "assign_seat", "pool": pid, "anchor": w["anchor"], "days": 30})[
            "outcome"] == "applied"
        assert member(desk, clock, w)
    with pytest.raises(Refusal, match="all 2 seats are taken"):
        desk.propose(CARLA, {"action": "assign_seat", "pool": pid, "anchor": FAY["anchor"]})
    view = desk.seat_pools(CARLA)[0]
    assert (view["used"], view["free"], view["role"], view["application"]) == (2, 0, "manager", "Media archive")
    assert {h["name"] for h in view["holders"]} == {"dina", "eli"} and [c["name"] for c in view["colleagues"]] == ["fay"]


def test_ending_a_seat_ends_access_at_once_and_the_seat_cools_down(rig):
    desk, clock = rig
    pid = pool(desk)
    seat = desk.propose(CARLA, {"action": "assign_seat", "pool": pid, "anchor": DINA["anchor"]})["records"]
    desk.propose(CARLA, {"action": "assign_seat", "pool": pid, "anchor": ELI["anchor"]})
    mid = seat["memberships"][0]["membership_id"]
    clock.t += timedelta(hours=1)
    assert desk.propose(CARLA, {"action": "unassign_seat", "membership_id": mid, "reason": "left the company"})[
        "outcome"] == "applied"
    assert not member(desk, clock, DINA)                                         # N34: no grace for a seat
    with pytest.raises(Refusal, match="can be given again from") as e:
        desk.propose(CARLA, {"action": "assign_seat", "pool": pid, "anchor": FAY["anchor"]})
    steps = [s["do"] for s in e.value.next]                                      # her words, never "ask the root"
    assert steps == ["Try again after that time", "If it is urgent, ask ann to lift the wait"]
    clock.t += timedelta(hours=24)
    assert desk.propose(CARLA, {"action": "assign_seat", "pool": pid, "anchor": FAY["anchor"]})["outcome"] == "applied"


def test_a_class_above_low_waits_for_the_sponsors_approval_of_that_person(rig):
    desk, clock = rig
    pid = pool(desk, group="finance")                                            # elevated
    r = desk.propose(CARLA, {"action": "assign_seat", "pool": pid, "anchor": DINA["anchor"]})
    assert r["outcome"] == "pending" and "sponsor approves" in r["reasons"][0]
    assert not member(desk, clock, DINA, "finance")
    assert desk.seat_pools(CARLA)[0]["waiting"] == 1                             # N33: it holds a seat while it waits
    assert desk.approve(ANN, r["change_id"])["outcome"] == "applied"
    assert member(desk, clock, DINA, "finance")


def test_deputies_act_in_their_own_name_and_never_name_deputies(rig):
    desk, clock = rig
    pid = pool(desk, size=3)
    assert desk.propose(CARLA, {"action": "name_deputy", "pool": pid, "anchor": DINA["anchor"]})["outcome"] == "applied"
    r = desk.propose(DINA, {"action": "assign_seat", "pool": pid, "anchor": ELI["anchor"]})
    assert r["outcome"] == "applied" and D.same(desk.store.load(), r["records"]["memberships"][0]["by"], desk._anchor(DINA["anchor"]))
    with pytest.raises(Refusal, match="only the pool's manager names deputies"):
        desk.propose(DINA, {"action": "name_deputy", "pool": pid, "anchor": FAY["anchor"]})
    assert desk.seat_pools(DINA)[0]["deputies"] == []                            # a deputy does not manage deputies


def test_only_colleagues_of_her_own_organisation_and_never_herself(rig):
    desk, clock = rig
    pid = pool(desk)
    with pytest.raises(Refusal, match="not a colleague of your organisation"):
        desk.propose(CARLA, {"action": "assign_seat", "pool": pid, "anchor": OTTO["anchor"]})
    with pytest.raises(Refusal, match="not a colleague of your organisation"):
        desk.propose(CARLA, {"action": "assign_seat", "pool": pid, "anchor": ANN["anchor"]})
    with pytest.raises(Refusal, match="no such pool you work with"):
        desk.propose(OTTO, {"action": "assign_seat", "pool": pid, "anchor": DINA["anchor"]})
    assert desk.seat_pools(OTTO) == []                                           # 12m: nothing of other organisations
    r = desk.propose(CARLA, {"action": "assign_seat", "pool": pid, "anchor": CARLA["anchor"]})
    assert r["outcome"] == "refused" and "added themselves" in " ".join(r["reasons"])


def test_an_unconfirmed_list_ends_every_seat_and_confirming_restores_it(rig):
    desk, clock = rig
    pid = pool(desk, size=2, confirm_every_days=30)
    desk.propose(CARLA, {"action": "assign_seat", "pool": pid, "anchor": ELI["anchor"], "days": 90})
    clock.t += timedelta(days=31)                                                # due, within the 7 days' grace
    assert member(desk, clock, ELI)
    clock.t += timedelta(days=7)
    assert not member(desk, clock, ELI)                                          # 12k: past due and grace
    with pytest.raises(Refusal, match="confirm the list first"):
        desk.propose(CARLA, {"action": "assign_seat", "pool": pid, "anchor": FAY["anchor"]})
    assert desk.propose(CARLA, {"action": "confirm_pool", "pool": pid})["outcome"] == "applied"
    assert member(desk, clock, ELI)                                              # confirming is an act: it restores
    assert desk.seat_pools(CARLA)[0]["status"] == "ok"


def test_the_cap_on_seats_given_in_30_days(rig):
    desk, clock = rig
    pid = pool(desk, size=1, reassign_cap=1, cool_down_hours=0)
    for w in (DINA, ELI):
        r = desk.propose(CARLA, {"action": "assign_seat", "pool": pid, "anchor": w["anchor"]})
        assert r["outcome"] == "applied"
        desk.propose(CARLA, {"action": "unassign_seat", "membership_id": r["records"]["memberships"][0]["membership_id"]})
    with pytest.raises(Refusal, match="this pool's cap"):
        desk.propose(CARLA, {"action": "assign_seat", "pool": pid, "anchor": FAY["anchor"]})


def test_a_sponsor_is_never_an_external_and_the_engine_holds_the_rules(rig):
    desk, clock = rig
    with pytest.raises(Refusal):
        desk.propose(CARLA, {"action": "create_pool", "group": "office-staff", "organisation": ORG,
                             "manager": DINA["anchor"], "size": 1})
    pid = pool(desk)
    doc = desk.store.load()
    m = {"membership_id": "M-forged", "group": "office-staff", "member": {"anchor": DINA["anchor"]},
         "by": OTTO["anchor"], "under": "pool:" + pid, "start": clock(), "end": clock() + timedelta(days=10)}
    errs = D.membership_errors(doc, m)
    assert any("manager or a deputy" in e for e in errs)


def test_a_seat_reaches_an_edge_only_through_the_officers_ceiling_and_the_bundle_verifies(tmp_path):
    """A deployment's side (edge protocol 1.6): a seat is an ordinary member to the edge. The bundle's shape is unchanged
    and verifies; an external seat holder reaches an edge only when the officer's sealed ceiling names them."""
    from keyclerk import edge as E
    from keyclerk import policy_wasm
    from test_edges import EVA, INGRID, OFFICER_KEY, OWNER, edge_desk, enrol
    clock = Clock()
    clock.t = datetime.now(timezone.utc)
    desk = edge_desk(tmp_path, seed=_seed(tmp_path), clock=clock)
    desk.approve(W(INGRID), enrol(desk)["change_id"])
    r = desk.propose(W(OWNER), {"action": "create_pool", "group": "admins", "organisation": ORG,
                                "manager": CARLA["anchor"], "size": 2, "max_seat_days": 30, "title": "Plant console"})
    assert r["outcome"] == "applied", r
    pid = r["records"]["seat_pools"][0]["pool_id"]
    seat = desk.propose(CARLA, {"action": "assign_seat", "pool": pid, "anchor": DINA["anchor"], "days": 10})
    assert seat["outcome"] == "pending"                                          # privileged: the sponsor's key
    assert desk.approve(W(OWNER), seat["change_id"])["outcome"] == "applied"

    def bundle(persons, serial):
        c = {"format": E.CEILING_FORMAT, "edge": "plant-a", "serial": serial, "persons": persons,
             "roles": ["admins", "server-admins"], "targets": ["plc-ssh"], "classes": ["low", "elevated", "privileged"],
             "max_lease_hours": 24 * 120, "max_offline_hours": 72, "profile": "assured", "remote_reach": "off",
             "ports": [22], "signed_at": "2026-10-23T10:00:00Z"}
        desk.set_ceiling(W(EVA), "plant-a", {"ceiling": E.seal_ceiling(OFFICER_KEY, c)})
        b = desk.edge_bundle("plant-a")
        pins = {"edge": "plant-a", "bundle_key": b["key"], "officer_key": E.public_hex(OFFICER_KEY), "release_key": None}
        check = lambda cc, entry: policy_wasm.ceiling({"ceiling": cc, "entry": entry})   # noqa: E731
        errs, applied = E.verify_bundle(b, pins, {"serial": 0}, datetime.now(timezone.utc), check)
        assert errs == [], errs
        return [x["person"] for x in applied["leases"]]

    assert DINA["anchor"] not in bundle([OWNER], 1)                              # not in the ceiling: not on the edge
    assert DINA["anchor"] in bundle([OWNER, DINA["anchor"]], 2)                  # named by the officer: an ordinary lease


def _admin_edit(desk, clock, change):
    """What the records file would hold after an admin's edit, and whether Dina still holds her seat then."""
    import copy

    from keyclerk import clock as engine_clock
    doc = copy.deepcopy(desk.store.load())
    change(doc)
    with engine_clock.at(clock()):
        errs = D.check(doc)
        dina = desk._anchor(DINA["anchor"])
        return errs, any(D.same(doc, x, dina) for x in D.effective_members(doc, "office-staff", clock()))


def _person(doc, name, **kw):
    next(p for p in doc["persons"] if p["person"] == name).update(kw)


def _org(doc, **kw):
    next(o for o in doc["connected_organisations"] if o["issuer"] == ORG).update(kw)


def test_a_partner_with_a_pool_can_be_refused_once_the_pool_ended(rig):
    desk, clock = rig                                    # found by trying to break it: a pool record is never deleted
    pid = pool(desk)
    desk.propose(CARLA, {"action": "assign_seat", "pool": pid, "anchor": DINA["anchor"]})
    clock.t += timedelta(minutes=5)
    at = clock().strftime("%Y-%m-%dT%H:%M:%SZ")
    errs, _ = _admin_edit(desk, clock, lambda doc: _org(doc, refused=at))
    assert any("end the pool" in e for e in errs)        # a live pool: refused, and the admin is told what comes first

    def end_and_refuse(doc):
        doc["admin_revocations"].append({"id": pid, "at": at, "by": "idp:2b9e-owner", "mode": "revoke",
                                         "reason": "the partner is cut off"})
        _org(doc, refused=at)
    clock.t += timedelta(minutes=1)
    errs, seated = _admin_edit(desk, clock, end_and_refuse)
    assert errs == [] and not seated


def test_a_manager_or_holder_who_moves_organisation_after_the_end_leaves_a_valid_record_set(rig):
    desk, clock = rig
    pid = pool(desk)
    mid = desk.propose(CARLA, {"action": "assign_seat", "pool": pid, "anchor": DINA["anchor"]})["records"][
        "memberships"][0]["membership_id"]
    other = "https://login.other.example/realms/x"
    errs, _ = _admin_edit(desk, clock, lambda doc: _person(doc, "dina", organisation=other))
    assert len(errs) == 1 and "end the seat before" in errs[0]                   # once, not again with "(now)"
    errs, _ = _admin_edit(desk, clock, lambda doc: _person(doc, "carla", organisation=other))
    assert any("end the pool before" in e for e in errs)
    clock.t += timedelta(minutes=5)
    desk.propose(CARLA, {"action": "unassign_seat", "membership_id": mid, "reason": "moved to another company"})
    clock.t += timedelta(minutes=5)
    errs, seated = _admin_edit(desk, clock, lambda doc: _person(doc, "dina", organisation=other))
    assert errs == [] and not seated

    def end_pool_and_move(doc):
        doc["admin_revocations"].append({"id": pid, "at": clock().strftime("%Y-%m-%dT%H:%M:%SZ"),
                                         "by": "idp:2b9e-owner", "mode": "revoke", "reason": "carla moved"})
        _person(doc, "carla", organisation=other)
    clock.t += timedelta(minutes=1)
    assert _admin_edit(desk, clock, end_pool_and_move)[0] == []


def test_a_holder_sees_their_own_seat_and_nothing_of_the_pool(rig):
    desk, clock = rig                                    # seats-2026-11-29 D5: Eli's desk showed only Home
    pid = pool(desk)
    desk.propose(CARLA, {"action": "assign_seat", "pool": pid, "anchor": DINA["anchor"], "days": 30})
    mine = desk.my_seats(DINA)
    assert len(mine) == 1 and mine[0]["state"] == "active" and mine[0]["application"] == "Media archive"
    assert mine[0]["ask"] == "carla" and mine[0]["given_by"] == "carla" and mine[0]["ended"] is None
    assert not {"size", "holders", "colleagues", "deputies", "used", "free"} & set(mine[0])   # the manager's, not hers
    assert desk.my_seats(ELI) == [] and desk.me(DINA)["seats"] == 1 and desk.me(ELI)["seats"] == 0


def test_an_ended_seat_shows_when_and_by_whom_for_30_days(rig):
    desk, clock = rig
    pid = pool(desk)
    mid = desk.propose(CARLA, {"action": "assign_seat", "pool": pid, "anchor": DINA["anchor"]})["records"][
        "memberships"][0]["membership_id"]
    clock.t += timedelta(hours=2)
    desk.propose(CARLA, {"action": "unassign_seat", "membership_id": mid, "reason": "left the project"})
    mine = desk.my_seats(DINA)
    assert [s["state"] for s in mine] == ["ended"] and mine[0]["ended_by"] == "carla"
    assert desk.me(DINA)["seats"] == 0
    clock.t += timedelta(days=31)
    assert desk.my_seats(DINA) == []                     # the records keep it; her view does not


def test_a_seat_waiting_for_the_sponsor_says_for_whom(rig):
    desk, clock = rig
    pid = pool(desk, group="finance")                    # elevated: each person waits for the sponsor's approval
    desk.propose(CARLA, {"action": "assign_seat", "pool": pid, "anchor": DINA["anchor"]})
    mine = desk.my_seats(DINA)
    assert [s["state"] for s in mine] == ["waiting"] and mine[0]["waiting_for"] == "ann"


def test_the_sponsor_ends_a_pool_and_every_seat_ends_with_it(rig):
    desk, clock = rig                                    # keycloak-followups D3: the sponsor's pool screen
    pid = pool(desk, size=3)
    for w in (DINA, ELI):
        desk.propose(CARLA, {"action": "assign_seat", "pool": pid, "anchor": w["anchor"]})
    clock.t += timedelta(hours=1)
    with pytest.raises(Refusal, match="only the pool's sponsor"):
        desk.propose(CARLA, {"action": "end_pool", "pool": pid})               # the manager cannot close it
    r = desk.propose(ANN, {"action": "end_pool", "pool": pid, "reason": "the partner contract ended"})
    assert r["outcome"] == "applied" and "2 people lose" in r["summary"]
    assert not member(desk, clock, DINA) and not member(desk, clock, ELI)
    assert [s["state"] for s in desk.my_seats(DINA)] == ["ended"]
    with pytest.raises(Refusal, match="this pool is closed"):
        desk.propose(CARLA, {"action": "assign_seat", "pool": pid, "anchor": FAY["anchor"]})
    with pytest.raises(Refusal, match="already ended"):
        desk.propose(ANN, {"action": "end_pool", "pool": pid})


def test_a_pool_from_the_desk_form_takes_the_managers_organisation(rig):
    desk, clock = rig
    r = desk.propose(ANN, {"action": "create_pool", "group": "office-staff", "manager": CARLA["anchor"], "size": 2})
    assert r["outcome"] == "applied" and r["records"]["seat_pools"][0]["organisation"] == ORG
