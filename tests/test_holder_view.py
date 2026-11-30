# SPDX-License-Identifier: EUPL-1.2
"""Issues #24 and #28: a holder sees every access they hold, leases as well as seats, each with the end it will really
have (keyclerk.lifecycle) and, when an earlier bound decides it, which one."""
from datetime import datetime, timedelta, timezone

from keyclerk import delegation as D

from test_seats import ANN, CARLA, DINA, W, pool, rig  # noqa: F401 - rig is the fixture

ROOT = W("idp:2b9e-owner")
IVO = W("ext:3a71-carla")                         # the fixture's contractor lease L-example-0001 is carla's


def test_a_seat_shows_the_end_its_sponsors_delegation_gives_it(rig):
    desk, clock = rig
    pid = pool(desk)
    assert desk.propose(CARLA, {"action": "assign_seat", "pool": pid, "anchor": DINA["anchor"], "days": 90})[
        "outcome"] == "applied"
    seat = desk.my_seats(DINA)[0]
    assert seat["until_why"] is None and seat["until"] == (clock() + timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")
    r = desk.propose(ROOT, {"action": "end_delegation", "delegation_id": "D-example-0001", "mode": "retire",
                            "reason": "retires"})
    assert r["outcome"] == "applied", r
    seat = desk.my_seats(DINA)[0]                 # the walk: Olaf still read the seat's own end (#28 item 2)
    grace_end = clock() + timedelta(days=D.R["retire_grace_days"])
    assert seat["until_why"] == "delegation chain end and grace"
    assert abs(datetime.strptime(seat["until"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) - grace_end) \
        <= timedelta(days=1)
    view = desk.seat_pools(CARLA)[0]                  # and the manager's pool page (#28 item 2)
    assert view["ends_why"] == "delegation chain end and grace" and view["holders"][0]["until"] == seat["until"]


def test_a_contractor_sees_their_lease_its_sponsor_and_its_end(rig):
    desk, clock = rig
    clock.t = datetime(2026, 10, 20, 12, 0, tzinfo=timezone.utc)
    [lease] = desk.my_leases(IVO)                 # the walk: Ivo read "You hold no seat and manage none here" (#24)
    assert lease["category"] == "contractor" and lease["sponsor"] == "ann" and lease["owner"] == "bert"
    assert lease["state"] == "ending" and lease["until"] == "2026-10-27T17:00:00Z"
    assert desk.my_leases(DINA) == [] and desk.my_leases(ANN) == []          # only one's own
    clock.t = datetime(2026, 11, 10, tzinfo=timezone.utc)
    assert desk.my_leases(IVO)[0]["state"] == "ended"                         # ended within 30 days: still in view
    clock.t = datetime(2027, 1, 10, tzinfo=timezone.utc)
    assert desk.my_leases(IVO) == []


def test_a_broken_chain_and_an_early_end_are_bounds_too():
    """Review V1 and V8, on keyclerk.lifecycle directly: a chain that does not reach the root ends now, as
    chain_status calls it dead; a record's own early end and its pool's are bounds."""
    import copy
    from pathlib import Path
    import yaml
    from keyclerk import config, lifecycle as L
    fx = Path(__file__).resolve().parent / "fixtures"
    config.configure(str(fx / "config.yaml"))
    doc = yaml.safe_load((fx / "records.yaml").read_text(encoding="utf-8"))
    at = datetime(2026, 11, 28, tzinfo=timezone.utc)
    m = copy.deepcopy(next(x for x in doc["memberships"] if x.get("under") == "D-example-0001"))
    broken = copy.deepcopy(doc)
    broken["delegations"] = [d for d in broken["delegations"] if d["delegation_id"] != "D-example-0001"]
    m2 = {**m, "under": "D-gone"}
    assert dict(L.bounds(broken, None, "memberships", m2, at))["delegation chain broken"] == at   # dead now, as
    assert dict(L.bounds(broken, None, "memberships", m, at))["delegation chain broken"] == at    # chain_status says
    doc["admin_revocations"] = [*doc.get("admin_revocations", []),
                                {"id": m["membership_id"], "at": "2026-11-20T00:00:00Z", "by": "idp:2b9e-owner",
                                 "mode": "retire"}]
    assert dict(L.bounds(doc, None, "memberships", m, at))["ended early"] == datetime(2026, 11, 20, tzinfo=timezone.utc)


def test_a_leases_state_follows_its_enforced_end(rig):
    """Review V5: an earlier bound is shown as expected; the state is the enforced end's."""
    desk, clock = rig
    clock.t = datetime(2026, 10, 20, 12, 0, tzinfo=timezone.utc)
    [lease] = desk.my_leases(IVO)
    assert lease["state"] == "ending"            # its own end, 27 Oct, is within 14 days
