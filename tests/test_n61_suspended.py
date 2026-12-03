# SPDX-License-Identifier: EUPL-1.2
"""Decision 0038 N61 (review C2): no change raises a suspended person's access, judged by the before-and-after test
rather than by the records a change names."""
from test_seats import ANN, CARLA, DINA, pool, rig  # noqa: F401


def _suspend(desk, who):
    doc = desk.store.load()
    a = desk._anchor(who["anchor"])
    rec = {"suspension_id": "S-n61", "anchor": a, "at": "2026-11-01T00:00:00Z", "by": "idp:2b9e-owner"}
    return {**doc, "suspensions": [*doc.get("suspensions", []), rec]}


def test_a_seat_for_a_suspended_person_is_refused(rig):
    desk, clock = rig
    pid = pool(desk)
    doc = _suspend(desk, DINA)
    seat = {"membership_id": "M-n61", "member": {"anchor": desk._anchor(DINA["anchor"])}, "group": "office-staff",
            "under": f"pool:{pid}", "start": clock().isoformat(), "end": "2027-01-01T00:00:00Z",
            "by": desk._anchor(CARLA["anchor"]), "approved_by": [], "seat": True}
    cand = {**doc, "memberships": [*doc.get("memberships", []), seat]}
    errs = desk._n61(doc, cand, {"memberships": [seat]})
    assert len(errs) == 1 and "(N61)" in errs[0] and "office-staff" in errs[0]


def test_nobody_suspended_means_nothing_to_judge(rig):
    desk, clock = rig
    doc = desk.store.load()
    assert desk._n61(doc, doc, {"memberships": []}) == []


def test_the_desk_judges_n61_on_both_stores_when_a_change_is_evaluated(rig):
    """Before 0.31.0's fix the change log's desk (scoped judging) never ran N61 when it evaluated a change."""
    desk, clock = rig
    pid = pool(desk)
    doc = _suspend(desk, DINA)
    seat = {"membership_id": "M-n61b", "member": {"anchor": desk._anchor(DINA["anchor"])}, "group": "office-staff",
            "under": f"pool:{pid}", "start": clock().isoformat(), "end": "2027-01-01T00:00:00Z",
            "by": desk._anchor(CARLA["anchor"]), "approved_by": [], "seat": True}
    if getattr(desk.store, "scoped_judging", False):  # force the scoped path: its engine check finds nothing new
        desk.store.judge = lambda ops: set()
    outcome, reasons, _ = desk._evaluate(doc, {"memberships": [seat]})
    assert outcome == "refused" and any("(N61)" in r for r in reasons), (outcome, reasons)


def test_a_change_of_edge_records_alone_is_not_judged_against_the_suspended_r13(rig):
    """R13: N61 reads the whole records, so a change that cannot reach a group's members skips it."""
    desk, clock = rig
    pid = pool(desk)
    doc = _suspend(desk, DINA)
    seat = {"membership_id": "M-n61c", "member": {"anchor": desk._anchor(DINA["anchor"])}, "group": "office-staff",
            "under": f"pool:{pid}", "start": clock().isoformat(), "end": "2027-01-01T00:00:00Z",
            "by": desk._anchor(CARLA["anchor"]), "approved_by": [], "seat": True}
    cand = {**doc, "memberships": [*doc.get("memberships", []), seat]}
    assert desk._n61(doc, cand, {"edge_unlocks": [{}], "visits": [{}]}) == []          # cannot carry a membership
    assert desk._n61(doc, cand, {"edge_unlocks": [{}], "memberships": [seat]})        # one kind that can: judged


def test_the_inert_kinds_feed_no_group_membership_r13():
    """The kinds N61 skips are never read where a group's effective members are computed."""
    import re
    from pathlib import Path
    from keyclerk import lifecycle
    root = Path(__file__).resolve().parent.parent / "keyclerk"
    for mod in ("access_state.py", "situation.py", "seats.py", "engagements.py"):
        src = (root / mod).read_text(encoding="utf-8")
        assert not [k for k in lifecycle.N61_INERT if re.search(rf'"{k}"', src)], mod
    src = (root / "delegation.py").read_text(encoding="utf-8")
    body = src[src.index("def _effective_members"):]
    body = body[:body.index("\ndef ", 1)]
    assert not [k for k in lifecycle.N61_INERT if f'"{k}"' in body]
    assert "review_decisions" not in lifecycle.N61_INERT and "suspensions" not in lifecycle.N61_INERT
