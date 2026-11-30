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
    errs = desk._n61(doc, cand)
    assert len(errs) == 1 and "(N61)" in errs[0] and "office-staff" in errs[0]


def test_nobody_suspended_means_nothing_to_judge(rig):
    desk, clock = rig
    doc = desk.store.load()
    assert desk._n61(doc, doc) == []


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
