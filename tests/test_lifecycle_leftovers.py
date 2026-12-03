# SPDX-License-Identifier: EUPL-1.2
"""Decision 0038 slice 1b leftovers: the disabled state (a pool's list not confirmed in time, N26) and N25 (an
invitation from before the person's earlier engagement ended does not bring them back)."""
from datetime import datetime, timedelta, timezone

from keyclerk import invitations as I
from keyclerk import lifecycle as L
from keyclerk import seats as S

AT = datetime(2026, 12, 1, tzinfo=timezone.utc)
POOL = {"pool_id": "SP-1", "organisation": "org-x", "manager": "idp:m", "start": "2026-01-01T00:00:00Z",
        "end": "2027-06-01T00:00:00Z"}
SEAT = {"membership_id": "M-1", "member": {"anchor": "idp:h"}, "under": "pool:SP-1"}


def _doc():
    return {"seat_pools": [POOL], "memberships": [SEAT], "admin_revocations": []}


def test_a_coordinator_and_a_seat_holder_are_disabled_while_the_list_waits(monkeypatch):
    monkeypatch.setattr(S, "seats", lambda doc, pid: [SEAT] if pid == "SP-1" else [])
    for status, want in (("unconfirmed", True), ("ok", False), ("ended", False)):
        monkeypatch.setattr(S, "pool_status", lambda doc, p, at, s=status: s)
        coord = L._pools_unconfirmed(_doc(), "idp:m", {"kind": "coordinator", "organisation": "org-x"}, AT)
        holder = L._pools_unconfirmed(_doc(), "idp:h", {"kind": "partner_staff", "organisation": "org-x"}, AT)
        assert bool(coord) is want and bool(holder) is want, status
    monkeypatch.setattr(S, "pool_status", lambda doc, p, at: "unconfirmed")
    assert L._pools_unconfirmed(_doc(), "idp:h", {"kind": "contractor", "organisation": "org-x"}, AT) is None
    assert L._pools_unconfirmed(_doc(), "idp:h", {"kind": "partner_staff", "organisation": "org-y"}, AT) is None
    assert "disabled" in L.PRECEDENCE and "disabled" not in L.ACCESS_STATES


def test_an_invitation_from_before_the_earlier_engagement_ended_does_not_bring_them_back(monkeypatch):
    from keyclerk import engagements as G
    ended = (AT - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    monkeypatch.setattr(G, "details", lambda store, e: {"organisation": "org-x", "end": ended})
    old = [{"engagement_id": "E-old", "person": "idp:h"}]
    assert I.offboarded_since({}, None, old, "org-x", AT - timedelta(days=5), AT)          # proposed before the end
    assert I.offboarded_since({}, None, old, "org-x", AT - timedelta(days=1), AT) is None  # proposed after it
    assert I.offboarded_since({}, None, old, "org-y", AT - timedelta(days=5), AT) is None  # another organisation
    doc = {"admin_revocations": [{"id": "E-old", "at": ended}]}
    monkeypatch.setattr(G, "details", lambda store, e: {"organisation": "org-x"})          # no end: ended early
    assert I.offboarded_since(doc, None, old, "org-x", AT - timedelta(days=5), AT)
