# SPDX-License-Identifier: EUPL-1.2
"""keyclerk.notes on both stores (decision 0038 H2): a note kept outside the signed records, read back only when it
matches the record's digest, and erasable while the record stays."""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from keyclerk import notes

from test_seats import Clock, _seed


def _log_desk(tmp_path):
    from keyclerk.desk import Desk
    from keyclerk.signer import Signer
    from keyclerk.store.log_desk import LogStore
    signer = Signer(Ed25519PrivateKey.generate(), tmp_path / "signer")
    return Desk(LogStore(tmp_path / "store", signer, _seed(tmp_path)), clock=Clock()), signer


def test_a_note_on_the_change_log_store_lives_in_its_side_table(tmp_path):
    desk, signer = _log_desk(tmp_path)
    try:
        rec = {"suspension_id": "S-1", **notes.make(desk.store, "S-1", "a reason that names a case", "protective")}
        assert notes.read(desk.store, "S-1", rec) == "a reason that names a case"
        assert notes.read(desk.store, "S-1", {**rec, "note": "0" * 64}) is None       # another digest: not this note
        notes.erase(desk.store, "S-1")
        assert notes.read(desk.store, "S-1", rec) is None
    finally:
        desk.store.close()
        signer.close()


def test_an_empty_reason_still_gets_a_note_and_a_code_from_the_closed_set(tmp_path):
    import pytest
    desk, signer = _log_desk(tmp_path)
    try:
        rec = notes.make(desk.store, "rec-a1", None, "ended")
        assert rec["reason_code"] == "ended" and len(rec["note"]) == 64
        with pytest.raises(ValueError):
            notes.make(desk.store, "rec-b2", "x", "because I said so")
    finally:
        desk.store.close()
        signer.close()


def test_ending_a_seat_keeps_no_cause_in_the_log(tmp_path):
    """0038 H2: the seat's end used to say "a leaver report" in the signed record; now a neutral code and a note."""
    from test_seats import CARLA, DINA, pool
    desk, signer = _log_desk(tmp_path)
    try:
        pid = pool(desk)
        assert desk.propose(CARLA, {"action": "assign_seat", "pool": pid, "anchor": DINA["anchor"], "days": 30})[
            "outcome"] == "applied"
        doc = desk.store.load()
        mid = next(m["membership_id"] for m in doc["memberships"] if m.get("under") == f"pool:{pid}")
        r = desk.propose(CARLA, {"action": "unassign_seat", "membership_id": mid, "reason": "left the company"})
        assert r["outcome"] == "applied", r
        end = desk.store.load()["admin_revocations"][-1]
        assert "reason" not in end and end["reason_code"] == "ended" and "left the company" not in str(end)
    finally:
        desk.store.close()
        signer.close()
