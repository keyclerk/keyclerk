# SPDX-License-Identifier: EUPL-1.2
"""Edge protocol 1.7 (c): after a phoned unlock the node shows a receipt the person reads back, and the edge reports
each grant it made from a code. The desk checks the receipt against the signer's digest, which it never shows, matches
every grant to the code read, and raises an incident for a grant no code was read for or one that does not match."""
import pytest

from keyclerk import edge as E
from keyclerk.desk import Refusal

from test_edge_api import edge_server  # noqa: F401
from test_edge_api import call
from test_edge_two_node_end_unlock import (BODY, FP, GINA, NODE2, UNLOCK2, W, two_nodes, unlock,  # noqa: F401
                                           with_proofs)


def _read(base, desk, monkeypatch, nonce="n-1"):
    """A code read for node 2; what that node computes from it: the code and the receipt it shows."""
    with_proofs(desk, monkeypatch)
    node = E.key_id(E.public_hex(NODE2))
    body = {**BODY, "node": node, "nonce": nonce}
    out = unlock(desk, GINA, "plant-u", body)
    desk_pub = call(base, "GET", "/edge-key", signed=False)[1]["unlock_key"]
    secret = E.unlock_secret(UNLOCK2, desk_pub, E.unlock_public(UNLOCK2), "plant-u", node)
    code = E.unlock_code(secret, "plant-u", node, BODY["person"], FP, "plc-ssh", nonce, BODY["minutes"])
    assert code == out["code"]
    receipt = E.unlock_receipt(secret, "plant-u", node, BODY["person"], FP, "plc-ssh", nonce, BODY["minutes"], code)
    return node, receipt


def _incidents(desk, kind):
    return [i for i in desk.edge_store.incidents("plant-u") if i["kind"] == kind]


def test_the_receipt_read_back_matches_and_a_wrong_one_is_an_incident(two_nodes, monkeypatch):
    from test_edge_two_node_end_unlock import FINN
    base, desk, _ = two_nodes
    node, receipt = _read(base, desk, monkeypatch)
    read = _incidents(desk, "phoned_unlock")[-1]
    assert read["node"] == node and read["approver"] == GINA
    assert receipt not in str(read) and "receipt_digest" not in read    # 0.30 review 1: nothing reversible is kept
    wrong = "A" * 6 if receipt != "A" * 6 else "B" * 6
    assert desk.unlock_receipt(W(GINA), "plant-u", {"nonce": "n-1", "receipt": wrong}) == {"matched": False}
    assert len(_incidents(desk, "unlock_receipt_wrong")) == 1
    assert desk.unlock_receipt(W(GINA), "plant-u", {"nonce": "n-1", "receipt": receipt.lower()}) == {"matched": True}
    checks = _incidents(desk, "phoned_unlock")[-1]["receipt_checks"]
    assert [c["matched"] for c in checks] == [False, True]               # every attempt kept, none overwritten
    with pytest.raises(Refusal, match="6 characters"):
        desk.unlock_receipt(W(GINA), "plant-u", {"nonce": "n-1", "receipt": "abc"})
    with pytest.raises(PermissionError):
        desk.unlock_receipt(W(BODY["person"]), "plant-u", {"nonce": "n-1", "receipt": receipt})
    with pytest.raises(PermissionError, match="who read the code"):
        desk.unlock_receipt(W(FINN), "plant-u", {"nonce": "n-1", "receipt": receipt})   # another approver


def test_three_wrong_receipts_lock_the_code(two_nodes, monkeypatch):
    """0.30 review 2: 30 bits are enough for a read-back only with few attempts: the signer allows three per code."""
    base, desk, _ = two_nodes
    node, receipt = _read(base, desk, monkeypatch, nonce="n-7")
    wrong = "A" * 6 if receipt != "A" * 6 else "B" * 6
    for _ in range(2):
        assert desk.unlock_receipt(W(GINA), "plant-u", {"nonce": "n-7", "receipt": wrong}) == {"matched": False}
    assert desk.unlock_receipt(W(GINA), "plant-u", {"nonce": "n-7", "receipt": wrong}) == {"matched": False, "locked": True}
    assert desk.unlock_receipt(W(GINA), "plant-u", {"nonce": "n-7", "receipt": receipt}) == {"matched": False, "locked": True}
    assert len(_incidents(desk, "unlock_receipt_wrong")) == 2            # the first wrong one, and the lock


def test_a_nonce_reads_one_code(two_nodes, monkeypatch):
    """0.30 review A8: a second code for the same nonce is refused, so a receipt or a grant never matches the wrong one."""
    base, desk, _ = two_nodes
    _read(base, desk, monkeypatch, nonce="n-9")
    with pytest.raises(Refusal, match="already"):
        unlock(desk, GINA, "plant-u", {**BODY, "node": E.key_id(E.public_hex(NODE2)), "nonce": "n-9", "minutes": 10})


def _grant(node, receipt, **kw):
    g = {"node": node, "nonce": "n-1", "person": BODY["person"], "target": "plc-ssh", "fingerprint": FP,
         "minutes": BODY["minutes"], "receipt": receipt, "granted_at": "2026-10-24T08:00:00Z", "ended_at": None}
    return {**g, **kw}


def _bad(**kw):
    return _grant("n", "ABCDEF", **kw)


def test_a_reported_grant_is_matched_to_the_code_read(two_nodes, monkeypatch):
    base, desk, _ = two_nodes
    node, receipt = _read(base, desk, monkeypatch)
    desk.edge_report("plant-u", {"unlocks": [_grant(node, receipt)]})
    read = _incidents(desk, "phoned_unlock")[-1]
    assert read["used_at"] == "2026-10-24T08:00:00Z" and read["receipt_reported"] == "matched" and read["ended_at"] is None
    desk.edge_report("plant-u", {"unlocks": [_grant(node, receipt, ended_at="2026-10-24T08:30:00Z")]})
    assert _incidents(desk, "phoned_unlock")[-1]["ended_at"] == "2026-10-24T08:30:00Z"
    assert not _incidents(desk, "unlock_unmatched") and not _incidents(desk, "unlock_mismatch")


def test_a_grant_no_code_was_read_for_is_an_incident_once(two_nodes, monkeypatch):
    base, desk, _ = two_nodes
    node, receipt = _read(base, desk, monkeypatch)
    stray = _grant(node, receipt, nonce="n-unknown")
    desk.edge_report("plant-u", {"unlocks": [stray]})
    desk.edge_report("plant-u", {"unlocks": [stray]})                # reported again: no second incident
    assert len(_incidents(desk, "unlock_unmatched")) == 1


def test_a_grant_that_differs_from_the_code_read_is_an_incident(two_nodes, monkeypatch):
    base, desk, _ = two_nodes
    node, receipt = _read(base, desk, monkeypatch)
    wrong = "A" * 6 if receipt != "A" * 6 else "B" * 6
    desk.edge_report("plant-u", {"unlocks": [_grant(node, wrong, minutes=55)]})
    m = _incidents(desk, "unlock_mismatch")
    assert len(m) == 1 and "receipt" in m[0]["detail"] and "minutes" in m[0]["detail"]


def test_a_malformed_unlocks_member_is_refused(two_nodes):
    from keyclerk import guard
    _, desk, _ = two_nodes
    for bad in ({"unlocks": "x"}, {"unlocks": [{"node": "n"}]},
                {"unlocks": [{**_bad(), "receipt": "abc123"}]},
                {"unlocks": [_bad(minutes=0)]},
                {"unlocks": [_bad(granted_at="2099-01-01T00:00:00Z")]}):
        with pytest.raises(guard.InputRejected):
            desk.edge_report("plant-u", bad)


def test_a_node_reports_only_its_own_grants(two_nodes, monkeypatch):
    """0.30 review A4: the report's node must be the node that signed the report."""
    from keyclerk import guard
    base, desk, ek = two_nodes
    node, receipt = _read(base, desk, monkeypatch)
    other = E.key_id(E.public_hex(ek))                    # node 1 reporting node 2's grant
    with pytest.raises(guard.InputRejected, match="only the grants it made itself"):
        desk.edge_report("plant-u", {"unlocks": [_grant(node, receipt)]}, node=other)
    desk.edge_report("plant-u", {"unlocks": [_grant(node, receipt)]}, node=node)
    assert _incidents(desk, "phoned_unlock")[-1]["receipt_reported"] == "matched"


def test_an_officer_who_is_not_independent_gets_no_code(two_nodes, monkeypatch):
    """0.30 review A6: as for leases, an edge whose officer is not independent of the core takes no phoned unlock."""
    from keyclerk import edge_records
    base, desk, _ = two_nodes
    monkeypatch.setattr(edge_records, "officer_errors", lambda doc, e, at: ["not independent"])
    with_proofs(desk, monkeypatch)
    with pytest.raises(Refusal, match="not independent"):
        unlock(desk, GINA, "plant-u", {**BODY, "node": E.key_id(E.public_hex(NODE2)), "nonce": "n-3"})
