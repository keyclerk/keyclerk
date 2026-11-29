# SPDX-License-Identifier: EUPL-1.2
"""U-19: the security officer's key on an edge enrolment or rotation is a second key only if the officer sees what it
approves. The approval page describes those changes record by record: the edge, the officer and the officer's key,
the node's enrolment key and unlock key by the ids edge_cli prints, the custodians and every target."""
import inspect
import re

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from keyclerk import desk as desk_mod
from keyclerk import edge as E

from test_edges import EDGE_KEY, EVA, FINN, INGRID, OFFICER_KEY, OWNER, W, cosigned, desk, enrol, statement  # noqa: F401


def _pending(desk, cid, who=INGRID):
    return next(c for c in desk.changes(W(who))["pending"] if c["change_id"] == cid)


def _details(c):
    return " | ".join(f"{ln['kind']}: {ln.get('member') or ''} {ln.get('detail') or ''}" for ln in c["what"])


def test_an_enrolment_shows_the_edge_the_officer_the_keys_and_the_targets(desk):
    r = enrol(desk)
    assert r["outcome"] == "pending"
    c = _pending(desk, r["change_id"])
    kinds = [ln["kind"] for ln in c["what"]]
    assert kinds[0] == "edge" and "node key" in kinds and kinds.count("custodian") == 2 and "target" in kinds
    text = _details(c)
    assert "enrol edge plant-a" in text and EVA in text
    assert E.key_id(E.public_hex(OFFICER_KEY)) in text                   # the officer's key, by the id keygen prints
    assert E.key_id(E.public_hex(EDGE_KEY)) in text                      # the node's enrolment key
    assert "plc-ssh as operator, entitlement admin-console, sessions up to 2 h" in text


def test_a_rotation_shows_the_new_keys_and_the_unlock_key(desk):
    assert desk.approve(W(INGRID), enrol(desk)["change_id"])["outcome"] == "applied"
    new = Ed25519PrivateKey.generate()
    unlock = E.unlock_public(E.unlock_private(E.new_unlock_private()))
    st = statement("plant-a", EVA, OFFICER_KEY, edge_key=new, unlock=unlock, purpose="rotation")
    r = desk.propose(W(OWNER), {"action": "rotate_edge", "edge_id": "plant-a", "enrolment_key": E.public_hex(new),
                                "officer": EVA, "officer_key": E.public_hex(OFFICER_KEY), "unlock_key": unlock,
                                "statement": cosigned(st, OFFICER_KEY, new)})
    if r["outcome"] != "pending":
        raise AssertionError(r)                           # a rotation waits for the security officer
    text = _details(_pending(desk, r["change_id"]))
    assert "rotate the keys of edge plant-a" in text and E.key_id(E.public_hex(new)) in text
    assert E.unlock_key_id(unlock) in text


def test_every_target_of_a_large_enrolment_is_on_its_own_line(desk):
    st = statement("plant-z", EVA, OFFICER_KEY)
    targets = [{"target": f"t{i:03d}", "role": "operator", "entitlement": "admin-console"} for i in range(200)]
    r = desk.propose(W(OWNER), {"action": "enrol_edge", "edge_id": "plant-z", "enrolment_key": E.public_hex(EDGE_KEY),
                                "officer": EVA, "officer_key": E.public_hex(OFFICER_KEY), "profile": "assured",
                                "statement": cosigned(st, OFFICER_KEY, EDGE_KEY), "custodians": [FINN, "idp:77dd-gina"],
                                "targets": targets})
    assert r["outcome"] == "pending", r.get("reasons")
    c = _pending(desk, r["change_id"])
    assert sum(1 for ln in c["what"] if ln["kind"] == "target") == 200


def test_the_unlock_key_id_is_what_unlock_keygen_prints():
    src = inspect.getsource(__import__("keyclerk.edge_cli", fromlist=["x"]))
    assert '"unlock_key_id": E.unlock_key_id(pub)' in src


def test_no_record_kind_a_change_can_hold_is_left_without_words():
    """Every record kind the desk's builders return has its own describer, so the page never falls back to 'could
    not describe it'. A new kind fails here until Desk._what names it."""
    src = inspect.getsource(desk_mod)
    built = set(re.findall(r'return \{"([a-z_]+)": \[', src))
    what = inspect.getsource(desk_mod.Desk._what)
    named = desk_mod.WHAT_KINDS | set(re.findall(r'recs\.get\("([a-z_]+)"', what))
    waits = built - {"visit_events", "badges", "situations", "suspensions", "review_decisions"}   # applied at once, never wait
    assert waits <= named, sorted(waits - named)
