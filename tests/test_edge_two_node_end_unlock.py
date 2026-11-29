# SPDX-License-Identifier: EUPL-1.2
"""A high-availability edge's second node (decision 0031) is ended and unlocked as the first is. Found by the edge
implementation reviewing its two-node design (2026-11-06): the ended notice named node 1's key only, so node 2 took the
end for an outage and kept its leases to their horizons; a phoned unlock code was always node 1's, so node 2 could
never verify one."""
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_edge_api import ANN, ANN_PUB, EVA, FINN, GINA, INGRID, OFFICER_KEY, OWNER, W, call, edge_server  # noqa: F401
from test_edges import SSH, cosigned, statement

from keyclerk import edge as E
from keyclerk import edge_records
from keyclerk.desk import Refusal

UNLOCK1, UNLOCK2 = (E.unlock_private(E.new_unlock_private()) for _ in range(2))
NODE2 = Ed25519PrivateKey.generate()


class _Proofs:
    """A stand-in for the broker's proof verifier: a token signs exactly one nonce for one person."""
    policy = {"proofs": "required"}
    resolve = None
    issued = None                                   # the sign-in's iat; now unless a test sets it

    def __call__(self, token, nonce, by):
        import time
        if token.split("#")[0] != f"signed:{nonce}:{by}":     # "#n": each sign-in is a token of its own
            raise ValueError("the token does not sign this nonce")
        return {"anchor": by, "iat": self.issued if self.issued is not None else time.time()}


def with_proofs(desk, monkeypatch):
    """Approval proofs required (phoned unlock needs them, 0.29 review S3), the broker stood in for."""
    from keyclerk.desk import Desk
    monkeypatch.setattr(Desk, "proofs_required", staticmethod(lambda: True))
    desk.store._signer.proofs = _Proofs()


def unlock(desk, who: str, edge_id: str, body: dict) -> dict:
    """A phoned unlock as an approver reads it: the statement, the approver's own fresh sign-in over it, the code."""
    st = desk.unlock_statement(W(who), edge_id, body)
    import secrets
    return desk.phoned_unlock(W(who), edge_id, body, proof=f"signed:{st['nonce']}:{who}#{secrets.token_hex(4)}")


SK = ("sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIKz7Jq4mWb5XoQnD2rT8vY1uL6eN3hF9pC0sA7"
      "dG4kM2AAAABHNzaDo= ann@yubikey")                    # a FIDO hardware key line (the edge also asks presence)
FP = edge_records.ssh_fingerprint(SK)                    # the fingerprint ssh-keygen -l shows for that key
OTHER = "ssh-ed25519 " + __import__("base64").b64encode(
    b"".join(len(f).to_bytes(4, "big") + f for f in (b"ssh-ed25519", bytes(range(64, 96))))).decode() + " someone@else"
OTHER_FP = edge_records.ssh_fingerprint(OTHER)         # a real key line, built from its fields, of someone else's key
assert OTHER_FP


def hardware_key(desk, person=ANN, pub=ANN_PUB, ssh=SK):
    """the binding (0.29.1): a phoned unlock binds only one of the person's enrolled hardware keys: give them one."""
    from keyclerk import relay as R
    doc = desk.store.load()
    ended = {r["id"] for r in doc.get("admin_revocations", [])}
    for k in [k for k in doc["person_keys"] if k["anchor"] == person and k["key_id"] not in ended]:   # the live ones
        desk.propose(W(OWNER), {"action": "end_edge_record", "id": k["key_id"], "reason": "replace with an SSH-bearing key"})
    r = desk.propose(W(person), {"action": "enrol_person_key", "public_key": R.b64e(pub), "ssh_key": ssh,
                                 "user_verification": True})
    if r["outcome"] == "pending":
        desk.approve(W(INGRID), r["change_id"])
    return next(k["key_id"] for k in desk.store.load()["person_keys"] if k["anchor"] == person and k.get("ssh_key") == ssh)


def allow_unlock(desk, edge_id="plant-u", serial=1, persons=(ANN,), roles=(), targets=("plc-ssh",), max_minutes=60,
                 basic=True):
    """Edge protocol 1.7: phoned unlock only where the officer's sealed ceiling allows it. The officer seals one with
    unlock rules, and one bundle is cut so the checking signer holds it too. basic: these tests do not attest the edge."""
    from test_edge_api import ceiling
    c = {**ceiling(serial), "edge": edge_id,
         "unlock": {"persons": list(persons), "roles": list(roles), "targets": list(targets), "max_minutes": max_minutes,
                    "basic": basic}}
    desk.set_ceiling(W(EVA), edge_id, {"ceiling": E.seal_ceiling(OFFICER_KEY, c)})
    desk.edge_bundle(edge_id)


@pytest.fixture
def two_nodes(edge_server, monkeypatch):
    """plant-u enrolled with node 1, and its record read with a second node (its own key and unlock key), as an HA
    edge's rotation states it."""
    base, desk = edge_server
    ek = Ed25519PrivateKey.generate()
    st = statement("plant-u", EVA, OFFICER_KEY, edge_key=ek, unlock=E.unlock_public(UNLOCK1))
    r = desk.propose(W(OWNER), {"action": "enrol_edge", "edge_id": "plant-u", "enrolment_key": E.public_hex(ek),
                                "officer": EVA, "officer_key": E.public_hex(OFFICER_KEY), "profile": "assured",
                                "statement": cosigned(st, OFFICER_KEY, ek), "unlock_key": E.unlock_public(UNLOCK1),
                                "unlock_approvers": [GINA, FINN],
                                "targets": [{"target": "plc-ssh", "role": "operator", "entitlement": "admin-console"}]})
    assert desk.approve(W(INGRID), r["change_id"])["outcome"] == "applied"
    real = edge_records.current
    node2 = {"enrolment_key": E.public_hex(NODE2), "unlock_key": E.unlock_public(UNLOCK2)}
    monkeypatch.setattr(edge_records, "current",
                        lambda doc, e, at: {**real(doc, e, at), "node2": node2} if e.get("edge_id") == "plant-u"
                        else real(doc, e, at))
    hardware_key(desk)
    allow_unlock(desk)
    return base, desk, ek


def test_an_ended_two_node_edge_ends_both_nodes(two_nodes):
    base, desk, ek = two_nodes
    desk.propose(W(OWNER), {"action": "end_edge_record", "id": "plant-u", "reason": "decommissioned"})
    notice = desk.edge_ended("plant-u")
    pins = {"edge": "plant-u", "bundle_key": call(base, "GET", "/edge-key", signed=False)[1]["key"]}
    assert E.verify_ended(notice, pins, E.public_hex(ek))[0] == []
    assert E.verify_ended(notice, pins, E.public_hex(NODE2))[0] == []             # node 2 stops and wipes too


BODY = {"person": ANN, "target": "plc-ssh", "key_fingerprint": FP, "nonce": "n-1", "minutes": 30}


def test_a_phoned_unlock_names_the_node_and_uses_that_nodes_unlock_key(two_nodes, monkeypatch):
    base, desk, ek = two_nodes
    with_proofs(desk, monkeypatch)
    with pytest.raises(Refusal, match="two nodes"):
        unlock(desk, GINA, "plant-u", BODY)
    with pytest.raises(Refusal, match="not a node"):
        unlock(desk, GINA, "plant-u", {**BODY, "node": "0" * 16})
    node = E.key_id(E.public_hex(NODE2))
    out = unlock(desk, GINA, "plant-u", {**BODY, "node": node})
    desk_pub = call(base, "GET", "/edge-key", signed=False)[1]["unlock_key"]
    on_node2 = E.unlock_code(E.unlock_secret(UNLOCK2, desk_pub, E.unlock_public(UNLOCK2), "plant-u", node),
                             "plant-u", node, ANN, FP, "plc-ssh", "n-1", 30)
    assert out["node"] == node and out["code"] == on_node2                        # node 2 computes the same code
    n1 = E.key_id(E.public_hex(ek))
    out1 = unlock(desk, FINN, "plant-u", {**BODY, "node": n1, "nonce": "n-2"})   # each code its own nonce (1.7)
    on_node1 = E.unlock_code(E.unlock_secret(UNLOCK1, desk_pub, E.unlock_public(UNLOCK1), "plant-u", n1),
                             "plant-u", n1, ANN, FP, "plc-ssh", "n-2", 30)
    assert out1["code"] == on_node1 != out["code"]


def test_a_desk_that_skips_its_checks_still_gets_no_code_it_should_not(two_nodes, monkeypatch):
    """0021: the unlock key is the signer's, and so are the checks. A taken-over desk asking the signer directly for a
    code from someone who is not an unlock approver, or for the approver themselves, or past the hourly count, gets
    a refusal, whatever the desk itself checked."""
    from keyclerk.signer import SignerRefused
    base, desk, ek = two_nodes
    with_proofs(desk, monkeypatch)
    signer = desk.store._signer
    node = E.key_id(E.public_hex(NODE2))

    def ask(approver, person=ANN):
        import secrets

        from keyclerk.approvals import unlock_statement
        realm = desk.store.load()["realm"]
        nonce = "n-" + secrets.token_hex(4)               # each code its own nonce (1.7)
        st = unlock_statement(realm, "plant-u", node, approver, person, "plc-ssh", FP, nonce, 30)
        return signer.unlock({"edge_id": "plant-u", "fields": {"approver": approver, "person": person,
                                                               "target": "plc-ssh", "key_fingerprint": FP,
                                                               "nonce": nonce, "minutes": 30, "node": node,
                                                               "proof": f"signed:{st}:{approver}#{secrets.token_hex(4)}"}})
    with pytest.raises(SignerRefused, match="only an unlock approver"):
        ask(ANN)
    with pytest.raises(SignerRefused, match="never unlocks themselves"):
        ask(GINA, person=GINA)
    from keyclerk import policy_wasm
    per_hour = int(policy_wasm.edge("settings", {})["unlock_per_hour"])
    for _ in range(per_hour):
        assert ask(GINA)["code"]
    with pytest.raises(SignerRefused, match="an hour"):
        ask(FINN)


def test_without_approval_proofs_no_unlock_code_is_computed(edge_server, monkeypatch):
    """0.29 review S3: without proofs the signer computed any code on the desk's word; now it refuses, and the desk
    says how to enable proofs."""
    from keyclerk.desk import Desk
    from keyclerk.signer import SignerRefused
    base, desk = edge_server
    monkeypatch.setattr(Desk, "proofs_required", staticmethod(lambda: False))
    with pytest.raises(Refusal, match="needs approval proofs"):
        desk.phoned_unlock(W(GINA), "plant-u", BODY)
    with pytest.raises(SignerRefused, match="needs approval proofs"):
        desk.store._signer.unlock({"edge_id": "plant-u", "fields": {}})


def test_with_proofs_required_an_unlock_is_the_approvers_own_fresh_signature(two_nodes, monkeypatch):  # noqa: F811
    """0021 step 4b: where approval proofs are required, the approver's fresh sign-in signs this one unlock (the
    statement over every field of the code); the signer checks it before it computes the code."""
    base, desk, ek = two_nodes
    from keyclerk.desk import Desk
    monkeypatch.setattr(Desk, "proofs_required", staticmethod(lambda: True))
    desk.store._signer.proofs = _Proofs()
    body = {**BODY, "node": E.key_id(E.public_hex(NODE2))}
    with pytest.raises(Refusal, match="sign in again"):
        desk.phoned_unlock(W(GINA), "plant-u", body)
    st = desk.unlock_statement(W(GINA), "plant-u", body)
    assert st["by"] == GINA and st["edge"] == "plant-u"
    out = desk.phoned_unlock(W(GINA), "plant-u", body, proof=f"signed:{st['nonce']}:{GINA}")
    assert out["code"]
    body = {**body, "nonce": "n-5"}                    # each code its own nonce (1.7)
    st = desk.unlock_statement(W(GINA), "plant-u", body)
    other = desk.unlock_statement(W(GINA), "plant-u", {**body, "minutes": 5})["nonce"]
    with pytest.raises(Refusal, match="does not sign this unlock"):              # a proof for another unlock
        desk.phoned_unlock(W(GINA), "plant-u", body, proof=f"signed:{other}:{GINA}")
    with pytest.raises(Refusal, match="does not sign this unlock"):              # another person's sign-in
        desk.phoned_unlock(W(GINA), "plant-u", body, proof=f"signed:{st['nonce']}:{FINN}")



def test_a_code_binds_only_the_persons_own_key_for_a_target_they_may_use(two_nodes, monkeypatch):
    """the binding (0.29.1): the fingerprint was free text, so whoever talked an approver into a code got their own key
    installed on the edge. Now the desk refuses each case with its reason, before anyone signs in."""
    base, desk, ek = two_nodes
    with_proofs(desk, monkeypatch)
    node = E.key_id(E.public_hex(NODE2))
    other = OTHER_FP
    assert other and other != FP
    with pytest.raises(Refusal, match="not one of that person's enrolled hardware keys"):
        unlock(desk, GINA, "plant-u", {**BODY, "node": node, "key_fingerprint": other})
    with pytest.raises(Refusal, match="SHA256: and 43"):
        unlock(desk, GINA, "plant-u", {**BODY, "node": node, "key_fingerprint": "my-key"})
    with pytest.raises(Refusal, match="no enrolled hardware key"):
        unlock(desk, GINA, "plant-u", {**BODY, "node": node, "person": EVA})        # EVA holds no SSH-bearing key
    key_id = next(k["key_id"] for k in desk.store.load()["person_keys"] if k.get("ssh_key") == SK)
    desk.propose(W(OWNER), {"action": "end_edge_record", "id": key_id, "reason": "lost"})
    with pytest.raises(Refusal, match="no enrolled hardware key"):
        unlock(desk, GINA, "plant-u", {**BODY, "node": node})                       # an ended key unlocks nothing


def test_a_code_needs_a_lease_for_that_target(two_nodes, monkeypatch):
    base, desk, ek = two_nodes
    with_proofs(desk, monkeypatch)
    node = E.key_id(E.public_hex(NODE2))
    from keyclerk import edge_grants
    monkeypatch.setattr(edge_grants, "leases", lambda doc, e, at, horizons, first_seen=None: [])   # nobody may use it now
    with pytest.raises(Refusal, match="holds no lease for plc-ssh"):
        unlock(desk, GINA, "plant-u", {**BODY, "node": node})


def test_the_signer_refuses_a_foreign_key_whatever_the_desk_checked(two_nodes, monkeypatch):
    """0021: a taken-over desk asking the signer directly for a code bound to another key gets a refusal."""
    import secrets

    from keyclerk.approvals import unlock_statement
    from keyclerk.signer import SignerRefused
    base, desk, ek = two_nodes
    with_proofs(desk, monkeypatch)
    node = E.key_id(E.public_hex(NODE2))
    other = OTHER_FP
    realm = desk.store.load()["realm"]
    st = unlock_statement(realm, "plant-u", node, GINA, ANN, "plc-ssh", other, "n-9", 30)
    with pytest.raises(SignerRefused, match="not one of that person's enrolled hardware keys"):
        desk.store._signer.unlock({"edge_id": "plant-u", "fields": {
            "approver": GINA, "person": ANN, "target": "plc-ssh", "key_fingerprint": other, "nonce": "n-9", "minutes": 30,
            "node": node, "proof": f"signed:{st}:{GINA}#{secrets.token_hex(4)}"}})


def test_the_record_and_incident_keep_the_full_fingerprint_nonce_and_reason(two_nodes, monkeypatch):
    """0.29.1, (e): the officer matches the edge's grant to the code read; the approver says why."""
    base, desk, ek = two_nodes
    with_proofs(desk, monkeypatch)
    node = E.key_id(E.public_hex(NODE2))
    unlock(desk, GINA, "plant-u", {**BODY, "node": node, "nonce": "n-42", "reason": "PLC down, shift lead on the phone"})
    inc = [i for i in desk.edge_store.incidents("plant-u") if i["kind"] == "phoned_unlock"][-1]
    assert inc["fingerprint"] == FP and inc["nonce"] == "n-42" and FP in inc["detail"] and "PLC down" in inc["detail"]
    rec = desk.store.load().get("edge_unlocks", [])
    if rec:                                               # on the change log the signer writes the record
        assert rec[-1]["fingerprint"] == FP and rec[-1]["nonce"] == "n-42" and rec[-1]["reason"].startswith("PLC down")


def test_the_fingerprint_is_the_one_ssh_keygen_shows():
    """A fixed vector: the OpenSSH SHA256 fingerprint of a key line (base64 of the blob's SHA-256, unpadded)."""
    import base64
    import hashlib
    blob = base64.b64decode(SK.split()[1])
    assert FP == "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=") and len(FP) == 50
    assert edge_records.ssh_fingerprint("not a key") is None and edge_records.ssh_fingerprint("ssh-ed25519 !!!") is None



def test_a_software_key_is_never_bound(two_nodes, monkeypatch):
    """the binding (0.29.1): only a FIDO hardware key, which proves presence at the edge, is bound by a phoned unlock."""
    base, desk, ek = two_nodes
    hardware_key(desk, ssh=SSH)                          # a plain ssh-ed25519 key, enrolled before proofs are on
    with_proofs(desk, monkeypatch)
    with pytest.raises(Refusal, match="software key"):
        unlock(desk, GINA, "plant-u", {**BODY, "node": E.key_id(E.public_hex(NODE2)),
                                       "key_fingerprint": edge_records.ssh_fingerprint(SSH)})


def test_an_sk_ecdsa_hardware_key_can_be_enrolled():
    line = "sk-ecdsa-sha2-nistp256@openssh.com " + "A" * 120 + " ann@yubikey"
    assert edge_records.SSH_KEY.fullmatch(line) and line.split()[0] in edge_records.FIDO_SSH
