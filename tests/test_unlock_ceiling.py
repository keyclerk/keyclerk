# SPDX-License-Identifier: EUPL-1.2
"""Edge protocol 1.7 (f): a phoned unlock only where the officer's sealed ceiling allows it (ceiling.rego, kind unlock),
for the persons or roles and the targets it names, within its minutes, on a basic edge only with its consent. The desk
and the checking signer each refuse otherwise; the edge asks the same module again."""
import pytest

from keyclerk import edge as E
from keyclerk.desk import Refusal

from test_edge_api import edge_server  # noqa: F401
from test_edge_two_node_end_unlock import (BODY, EVA, GINA, NODE2, OFFICER_KEY, W, allow_unlock, edge_records,  # noqa: F401
                                           two_nodes, unlock, with_proofs)
from test_edge_api import ceiling


def _body():
    return {**BODY, "node": E.key_id(E.public_hex(NODE2))}


def test_a_ceiling_without_unlock_rules_allows_no_phoned_unlock(two_nodes, monkeypatch):
    _, desk, _ = two_nodes
    desk.set_ceiling(W(EVA), "plant-u", {"ceiling": E.seal_ceiling(OFFICER_KEY, {**ceiling(2), "edge": "plant-u"})})
    desk.edge_bundle("plant-u")
    with_proofs(desk, monkeypatch)
    with pytest.raises(Refusal, match="allows no phoned unlock"):
        unlock(desk, GINA, "plant-u", _body())


def test_outside_the_unlock_rules_the_desk_refuses_with_the_reason(two_nodes, monkeypatch):
    _, desk, _ = two_nodes
    allow_unlock(desk, serial=2, persons=("idp:0000-nobody",))
    with_proofs(desk, monkeypatch)
    with pytest.raises(Refusal, match="outside the ceiling's phoned-unlock rules"):
        unlock(desk, GINA, "plant-u", _body())
    allow_unlock(desk, serial=3, max_minutes=10)
    with pytest.raises(Refusal, match="longest phoned unlock"):
        unlock(desk, GINA, "plant-u", _body())                    # BODY asks 30 minutes
    allow_unlock(desk, serial=4, basic=False)                       # this edge is not attested assured
    with pytest.raises(Refusal, match="basic edge needs the ceiling's consent"):
        unlock(desk, GINA, "plant-u", _body())
    allow_unlock(desk, serial=5)
    assert unlock(desk, GINA, "plant-u", _body())["code"]


def test_the_signer_refuses_by_its_held_ceiling_whatever_the_desk_checked(two_nodes, monkeypatch):
    """0021: a taken-over desk asking the signer directly for a code the officer's ceiling does not allow gets a refusal
    from the ceiling the signer holds."""
    import secrets

    from keyclerk.approvals import unlock_statement
    from keyclerk.signer import SignerRefused
    _, desk, _ = two_nodes
    allow_unlock(desk, serial=2, persons=("idp:0000-nobody",))
    with_proofs(desk, monkeypatch)
    node, b = _body()["node"], BODY
    st = unlock_statement(desk.store.load()["realm"], "plant-u", node, GINA, b["person"], "plc-ssh", b["key_fingerprint"],
                          "n-7", 30)
    with pytest.raises(SignerRefused, match="phoned-unlock rules"):
        desk.store._signer.unlock({"edge_id": "plant-u", "fields": {
            "approver": GINA, "person": b["person"], "target": "plc-ssh", "key_fingerprint": b["key_fingerprint"],
            "nonce": "n-7", "minutes": 30, "node": node, "proof": f"signed:{st}:{GINA}#{secrets.token_hex(4)}"}})


def test_a_ceiling_with_malformed_unlock_rules_is_refused():
    from keyclerk.edge import unlock_rule_errors
    assert unlock_rule_errors({"persons": [], "roles": [], "targets": ["t"], "max_minutes": 30, "basic": False}) == []
    assert unlock_rule_errors({"persons": [], "roles": [], "targets": [], "max_minutes": 30, "basic": False})
    assert unlock_rule_errors({"persons": [], "roles": [], "targets": ["t"], "max_minutes": 0, "basic": False})
    assert unlock_rule_errors({"persons": [], "roles": [], "targets": ["t"], "max_minutes": 30, "basic": "yes"})
    assert unlock_rule_errors({"targets": ["t"], "max_minutes": 30})


def test_a_bundle_carries_the_policys_unlock_limits(two_nodes):
    """1.7 (d): the node's limits follow edge.rego, and a verifier reads them back."""
    from keyclerk import policy_wasm
    _, desk, _ = two_nodes
    settings = policy_wasm.edge("settings", {})
    sealed = desk.edge_bundle("plant-u")
    b = E.unseal(sealed, sealed["key"], E.BUNDLE_FORMAT)
    assert b["unlock_limits"] == {"max_minutes": settings["unlock_max_minutes"], "per_hour": settings["unlock_per_hour"]}
    assert E.unlock_limits_errors({"max_minutes": 0, "per_hour": 3})
    assert E.unlock_limits_errors(None)
