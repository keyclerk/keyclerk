# SPDX-License-Identifier: EUPL-1.2
"""#18: a high-availability edge's second node and the site key reach the records through the desk's own changes, not
only a signed-YAML store. On a change-log desk a spare could not pull a bundle (its node key was unknown) and a
break-glass promotion was refused for want of a site key. Found by the edge implementation writing its spare-takeover
walk."""
import json
from datetime import datetime, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from keyclerk import edge as E
from test_edge_activation import NODE2, SITE, _kinds, _promotion
from test_edge_api import EDGE_KEY, EVA, INGRID, OFFICER_KEY, OWNER, W, _bundle_with_ceiling, call, edge_server  # noqa: F401
from test_edges import cosigned


def pin(site, edge="plant-a", officer_key=OFFICER_KEY, signers=None):
    """The site key's pin (1.7, 0.30 review B1): the site key and the officer cosign it."""
    from keyclerk import edge_relay as R
    st = R.site_pin_statement(edge, E.public_hex(site), E.public_hex(officer_key), datetime.now(timezone.utc))
    out = st
    for k in signers or (site, officer_key):
        out = E.cosign(k, out, R.SITE_PIN_FORMAT)
    return out


def _rotate(desk, node2=NODE2, site=SITE, by=OWNER, approve=True, **extra):
    nodes = [E.node(E.public_hex(EDGE_KEY))] + ([E.node(E.public_hex(node2))] if node2 else [])
    st = E.officer_statement("plant-a", EVA, E.public_hex(OFFICER_KEY), nodes, purpose="rotation")
    body = {"action": "rotate_edge", "edge_id": "plant-a", "enrolment_key": E.public_hex(EDGE_KEY), "officer": EVA,
            "officer_key": E.public_hex(OFFICER_KEY),
            "statement": cosigned(st, OFFICER_KEY, EDGE_KEY, *([node2] if node2 else []))}
    if node2:
        body["node2"] = {"enrolment_key": E.public_hex(node2)}
    if site:
        body["site_key"] = E.public_hex(site)
        body["site_pin"] = pin(site)
    body.update(extra)
    r = desk.propose(W(by), body)
    if approve and r["outcome"] == "pending":
        r = desk.approve(W(INGRID), r["change_id"])
    return r


def test_a_spare_added_by_a_rotation_pulls_and_can_be_promoted(edge_server):
    base, desk = edge_server
    _bundle_with_ceiling(base)
    r = _rotate(desk)
    assert r["outcome"] == "applied", r
    assert E.public_hex(NODE2) in desk.edge_keys_of("plant-a")          # the spare's key is known to the desk
    code, b = call(base, "GET", "/edge/bundle",
                   header=E.sign_request(NODE2, "plant-a", "GET", "/api/v1/edge/bundle", b""))
    assert code == 200 and E.unseal(b, b["key"], E.BUNDLE_FORMAT)["edge"] == "plant-a"
    body = {"applied_serial": 1, "attestation": {"profile": "basic"}, "drift": [],
            "activation": {"by": "break_glass", "at": E._iso(datetime.now(timezone.utc)), "statement": _promotion(NODE2)}}
    code, out = call(base, "POST", "/edge/report", body,
                     header=E.sign_request(NODE2, "plant-a", "POST", "/api/v1/edge/report", json.dumps(body).encode()))
    assert code == 200, out
    assert "break_glass_promotion" in _kinds(desk)
    view = next(e for e in desk.edges(W(INGRID)) if e["edge_id"] == "plant-a")   # #18 item 3: the officer sees it
    assert view["site_key_id"] and view["active_node"] == E.key_id(E.public_hex(NODE2))
    node = next(n for n in view["nodes"] if n["node"] == view["active_node"])
    assert node["activation"]["by"] == "break_glass" and "statement" not in node["activation"]


def test_the_rotation_waits_for_the_security_officer_and_describes_the_spare(edge_server):
    base, desk = edge_server
    r = _rotate(desk, approve=False)
    assert r["outcome"] == "pending"
    c = next(x for x in desk.changes(W(INGRID))["pending"] if x["change_id"] == r["change_id"])
    text = " ".join(f"{ln['kind']} {ln.get('detail') or ''}" for ln in c["what"])
    assert E.key_id(E.public_hex(NODE2)) in text and E.key_id(E.public_hex(SITE)) in text


def test_a_site_key_that_is_a_node_key_is_refused(edge_server):
    _, desk = edge_server
    r = _rotate(desk, site=NODE2)
    assert r["outcome"] == "refused" and any("site key is a key of its own" in x for x in r["reasons"]), r


def test_a_second_node_the_statement_does_not_state_is_refused(edge_server):
    _, desk = edge_server
    stranger = Ed25519PrivateKey.generate()
    nodes = [E.node(E.public_hex(EDGE_KEY))]                       # the officer stated one node only
    st = E.officer_statement("plant-a", EVA, E.public_hex(OFFICER_KEY), nodes, purpose="rotation")
    r = desk.propose(W(OWNER), {"action": "rotate_edge", "edge_id": "plant-a", "enrolment_key": E.public_hex(EDGE_KEY),
                                "officer": EVA, "officer_key": E.public_hex(OFFICER_KEY),
                                "statement": cosigned(st, OFFICER_KEY, EDGE_KEY),
                                "node2": {"enrolment_key": E.public_hex(stranger)}})
    assert r["outcome"] == "refused", r


def test_a_malformed_node2_or_site_key_is_refused_with_its_form(edge_server):
    from keyclerk.desk import Refusal
    _, desk = edge_server
    with pytest.raises(Refusal, match="node2"):
        desk.propose(
            W(OWNER), {"action": "rotate_edge", "edge_id": "plant-a", "enrolment_key": E.public_hex(EDGE_KEY),
                       "officer": EVA, "officer_key": E.public_hex(OFFICER_KEY),
                       "statement": {"bytes": "e30=", "signatures": [{}, {}]}, "node2": {"key": "x"}})
    with pytest.raises(Refusal, match="site_key"):
        desk.propose(W(OWNER), {"action": "rotate_edge", "edge_id": "plant-a", "enrolment_key": E.public_hex(EDGE_KEY),
                                "officer": EVA, "officer_key": E.public_hex(OFFICER_KEY),
                                "statement": {"bytes": "e30=", "signatures": [{}, {}]}, "site_key": "not-hex"})


def test_an_edge_is_enrolled_with_its_spare_and_site_key(edge_server):
    from test_edge_api import GINA
    _, desk = edge_server
    k1, k2, site = (Ed25519PrivateKey.generate() for _ in range(3))
    nodes = [E.node(E.public_hex(k1)), E.node(E.public_hex(k2))]
    st = E.officer_statement("plant-h", EVA, E.public_hex(OFFICER_KEY), nodes)
    r = desk.propose(W(OWNER), {"action": "enrol_edge", "edge_id": "plant-h", "enrolment_key": E.public_hex(k1),
                                "officer": EVA, "officer_key": E.public_hex(OFFICER_KEY), "profile": "assured",
                                "statement": cosigned(st, OFFICER_KEY, k1, k2), "custodians": [GINA, INGRID],
                                "node2": {"enrolment_key": E.public_hex(k2)}, "site_key": E.public_hex(site),
                                "site_pin": pin(site, edge="plant-h"),
                                "targets": [{"target": "plc-ssh", "role": "operator", "entitlement": "admin-console"}]})
    assert r["outcome"] == "pending", r
    assert desk.approve(W(INGRID), r["change_id"])["outcome"] == "applied"
    assert set(desk.edge_keys_of("plant-h")) == {E.public_hex(k1), E.public_hex(k2)}
    e = next(x for x in desk.store.load()["edges"] if x["edge_id"] == "plant-h")
    assert e["site_key"] == E.public_hex(site) and e["node2"]["enrolment_key"] == E.public_hex(k2)


def test_a_site_key_without_the_site_keys_own_signature_is_refused(edge_server):
    """0.30 review B1: a core administrator and the security officer cannot set a site key nobody proved to hold."""
    from keyclerk.desk import Refusal
    _, desk = edge_server
    with pytest.raises(Refusal, match="site_pin"):
        _rotate(desk, site_pin=None)
    stranger = Ed25519PrivateKey.generate()
    r = _rotate(desk, site_pin=pin(SITE, signers=(stranger, OFFICER_KEY)))    # signed by another key than the site key
    assert r["outcome"] == "refused" and any("pin" in x for x in r["reasons"]), r


def test_a_spare_cannot_be_the_site_key_in_force(edge_server):
    """0.30 review B2: a later rotation without site_key keeps the site key, and may not make it a node."""
    _, desk = edge_server
    assert _rotate(desk)["outcome"] == "applied"
    r = _rotate(desk, node2=SITE, site=None)
    assert r["outcome"] == "refused" and any("site key is a key of its own" in x for x in r["reasons"]), r


def test_a_retired_spare_does_not_come_back(edge_server):
    """0.30 review B4: removing the spare and adding the same key again is refused."""
    _, desk = edge_server
    assert _rotate(desk)["outcome"] == "applied"
    assert _rotate(desk, node2=None, site=None)["outcome"] == "applied"        # the spare removed
    r = _rotate(desk, site=None)
    assert r["outcome"] == "refused" and any("retired" in x for x in r["reasons"]), r


def test_a_rotation_shows_what_it_removes_and_keeps(edge_server):
    """0.30 review B6: a rotation without node2 drops the spare, and one without site_key keeps the site key: the
    approval page says both."""
    _, desk = edge_server
    assert _rotate(desk)["outcome"] == "applied"
    r = _rotate(desk, node2=None, site=None, approve=False)
    c = next(x for x in desk.changes(W(INGRID))["pending"] if x["change_id"] == r["change_id"])
    kinds = [ln["kind"] for ln in c["what"]]
    assert "second node removed" in kinds and "site key unchanged" in kinds
