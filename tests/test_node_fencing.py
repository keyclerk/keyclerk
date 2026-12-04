# SPDX-License-Identifier: EUPL-1.2
"""Decision 0041, edge protocol 1.9: the bundle names the active node of a two-node edge, one node ends alone, and the
officer may bind a person's username and person keys in the ceiling."""
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from keyclerk import edge as E
from test_edge_sealer import ceiling, core, opened, seal  # noqa: F401  (core is a fixture)
from test_edge_two_node_end_unlock import NODE2, two_nodes  # noqa: F401  (a fixture)
from test_edge_api import EVA, INGRID, W, call, edge_server  # noqa: F401

PUB = "A" * 43 + "="
SSH = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ann@laptop"


def _pins(c, node_key=None):
    return {"edge": "plant-a", "bundle_key": c["signer"].bundle_public()["key"],
            "officer_key": E.public_hex(c["officer"]), "release_key": None,
            **({"node_key": node_key} if node_key else {})}


# --- the ceiling's bindings ---------------------------------------------------------------------------------------

def test_a_fingerprint_covers_the_relay_key_and_the_ssh_key_body():
    fp = E.person_key_fingerprint(PUB, SSH)
    assert E.FP.fullmatch(fp) and fp == E.person_key_fingerprint(PUB, SSH.rsplit(" ", 1)[0] + " other@comment")
    assert fp != E.person_key_fingerprint(PUB, None) and E.person_key_fingerprint(None, SSH) is None


def test_bindings_name_people_of_the_ceiling_with_a_username_or_keys(core):          # noqa: F811
    ann, officer = core["a"]["ann"], E.public_hex(core["officer"])
    ok, doc = E.check_ceiling("plant-a", officer, ceiling(core, bindings={ann: {"username": "ann"}}))
    assert not ok and doc["bindings"][ann]["username"] == "ann"
    for bad, why in (({"idp:nobody": {"username": "x"}}, "not a person"), ({ann: {}}, "username, keys"),
                     ({ann: {"keys": ["XYZ"]}}, "fingerprints"), ({ann: {"email": "a@b"}}, "username, keys"),
                     ([], "at most 500")):
        errs, _ = E.check_ceiling("plant-a", officer, ceiling(core, bindings=bad))
        assert errs and why in errs[0], (bad, errs)


def test_an_agent_before_1_9_fails_closed_on_bindings(core, monkeypatch):            # noqa: F811
    monkeypatch.setattr(E, "CEILING_OPTIONAL", {"unlock", "rolling"})
    errs, _ = E.check_ceiling("plant-a", E.public_hex(core["officer"]),
                              ceiling(core, bindings={core["a"]["ann"]: {"username": "ann"}}))
    assert errs and "optionally" in errs[0]


def test_a_bound_username_refuses_a_lease_with_another(core):                       # noqa: F811
    ann = core["a"]["ann"]
    now = datetime.now(timezone.utc)
    for name, refused in (("ann", False), ("mallory", True)):
        c = ceiling(core, bindings={ann: {"username": name}})
        got = seal(core, ceiling=c, serial=2 if refused else 1)
        mine = [x["lease_id"] for x in opened(core, got)["leases"] if x["person"] == ann]
        assert mine, "ann holds a lease in the fixture"
        errs, out = E.verify_bundle(got["bundle"], _pins(core), {}, now)
        assert not errs
        assert bool(set(mine) & set(out["refused_by_ceiling"])) is refused


def test_a_bound_key_refuses_a_lease_whose_key_is_not_bound():
    lease = {"person": "idp:a", "username": "ann", "public_key": PUB, "ssh_key": SSH}
    good = E.person_key_fingerprint(PUB, SSH)
    assert E.binding_refusal({"bindings": {"idp:a": {"keys": [good, "0" * 32]}}}, lease) is None   # next key bound too
    assert "key" in E.binding_refusal({"bindings": {"idp:a": {"keys": ["0" * 32]}}}, lease)
    assert E.binding_refusal({"bindings": {"idp:b": {"keys": ["0" * 32]}}}, lease) is None          # unbound: as today
    assert E.binding_refusal({}, lease) is None


# --- the active node ----------------------------------------------------------------------------------------------

def test_a_node_the_bundle_does_not_name_takes_no_lease_but_still_takes_ends(core):  # noqa: F811
    key = Ed25519PrivateKey.generate()
    now = datetime.now(timezone.utc)
    lease = {"lease_id": "L-1", "person": core["a"]["ann"], "target": "plc-ssh", "role": "operator", "class": "low",
             "roles": ["admins"], "from": E._iso(now - timedelta(hours=1)), "until": E._iso(now + timedelta(hours=1))}
    me, other = "a" * 16, "b" * 16
    pins = {**_pins(core), "bundle_key": E.public_hex(key)}

    def bundle(serial, active, revoked=()):
        return E.build_bundle("plant-a", serial, now, {"low": 24}, [lease], [], list(revoked), ceiling(core),
                              {"modules": {}, "release": None, "entrypoints": []}, key, active=active)
    errs, out = E.verify_bundle(bundle(1, {"node_key": me, "since": E._iso(now)}), {**pins, "node_key": me}, {}, now)
    assert not errs and not out["standby"] and [x["lease_id"] for x in out["leases"]] == ["L-1"]
    errs, out = E.verify_bundle(bundle(1, {"node_key": other, "since": E._iso(now)}, ["L-1"]),
                                {**pins, "node_key": me}, {}, now)
    assert not errs and out["standby"] and out["leases"] == [] and out["revoked"] == ["L-1"]
    errs, out = E.verify_bundle(bundle(1, None), {**pins, "node_key": me}, {}, now)     # no `active`: nothing fenced
    assert not errs and not out["standby"] and out["leases"]
    errs, _ = E.verify_bundle(bundle(1, {"node_key": "XYZ", "since": E._iso(now)}), pins, {}, now)
    assert errs and "active" in errs[0]


# --- the desk: activation, the bundle's active node, one node ended ---------------------------------------------

def _report(desk, node, by="witness", at=None):
    at = at or E._iso(datetime.now(timezone.utc))
    return desk.edge_report("plant-u", {"applied_serial": 0, "activation": {"by": by, "at": at}}, node=node)


def test_a_node_saying_it_was_elected_does_not_fence_the_active_node_that_still_pulls(two_nodes):   # noqa: F811
    base, desk, ek = two_nodes
    n1, n2 = E.key_id(E.public_hex(ek)), E.key_id(E.public_hex(NODE2))
    _report(desk, n1)
    desk._node_seen("plant-u", n1, last_pull=E._iso(desk.clock()))
    assert desk.edge_store.state("plant-u")["active_node"] == n1
    said = E._iso(desk.clock())                       # one statement, sent twice: raised once (not per second)
    _report(desk, n2, at=said)
    _report(desk, n2, at=said)
    st = desk.edge_store.state("plant-u")
    assert st["active_node"] == n1
    assert [i["kind"] for i in desk.edge_store.incidents("plant-u")].count("activation_conflict") == 1
    assert desk._active_named("plant-u", st) == {"node_key": n1, "since": st["nodes"][n1]["activation"]["at"]}
    desk._node_seen("plant-u", n1, last_pull=E._iso(desk.clock() - timedelta(hours=1)))     # node 1 went silent
    _report(desk, n2, at=E._iso(datetime.now(timezone.utc) + timedelta(seconds=1)))
    assert desk.edge_store.state("plant-u")["active_node"] == n2


def test_one_node_ends_alone_with_the_security_officers_key(two_nodes):            # noqa: F811
    base, desk, ek = two_nodes
    n1, n2 = E.key_id(E.public_hex(ek)), E.key_id(E.public_hex(NODE2))
    r = desk.propose(W(EVA), {"action": "end_edge_node", "edge_id": "plant-u", "node_key": n2, "reason": "repair"})
    assert r["outcome"] == "pending", r
    assert desk.edge_ended("plant-u", n2) is None
    assert desk.approve(W(INGRID), r["change_id"])["outcome"] == "applied"
    pins = {"edge": "plant-u", "bundle_key": call(base, "GET", "/edge-key", signed=False)[1]["key"]}
    notice = desk.edge_ended("plant-u", n2)
    assert E.verify_ended(notice, pins, E.public_hex(NODE2))[0] == []          # node 2 stops and wipes
    assert E.verify_ended(notice, pins, E.public_hex(ek))[0]                   # node 1 is not ended by it
    assert desk.edge_ended("plant-u", n1) is None
    view = next(x for x in desk.edges(W(EVA)) if x["edge_id"] == "plant-u")
    assert view["ended_nodes"] == [n2]


def test_a_node_end_names_a_node_of_the_edge(two_nodes):                            # noqa: F811
    base, desk, ek = two_nodes
    r = desk.propose(W(EVA), {"action": "end_edge_node", "edge_id": "plant-u", "node_key": "0" * 16})
    assert r["outcome"] == "refused" and any("node_key" in x for x in r["reasons"]), r


# --- edge_cli -----------------------------------------------------------------------------------------------------

def test_edge_cli_binds_and_fingerprints(capsys):
    import json
    from keyclerk import edge_cli
    fp = E.person_key_fingerprint(PUB, SSH)
    assert edge_cli.main(["fingerprint", "--public-key", PUB, "--ssh-key", SSH]) in (0, None)
    assert capsys.readouterr().out.strip() == fp
    assert edge_cli.main(["ceiling", "--edge", "plant-a", "--serial", "3", "--targets", "plc-ssh", "--persons", "idp:x",
                          "--bind-user", "idp:x=xavier", "--bind-key", f"idp:x={fp}"]) in (0, None)
    doc = json.loads(capsys.readouterr().out)
    assert doc["bindings"] == {"idp:x": {"username": "xavier", "keys": [fp]}}
    assert edge_cli.main(["end-node-change", "--edge", "plant-a", "--node-key", "AB" * 8]) in (0, None)
    assert json.loads(capsys.readouterr().out) == {"action": "end_edge_node", "edge_id": "plant-a", "node_key": "ab" * 8}
