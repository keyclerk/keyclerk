# SPDX-License-Identifier: EUPL-1.2
"""U-23: the Edges page asks for an enrol_edge change "prepared with python -m keyclerk.edge_cli", and edge_cli had no
command that writes one. `enrol-change` writes it from the cosigned statement, so what is proposed is what was signed;
the desk takes it as it is."""
import argparse
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from keyclerk import edge as E
from keyclerk.edge_cli import enrol_change, main
from test_edges import EVA, FINN, INGRID, OFFICER_KEY, OWNER, W, cosigned, desk  # noqa: F401


def _args(**kw):
    base = {"target": ["plc-ssh:operator:admin-console:2"], "profile": "assured", "custodians": [FINN, "idp:77dd-gina"],
            "unlock_approvers": [], "site_key": None, "site_pin": None, "tpm": None, "node2_tpm": None, "name": None,
            "reason": None}
    return argparse.Namespace(**{**base, **kw})


def _statement(edge_id, *nodes, purpose="enrolment", sign=True):
    st = E.officer_statement(edge_id, EVA, E.public_hex(OFFICER_KEY), [E.node(E.public_hex(k)) for k in nodes], purpose)
    return cosigned(st, OFFICER_KEY, *nodes) if sign else cosigned(st, OFFICER_KEY)


def test_the_change_it_writes_is_one_the_desk_takes(desk, tmp_path):
    from datetime import datetime, timezone
    from keyclerk import edge_relay as R
    k1, k2, site = (Ed25519PrivateKey.generate() for _ in range(3))
    pin = R.site_pin_statement("plant-c", E.public_hex(site), E.public_hex(OFFICER_KEY), datetime.now(timezone.utc))
    pin = E.cosign(OFFICER_KEY, E.cosign(site, pin, R.SITE_PIN_FORMAT), R.SITE_PIN_FORMAT)
    f = tmp_path / "pin.json"
    f.write_text(json.dumps(pin), encoding="utf-8")
    with pytest.raises(ValueError, match="--site-pin"):
        enrol_change(_statement("plant-c", k1, k2), _args(site_key=E.public_hex(site)))
    body = enrol_change(_statement("plant-c", k1, k2), _args(site_key=E.public_hex(site), site_pin=str(f)))
    assert body["action"] == "enrol_edge" and body["node2"] == {"enrolment_key": E.public_hex(k2)}
    assert body["targets"] == [{"target": "plc-ssh", "role": "operator", "entitlement": "admin-console", "max_session_hours": 2}]
    r = desk.propose(W(OWNER), body)
    assert r["outcome"] == "pending", r
    assert desk.approve(W(INGRID), r["change_id"])["outcome"] == "applied"


def test_a_rotation_statement_gives_a_rotate_edge_change(desk):
    k1 = Ed25519PrivateKey.generate()
    body = enrol_change(_statement("plant-c", k1, purpose="rotation"), _args(profile=None, target=[]))
    assert body["action"] == "rotate_edge" and "targets" not in body


def test_a_statement_not_every_signer_signed_is_refused():
    k1 = Ed25519PrivateKey.generate()
    with pytest.raises(ValueError, match="not signed by"):
        enrol_change(_statement("plant-c", k1, sign=False), _args())


def test_an_enrolment_without_targets_or_profile_says_what_it_needs():
    k1 = Ed25519PrivateKey.generate()
    with pytest.raises(ValueError, match="--profile and at least one --target"):
        enrol_change(_statement("plant-c", k1), _args(target=[]))
    with pytest.raises(ValueError, match="TARGET:ROLE:ENTITLEMENT"):
        enrol_change(_statement("plant-c", k1), _args(target=["plc-ssh:operator"]))


def test_the_command_prints_the_change(tmp_path, capsys):
    k1 = Ed25519PrivateKey.generate()
    f = tmp_path / "st.json"
    f.write_text(json.dumps(_statement("plant-c", k1)), encoding="utf-8")
    assert main(["enrol-change", str(f), "--profile", "basic", "--target", "plc-ssh:operator:admin-console"]) in (0, None)
    out = json.loads(capsys.readouterr().out)
    assert out["action"] == "enrol_edge" and out["edge_id"] == "plant-c" and out["profile"] == "basic"
