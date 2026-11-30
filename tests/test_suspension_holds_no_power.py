# SPDX-License-Identifier: EUPL-1.2
"""#20 (decision 0038, slice 1a): a suspended person holds no power. Their delegations do not let them act, they have
no role in a seat pool, and their approval never counts as a second key; what they made before stays under the
chain's own rules."""
from datetime import datetime, timezone
from pathlib import Path

import yaml

from keyclerk import delegation as D
from keyclerk import seats

FIXTURES = Path(__file__).resolve().parent / "fixtures"
AT = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)


def _doc():
    return yaml.safe_load((FIXTURES / "records.yaml").read_text(encoding="utf-8"))


def _suspend(doc, anchor):
    doc.setdefault("suspensions", []).append({"suspension_id": "S-9", "anchor": anchor, "at": "2026-11-01T00:00:00Z",
                                              "by": "idp:2b9e-owner"})
    return doc


def test_a_suspended_delegate_cannot_act():
    doc = _doc()
    d = next(x for x in doc["delegations"] if D.chain_status(doc, x["delegation_id"], AT)[0] == "ok")
    assert D.can_act(doc, d, AT)
    _suspend(doc, d["delegate"])
    assert not D.can_act(doc, d, AT)
    assert D.chain_status(doc, d["delegation_id"], AT)[0] == "ok"      # the chain itself stands: made things survive


def test_a_suspended_pool_manager_has_no_role():
    doc = _doc()
    p = {"pool_id": "P-1", "manager": "ext:3a71-carla", "by": "idp:7c1f-ann", "group": "office-staff"}
    assert seats.role(doc, p, "ext:3a71-carla", AT) == "manager"
    _suspend(doc, "ext:3a71-carla")
    assert seats.role(doc, p, "ext:3a71-carla", AT) is None


def test_a_suspended_approver_never_counts():
    doc = _doc()
    officer = (doc.get("root") or {}).get("officer")
    facts = D.second_key_facts(_suspend(doc, officer), [officer], "idp:7c1f-ann", None, "root", None, AT, AT)
    assert facts[0]["suspended"] is True


def test_a_pool_sponsor_without_a_person_record_is_refused():
    """A sponsor the records do not know is not read as a person of the organisation (it failed open before)."""
    doc = _doc()
    p = {"pool_id": "P-2", "organisation": "https://x.example", "group": "office-staff", "size": 1,
         "manager": "ext:3a71-carla", "under": "root", "by": "idp:9999-nobody", "start": "2026-11-28T00:00:00Z",
         "end": "2027-01-01T00:00:00Z", "max_seat_days": 30}
    doc.setdefault("seat_pools", []).append(p)
    errs = seats.check(doc)
    assert any("P-2: the sponsor is a person of the organisation" in e for e in errs), errs
