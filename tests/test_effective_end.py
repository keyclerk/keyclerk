# SPDX-License-Identifier: EUPL-1.2
"""Decision 0038 point 12 (N28, N60): one effective end, the earliest of every bound; erased details and a missing
required end count as now, never as no end (review M1)."""
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from keyclerk import engagements as G
from keyclerk import lifecycle as L

FIXTURES = Path(__file__).resolve().parent / "fixtures"
AT = datetime(2026, 12, 15, tzinfo=timezone.utc)
ORG = "https://login.partnerworks.example/realms/staff"
ANN, CARLA = "idp:7c1f-ann", "ext:3a71-carla"


@pytest.fixture
def store(tmp_path):
    from keyclerk.desk import YamlStore
    from test_seats import _seed
    key = tmp_path / "key"
    key.write_text(Ed25519PrivateKey.generate().private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex(),
                   encoding="utf-8")
    return YamlStore(tmp_path / "store", key, _seed(tmp_path))


def _doc():
    return yaml.safe_load((FIXTURES / "records.yaml").read_text(encoding="utf-8"))


def _engage(doc, store, person, **d):
    base = {"kind": "contractor", "organisation": ORG, "start": "2026-12-01T00:00:00Z", "end": "2027-06-01T00:00:00Z",
            "sponsor": ANN, "by": ANN, "approved_by": []}
    rec = G.make(store, person, {**base, **d})
    doc.setdefault("engagements", []).append(rec)
    return rec


def test_the_shortest_bound_wins(store):
    doc = _doc()
    e = _engage(doc, store, CARLA, end="2027-02-01T00:00:00Z")
    m = {"membership_id": "M-x", "member": {"anchor": CARLA}, "end": "2027-05-01T00:00:00Z", "engagement": e["engagement_id"]}
    assert L.effective_end(doc, store, "memberships", m, AT) == datetime(2027, 2, 1, tzinfo=timezone.utc)


def test_erased_details_end_now(store):
    doc = _doc()
    e = _engage(doc, store, CARLA)
    store.aside_delete("engagement_details", e["engagement_id"])
    m = {"membership_id": "M-x", "member": {"anchor": CARLA}, "end": "2027-05-01T00:00:00Z", "engagement": e["engagement_id"]}
    assert L.effective_end(doc, store, "memberships", m, AT) == AT


def test_a_missing_required_end_counts_as_now(store):
    doc = _doc()
    e = _engage(doc, store, CARLA, end=None)
    full = G.details(store, e)
    assert full["end"] is None
    m = {"membership_id": "M-x", "member": {"anchor": CARLA}, "engagement": e["engagement_id"]}
    found = dict(L.bounds(doc, store, "memberships", m, AT))
    assert found["engagement end required but missing"] == AT


def test_the_kind_cap_and_the_agreement_end_bound_it(store):
    doc = _doc()
    for o in doc["connected_organisations"]:
        o["agreement_end"] = "2027-01-10T00:00:00Z" if o.get("issuer") == ORG else o.get("agreement_end")
    if not any(o.get("issuer") == ORG for o in doc["connected_organisations"]):
        doc["connected_organisations"].append({"name": "Partner", "issuer": ORG, "contact": ANN,
                                               "agreement_end": "2027-01-10T00:00:00Z"})
    e = _engage(doc, store, CARLA, kind="visitor")                     # a visitor's cap is 31 days from its start
    m = {"membership_id": "M-x", "member": {"anchor": CARLA}, "engagement": e["engagement_id"]}
    found = dict(L.bounds(doc, store, "memberships", m, AT))
    assert found["visitor cap"] == datetime(2027, 1, 1, tzinfo=timezone.utc)
    assert found["organisation agreement end"] == datetime(2027, 1, 10, tzinfo=timezone.utc)
    assert L.effective_end(doc, store, "memberships", m, AT) == datetime(2027, 1, 1, tzinfo=timezone.utc)


def test_the_sponsors_engagement_end_and_grace_bound_what_they_sponsor(store):
    doc = _doc()
    _engage(doc, store, ANN, kind="employee", organisation="home", end="2027-01-01T00:00:00Z", sponsor=None)
    e = _engage(doc, store, CARLA)
    m = {"membership_id": "M-x", "member": {"anchor": CARLA}, "engagement": e["engagement_id"]}
    found = dict(L.bounds(doc, store, "memberships", m, AT))
    assert found["sponsor's engagement end and grace"] <= datetime(2027, 1, 15, tzinfo=timezone.utc)   # 14 days at most


def test_n60_refuses_a_record_that_outlives_its_engagement(store):
    """N60 at the desk: a record that rests on an engagement and ends after it is refused, naming the bound; one
    without an engagement is in the warn phase (Q5) and is not judged by it yet."""
    from keyclerk.desk import Desk
    desk = Desk(store)
    doc = desk.store.load()
    e = _engage(doc, desk.store, CARLA, end="2027-01-15T00:00:00Z")
    m = {"membership_id": "M-n60", "member": {"anchor": CARLA}, "group": "office-staff", "under": "root",
         "start": "2026-12-01T00:00:00Z", "end": "2027-03-01T00:00:00Z", "by": ANN, "approved_by": [],
         "engagement": e["engagement_id"]}
    errs = desk._n60(doc, {"memberships": [m]})
    assert len(errs) == 1 and "after its engagement end" in errs[0] and "(N60)" in errs[0]
    assert desk._n60(doc, {"memberships": [{**m, "end": "2027-01-10T00:00:00Z"}]}) == []
    assert desk._n60(doc, {"memberships": [{k: v for k, v in m.items() if k != "engagement"}]}) == []
