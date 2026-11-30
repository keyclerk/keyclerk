# SPDX-License-Identifier: EUPL-1.2
"""Decision 0038 points 2 to 4: an engagement in the log is {engagement_id, person, digest}; its details are kept
beside the log, erasable, and read back only when they match the digest. Erased details read as None, which a caller
judges as an engagement that ended, never as one without an end."""
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from keyclerk import engagements as G

from test_seats import Clock, _seed

DETAILS = {"kind": "contractor", "organisation": "https://login.partnerworks.example/realms/staff",
           "sponsor": "idp:7c1f-ann", "start": "2026-12-01T00:00:00Z", "end": "2027-03-01T00:00:00Z",
           "by": "idp:7c1f-ann", "approved_by": []}


@pytest.fixture(params=["yaml", "sqlite"])
def store(request, tmp_path):
    from keyclerk.desk import Desk
    if request.param == "sqlite":
        from keyclerk.signer import Signer
        from keyclerk.store.log_desk import LogStore
        signer = Signer(Ed25519PrivateKey.generate(), tmp_path / "signer")
        d = Desk(LogStore(tmp_path / "store", signer, _seed(tmp_path)), clock=Clock())
        yield d.store
        d.store.close()
        signer.close()
        return
    from keyclerk.desk import YamlStore
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
    key = tmp_path / "key"
    key.write_text(Ed25519PrivateKey.generate().private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex(),
                   encoding="utf-8")
    yield YamlStore(tmp_path / "store", key, _seed(tmp_path))


def test_the_log_holds_only_the_id_the_person_and_a_digest(store):
    rec = G.make(store, "idp:3a71-carla", DETAILS)
    assert set(rec) == {"engagement_id", "person", "digest"} and "contractor" not in str(rec)
    d = G.details(store, rec)
    assert d["kind"] == "contractor" and d["end"] == "2027-03-01T00:00:00Z" and len(d["salt"]) == 32


def test_details_that_are_not_the_vouched_ones_read_as_none(store):
    rec = G.make(store, "idp:3a71-carla", DETAILS)
    assert G.details(store, {**rec, "digest": "0" * 64}) is None


def test_erased_details_read_as_none(store):
    rec = G.make(store, "idp:3a71-carla", DETAILS)
    store.aside_delete("engagement_details", rec["engagement_id"])
    assert G.details(store, rec) is None


def test_malformed_details_are_refused():
    assert G.detail_errors({"kind": "x"})
    assert G.detail_errors({**DETAILS, "engagement_id": "E-1", "salt": "short", "colour": "red"})
    with pytest.raises(ValueError):
        G.make(None, "p", {"kind": "contractor"})
