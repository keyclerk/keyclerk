# SPDX-License-Identifier: EUPL-1.2
"""Issue #21: the desk takes in its lobby's requests. A request is kept before the lobby hears it was received, reaches
only the people who decide it (data-protection first), "being checked" starts when a decider opens it, a partner report
from outside its organisation's domains is flagged, and a withdrawal applies only from the request's own address."""
import json
from datetime import timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from keyclerk.desk import Desk, Refusal
from keyclerk.lobby import home as H
from keyclerk.lobby import intake as I

from test_seats import Clock, _seed

ROOT, ANN, BERT, DIRK = ({"anchor": a, "roles": []} for a in
                         ("idp:2b9e-owner", "idp:7c1f-ann", "idp:91d0-bert", "idp:44aa-dirk"))
VIEWER = {"anchor": None, "roles": ["keyclerk-viewer"]}
HOMEKEY = "0123456789abcdef"
CFG = {"home": "home-a", "url": "http://lobby.invalid", "lobby_key": "0" * 64, "sign_key_file": "-",
       "enc_key_files": ["-"], "data_protection_group": "admins",
       "entries": [{"id": "visitors", "group": "office", "public": {"titles": {"en": "Visitors"}},
                    "routing": {"kind": "open", "values": []}},
                   {"id": "partner-staff", "group": "sites", "public": {"titles": {"en": "Partner staff"}},
                    "routing": {"kind": "organisation", "values": ["x"]}}]}


class FakeLobby:
    """What Intake needs of LobbyHome, recording every call in order."""

    def __init__(self):
        self.state, self.calls, self.queue, self.down = {"serial": 0}, [], [], False

    def _save(self):
        pass

    def publish(self, entries):
        self.state["serial"] += 1
        self.calls.append(("publish", [e["id"] for e in entries]))

    def pull(self, commit=True):
        res, self.queue = H.PullResult(requests=list(self.queue), pending={"cursor": 1}), []
        return res

    def commit(self, res):
        if res.pending:
            self.calls.append(("commit",))
        res.pending = {}

    def acknowledge(self, opened, failed):
        self.calls.append(("ack", tuple(opened), tuple(failed)))

    def publish_status(self, ref, state, text=None, next_deadline=None, keep_days=60, who=""):
        if self.down:
            raise OSError("the lobby does not answer")
        self.calls.append(("status", ref, state, text, who))


@pytest.fixture(params=["yaml", "sqlite"])
def desk(request, tmp_path):
    if request.param == "sqlite":
        from keyclerk.signer import Signer
        from keyclerk.store.log_desk import LogStore
        signer = Signer(Ed25519PrivateKey.generate(), tmp_path / "signer")
        d = Desk(LogStore(tmp_path / "store", signer, _seed(tmp_path)), clock=Clock())
        d.lobby = I.Intake(d, CFG, client=FakeLobby())
        yield d
        d.store.close()
        signer.close()
        return
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
    from keyclerk.desk import YamlStore
    key = tmp_path / "key"
    key.write_text(Ed25519PrivateKey.generate().private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex(),
                   encoding="utf-8")
    d = Desk(YamlStore(tmp_path / "store", key, _seed(tmp_path)), clock=Clock())
    d.lobby = I.Intake(d, CFG, client=FakeLobby())
    yield d


def req(desk, n, kind="access", entry="visitors", address="hugo@example.net", days=5, **fields):
    at = desk.clock()
    return H.Request(f"r-{n:016x}", kind, f"{HOMEKEY}/{entry}" if entry else "", address, fields or {"name": "Hugo"},
                     at, at + timedelta(days=days), "code", n, f"d{n}", "nl")


def pull(desk, *reqs):
    desk.lobby.client.queue = list(reqs)
    return desk.lobby.poll()


def test_kept_before_acknowledged_then_received(desk):
    lobby = desk.lobby.client
    out = pull(desk, req(desk, 1))
    assert out["kept"] == ["r-0000000000000001"]
    assert [c[0] for c in lobby.calls] == ["publish", "commit", "ack", "status"]   # kept, then position, ack, status
    assert lobby.calls[3][1:] == ("r-0000000000000001", "received", None, "organisation")
    assert desk.store.aside_get("lobby_requests", "r-0000000000000001")["state"] == "new"
    pull(desk)
    assert [c[0] for c in lobby.calls].count("publish") == 1                    # unchanged entries: no new serial


def test_only_the_deciders_see_a_request_and_data_protection_comes_first(desk):
    pull(desk, req(desk, 1, days=5), req(desk, 2, kind="data_protection", days=30, right="access", details="all"),
         req(desk, 3, entry="partner-staff", kind="partner_report", address="sara@partnerworks.example",
             organisation="PartnerWorks", report="S. left"))
    assert [r["reference"][-1] for r in desk.lobby_requests(ROOT)] == ["2", "1", "3"]   # data protection first
    assert [r["reference"][-1] for r in desk.lobby_requests(ANN)] == ["1"]     # manages office: the visitors entry
    assert [r["reference"][-1] for r in desk.lobby_requests(BERT)] == ["3"]    # manages sites: partner staff
    assert desk.lobby_requests(DIRK) == []                                     # site-wilsele is below, not the entry's
    with pytest.raises(PermissionError):
        desk.lobby_requests(VIEWER | {"roles": []})
    assert desk.lobby_requests(VIEWER) == []                                   # personal data: need to know only
    with pytest.raises(LookupError):
        desk.lobby_open(DIRK, "r-0000000000000001")                            # one answer: no existence oracle


def test_being_checked_starts_when_a_decider_opens_it(desk):
    lobby = desk.lobby.client
    pull(desk, req(desk, 1))
    d = desk.lobby_open(ANN, "r-0000000000000001")
    assert d["state"] == "open" and d["address"] == "hugo@example.net" and d["fields"] == {"name": "Hugo"}
    pull(desk)                                                                  # statuses go out with the next poll
    assert lobby.calls[-1][1:3] == ("r-0000000000000001", "in_review")
    n = len(lobby.calls)
    desk.lobby_open(ROOT, "r-0000000000000001")
    pull(desk)
    assert [c for c in lobby.calls[n:] if c[0] == "status"] == []               # once, not at every look


def test_a_partner_report_from_outside_its_domains_is_flagged(desk):
    pull(desk, req(desk, 1, entry="partner-staff", kind="partner_report", address="sara@partnerworks.example",
                   organisation="partnerworks", report="S. left"),
         req(desk, 2, entry="partner-staff", kind="partner_report", address="outsider@elsewhere.test",
             organisation="PartnerWorks", report="S. left"),
         req(desk, 3, entry="partner-staff", kind="partner_report", address="x@nowhere.test",
             organisation="Southby Electrical", report="S. left"))
    flags = {r["reference"][-1]: r["flags"] for r in desk.lobby_requests(ROOT)}
    assert flags == {"1": [], "2": ["sender_domain_mismatch"], "3": ["organisation_unknown"]}
    org = next(o for o in desk.store.load()["connected_organisations"] if o["name"] == "PartnerWorks")
    assert desk.lobby_open(ROOT, "r-0000000000000001")["route"]["contact"] == org["contact"]   # its contact decides


def test_a_withdrawal_applies_only_from_the_requests_own_address(desk):
    lobby = desk.lobby.client
    pull(desk, req(desk, 1, address="Hugo@Example.net"))
    pull(desk, req(desk, 2, kind="withdraw", entry="", address="mallory@example.net", reference="r-0000000000000001"))
    rec = desk.store.aside_get("lobby_requests", "r-0000000000000001")
    assert rec["state"] == "new" and "another address" in rec["history"][-1]["what"]
    assert not any(c[0] == "status" and c[2] == "withdrawn" for c in lobby.calls)
    pull(desk, req(desk, 3, kind="withdraw", entry="", address="hugo@example.NET", reference="r-0000000000000001"))
    assert desk.store.aside_get("lobby_requests", "r-0000000000000001")["state"] == "withdrawn"
    assert ("status", "r-0000000000000001", "withdrawn") in [c[:3] for c in lobby.calls]
    assert desk.lobby_requests(ROOT) == []                                      # closed: out of the queue
    assert desk.store.aside_get("lobby_requests", "r-0000000000000002") is None  # a follow-up is never kept itself


def test_a_reminder_marks_the_request(desk):
    pull(desk, req(desk, 1))
    pull(desk, req(desk, 2, kind="remind", entry="", reference="r-0000000000000001"))
    assert desk.lobby_requests(ANN)[0]["reminded"] is True


def test_decisions_publish_their_outcome_in_the_requesters_language(desk):
    lobby = desk.lobby.client
    pull(desk, req(desk, 1), req(desk, 2), req(desk, 3, kind="data_protection", days=30, right="access", details="x"))
    with pytest.raises(Refusal, match="say why"):
        desk.lobby_decide(ANN, "r-0000000000000001", {"outcome": "refuse"})
    out = desk.lobby_decide(ANN, "r-0000000000000001", {"outcome": "refuse", "text": "No  visit planned."})
    pull(desk)
    assert out["state"] == "refused" and lobby.calls[-1][1:] == ("r-0000000000000001", "refused",
                                                                 {"nl": "No visit planned."}, "")
    desk.lobby_decide(ANN, "r-0000000000000002", {"outcome": "accept"})          # review L6: not final yet
    pull(desk)
    assert lobby.calls[-1][2:] == ("in_review", {"nl": I._ACCEPTED["nl"]}, "organisation")
    assert [r["state"] for r in desk.lobby_requests(ANN)] == ["accepted"]       # still in the queue
    desk.lobby_decide(ANN, "r-0000000000000002", {"outcome": "done"})            # access set up
    pull(desk)
    assert lobby.calls[-1][1:3] == ("r-0000000000000002", "approved")
    with pytest.raises(Refusal, match="already done"):
        desk.lobby_decide(ANN, "r-0000000000000002", {"outcome": "refuse", "text": "x"})
    with pytest.raises(Refusal, match="only an access request"):
        desk.lobby_decide(ROOT, "r-0000000000000003", {"outcome": "accept"})
    with pytest.raises(Refusal, match="say what was done"):
        desk.lobby_decide(ROOT, "r-0000000000000003", {"outcome": "done"})
    desk.lobby_decide(ROOT, "r-0000000000000003", {"outcome": "done", "text": "Our answer was mailed to you."})
    pull(desk)
    assert lobby.calls[-1][2] == "answered" and desk.lobby_requests(ROOT) == []  # L15: never "approved"


def test_late_is_shown_and_the_side_table_refuses_a_malformed_record(desk):
    pull(desk, req(desk, 1, days=1))
    desk.clock.t += timedelta(days=2)
    assert desk.lobby_requests(ANN)[0]["late"] is True
    from keyclerk.store import StoreRefused, check_side
    with pytest.raises(StoreRefused):
        check_side("lobby_requests", "r-1", {"reference": "r-2", "kind": "access", "state": "new", "route": {}})


def test_without_a_lobby_the_desk_shows_none(desk):
    desk.lobby = None
    assert desk.lobby_requests(ROOT) == []
    with pytest.raises(LookupError):
        desk.lobby_open(ROOT, "r-0000000000000001")


def test_what_the_desk_answers_matches_the_contract(desk):
    import jsonschema
    from keyclerk.api import contract
    c = contract()

    def valid(obj, name):
        jsonschema.Draft202012Validator({"$ref": f"#/components/schemas/{name}", "components": c["components"]},
                                        format_checker=jsonschema.FormatChecker()).validate(obj)
    pull(desk, req(desk, 1), req(desk, 2, entry="partner-staff", kind="partner_report", address="x@elsewhere.test",
                                 organisation="PartnerWorks", report="S. left"))
    for r in desk.lobby_requests(ROOT):
        valid(r, "LobbyRequest")
    valid(desk.lobby_open(ROOT, "r-0000000000000002"), "LobbyRequestDetail")
    valid(desk.lobby_decide(ANN, "r-0000000000000001", {"outcome": "accept"}), "LobbyRequestDetail")
    valid(desk.lobby_decide(ANN, "r-0000000000000001", {"outcome": "done"}), "LobbyRequestDetail")


def test_over_http_a_decision_carries_its_body_and_a_bad_one_is_refused(tmp_path):
    """The desk's own front end posts {outcome, text}; the API takes exactly that body (found in the walk: it took none)."""
    import threading
    from http.server import ThreadingHTTPServer
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
    from keyclerk import api
    from keyclerk.desk import YamlStore
    from test_api import FakeAuth, req as http
    key = tmp_path / "key"
    key.write_text(Ed25519PrivateKey.generate().private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex(),
                   encoding="utf-8")
    d = Desk(YamlStore(tmp_path / "store", key, _seed(tmp_path)), clock=Clock())
    d.lobby = I.Intake(d, CFG, client=FakeLobby())
    pull(d, req(d, 1), req(d, 2))
    srv = ThreadingHTTPServer(("127.0.0.1", 0), api.handler(d, FakeAuth(), {"desk.test"}, (), False))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        code, _, body = http(base, "GET", "/api/v1/lobby/requests", cookie="ann")
        assert code == 200 and len(json.loads(body)) == 2
        code, _, _ = http(base, "POST", "/api/v1/lobby/requests/r-0000000000000001/open", cookie="ann", csrf="csrf-ann")
        assert code == 200
        code, _, body = http(base, "POST", "/api/v1/lobby/requests/r-0000000000000001/decide",
                             {"outcome": "refuse", "text": "No visit planned."}, cookie="ann", csrf="csrf-ann")
        assert code == 200 and json.loads(body)["state"] == "refused", body
        code, _, body = http(base, "POST", "/api/v1/lobby/requests/r-0000000000000002/decide",
                             {"outcome": "refuse"}, cookie="ann", csrf="csrf-ann")
        assert code == 422 and b"say why" in body
        code, _, _ = http(base, "POST", "/api/v1/lobby/requests/r-0000000000000002/decide",
                          {"outcome": "approve", "extra": 1}, cookie="ann", csrf="csrf-ann")
        assert code == 400
    finally:
        srv.shutdown()



def test_a_status_the_lobby_did_not_take_is_published_again(desk):
    """Review L3 and L8: a decision is recorded at once and its status goes out with the poll, again until taken."""
    lobby = desk.lobby.client
    pull(desk, req(desk, 1))
    lobby.down = True
    desk.lobby_decide(ANN, "r-0000000000000001", {"outcome": "refuse", "text": "No visit planned."})
    pull(desk)
    assert desk.store.aside_get("lobby_requests", "r-0000000000000001")["outbox"]
    lobby.down = False
    pull(desk)
    assert lobby.calls[-1][2] == "refused" and not desk.store.aside_get("lobby_requests", "r-0000000000000001")["outbox"]


def test_nothing_is_lost_when_keeping_fails_and_a_redelivery_changes_nothing(desk, monkeypatch):
    """Review L1 and L4: the pull's position is saved only after its requests are kept; a request the lobby
    delivers again leaves the kept record as it is."""
    lobby = desk.lobby.client
    real = desk.store.aside_put
    monkeypatch.setattr(desk.store, "aside_put", lambda *a: (_ for _ in ()).throw(OSError("disk full")))
    with pytest.raises(OSError):
        pull(desk, req(desk, 1))
    assert ("commit",) not in lobby.calls and not any(c[0] == "ack" for c in lobby.calls)
    monkeypatch.setattr(desk.store, "aside_put", real)
    pull(desk, req(desk, 1))
    desk.lobby_decide(ANN, "r-0000000000000001", {"outcome": "refuse", "text": "No."})
    pull(desk, req(desk, 1))                                                    # delivered again
    rec = desk.store.aside_get("lobby_requests", "r-0000000000000001")
    assert rec["state"] == "refused" and "delivered again" in rec["history"][-1]["what"]


def test_a_closed_request_is_minimised_after_its_keep_time(desk):
    """Review L5: after keep_closed_days only the reference, kind, state and dates stay."""
    pull(desk, req(desk, 1))
    desk.lobby_decide(ANN, "r-0000000000000001", {"outcome": "refuse", "text": "No."})
    pull(desk)
    desk.clock.t += timedelta(days=I.KEEP_CLOSED_DAYS + 1)
    pull(desk)
    rec = desk.store.aside_get("lobby_requests", "r-0000000000000001")
    assert set(rec) == {"reference", "kind", "state", "route", "received_at", "closed_at"} and "address" not in rec


def test_text_is_checked_in_bytes_and_reminders_from_another_address_do_not_count(desk):
    """Review L2 and L13."""
    pull(desk, req(desk, 1))
    with pytest.raises(Refusal, match="300 bytes"):
        desk.lobby_decide(ANN, "r-0000000000000001", {"outcome": "refuse", "text": "é" * 160})
    pull(desk, req(desk, 2, kind="remind", entry="", address="mallory@example.net", reference="r-0000000000000001"))
    assert desk.lobby_requests(ANN)[0]["reminded"] is False


def test_who_decides_follows_the_settings_as_they_are_now(desk):
    """Review L10 and L11: a missing data-protection group is flagged; a moved entry moves its requests."""
    desk.lobby.cfg = {**desk.lobby.cfg, "data_protection_group": "no-such-group"}
    pull(desk, req(desk, 1), req(desk, 2, kind="data_protection", right="access", details="x"))
    assert "route_unknown" in next(r for r in desk.lobby_requests(ROOT) if r["kind"] == "data_protection")["flags"]
    assert [r["reference"][-1] for r in desk.lobby_requests(ANN)] == ["1"]
    desk.lobby.entries["visitors"] = {**desk.lobby.entries["visitors"], "group": "sites"}
    assert desk.lobby_requests(ANN) == [] and [r["reference"][-1] for r in desk.lobby_requests(BERT)] == ["1"]
