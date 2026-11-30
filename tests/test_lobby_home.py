# SPDX-License-Identifier: EUPL-1.2
"""The home's side of the lobby (decision 0036): every attestation check, and a full round trip against the real Go
lobby (cmd/keyclerk-lobby) when Go is installed."""
import http.cookiejar
import json
import re
import shutil
import socket
import subprocess
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from keyclerk import edge, relay
from keyclerk.lobby import LobbyHome, LobbyRefusal

ROOT = Path(__file__).resolve().parent.parent
NOW = datetime(2026, 11, 28, 12, 0, 0, tzinfo=timezone.utc)
HOME_SIGN = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
LOBBY_SIGN = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
ENC = bytes(range(64, 96))
ENC_OLD = bytes(range(96, 128))


def home(tmp_path, keys=(ENC,), serial=3):
    h = LobbyHome("home-a", HOME_SIGN, list(keys), edge.public_hex(LOBBY_SIGN), "http://lobby.invalid",
                  tmp_path / "state.json", clock=lambda: NOW)
    h.state["serial"] = serial
    return h


def entry_id():
    return edge.key_id(edge.public_hex(HOME_SIGN)) + "/visitors"


def item(h, ref="r-0123456789abcdef", seq=1, enc_pub=None, **att_over):
    """What the lobby would hand the home: an attestation sealed by the lobby, inside an envelope to the home's key."""
    fields = att_over.pop("_fields", {"name": "Zoe"})
    att = {"reference": ref, "kind": "access", "home": "home-a", "entry": entry_id(), "manifest_serial": 3,
           "enc_key_id": h.current_enc[1], "address": "zoe@example.org",
           "fields_digest": edge.sha256(edge.canonical(fields)), "checked_at": "2026-11-28T11:59:00Z",
           "sequence": seq, "method": "code", "wait_days": 7, "lang": "en"}
    att.update(att_over)
    plain = edge.canonical({"attestation": edge.seal(LOBBY_SIGN, att, "kc-lobby-attest-v1"), "fields": fields})
    env = relay.encrypt(enc_pub or h.current_enc[0], plain, "kc-lobby-request-v1|" + ref)
    return {"seq": seq, "ref": ref, "envelope": env, "digest": edge.sha256(edge.canonical(env))}


def test_a_good_request_opens_with_its_deadline(tmp_path):
    h = home(tmp_path)
    r = h.open(item(h))
    assert (r.reference, r.kind, r.address, r.fields, r.sequence) == ("r-0123456789abcdef", "access",
                                                                       "zoe@example.org", {"name": "Zoe"}, 1)
    assert r.deadline == datetime(2026, 12, 5, 11, 59, tzinfo=timezone.utc)


def test_an_older_retained_key_still_opens_what_was_sealed_to_it(tmp_path):
    from keyclerk.lobby import enc_public
    h = home(tmp_path, keys=(ENC, ENC_OLD))
    old_pub, old_id = enc_public(ENC_OLD)
    assert h.open(item(h, enc_pub=old_pub, enc_key_id=old_id)).reference == "r-0123456789abcdef"


@pytest.mark.parametrize("why, make", [
    ("another home", lambda h: item(h, home="home-b")),
    ("an unknown kind", lambda h: item(h, kind="delete_everything")),
    ("a key the home never held", lambda h: item(h, enc_key_id="0000000000000000")),
    ("a manifest never published", lambda h: item(h, manifest_serial=9)),
    ("fields not attested", lambda h: item(h, fields_digest=edge.sha256(b"other"))),
    ("checked in the future", lambda h: item(h, checked_at="2026-11-28T12:30:00Z")),
    ("an entry of another home", lambda h: item(h, entry="0000000000000000/visitors")),
    ("a withdrawal naming an entry", lambda h: item(h, kind="withdraw", _fields={"reference": "r-1111111111111111"})),
    ("a reminder naming an entry", lambda h: item(h, kind="remind", _fields={"reference": "r-1111111111111111"})),
    ("a reminder without a reference", lambda h: item(h, kind="remind", entry="", _fields={})),
    ("an unknown method", lambda h: item(h, method="trust_me")),
    ("an unknown language", lambda h: item(h, lang="xx")),
])
def test_every_attestation_field_is_checked(tmp_path, why, make):
    h = home(tmp_path)
    with pytest.raises(ValueError):
        h.open(make(h))


def test_envelope_level_tampering_is_refused(tmp_path):
    h = home(tmp_path)
    good = item(h)
    other_ref = dict(good, ref="r-ffffffffffffffff")                                  # context binds the reference
    wrong_seq = dict(good, seq=2)
    listed = dict(good, digest="0" * 64)
    padded_env = dict(good["envelope"], nonce=good["envelope"]["nonce"] + "=")
    padded = dict(good, envelope=padded_env, digest=edge.sha256(edge.canonical(padded_env)))
    for bad in (other_ref, wrong_seq, listed, padded):
        with pytest.raises(ValueError):
            h.open(bad)
    lobby2 = Ed25519PrivateKey.from_private_bytes(bytes(range(2, 34)))
    fields = {"name": "Zoe"}                                                           # an attestation by another key
    plain = edge.canonical({"attestation": edge.seal(lobby2, {"reference": "r-0123456789abcdef"}, "kc-lobby-attest-v1"),
                            "fields": fields})
    env = relay.encrypt(h.current_enc[0], plain, "kc-lobby-request-v1|r-0123456789abcdef")
    forged = {"seq": 1, "ref": "r-0123456789abcdef", "envelope": env, "digest": edge.sha256(edge.canonical(env))}
    with pytest.raises(ValueError):
        h.open(forged)


def test_an_answer_counts_only_from_the_pinned_lobby_with_the_nonce(tmp_path):
    h = home(tmp_path)
    good = {"home": "home-a", "lobby": h.lobby_id, "nonce": "n1", "at": "2026-11-28T12:01:00Z", "kind": "ack"}
    assert h._answer(edge.seal(LOBBY_SIGN, good, "kc-lobby-answer-v1"), "n1")["kind"] == "ack"
    for bad, nonce in ((edge.seal(HOME_SIGN, good, "kc-lobby-answer-v1"), "n1"),
                       (edge.seal(LOBBY_SIGN, good, "kc-lobby-answer-v1"), "n2"),
                       (edge.seal(LOBBY_SIGN, dict(good, home="home-b"), "kc-lobby-answer-v1"), "n1"),
                       (edge.seal(LOBBY_SIGN, dict(good, at="2026-11-28T12:06:00Z"), "kc-lobby-answer-v1"), "n1")):
        with pytest.raises(LobbyRefusal):
            h._answer(bad, nonce)


# --- against the real Go lobby -------------------------------------------------------------------------------------

def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def go_lobby(tmp_path):
    if not shutil.which("go"):
        pytest.skip("Go is not installed")
    exe = tmp_path / "keyclerk-lobby.exe"
    subprocess.run(["go", "build", "-o", str(exe), "."], cwd=ROOT / "cmd" / "keyclerk-lobby", check=True,
                   env={**__import__("os").environ, "CGO_ENABLED": "0"})
    (tmp_path / "lobby.key").write_text(bytes(range(1, 33)).hex())
    (tmp_path / "routing.key").write_text(bytes(range(7, 39)).hex())
    (tmp_path / "mail").mkdir()
    (tmp_path / "state").mkdir()
    port = _free_port()
    cfg = {"public_listen": f"127.0.0.1:{port}", "home_listen": f"127.0.0.1:{port}",
           "base_url": "https://lobby.example.org", "state_dir": str(tmp_path / "state"), "ephemeral_ok": True,
           "lobby_key_file": str(tmp_path / "lobby.key"), "routing_key_file": str(tmp_path / "routing.key"),
           "homes": [{"ID": "home-a", "KeyHex": edge.public_hex(HOME_SIGN)}], "dev_mail_dir": str(tmp_path / "mail")}
    (tmp_path / "lobby.json").write_text(json.dumps(cfg))
    proc = subprocess.Popen([str(exe), "-config", str(tmp_path / "lobby.json")], stderr=subprocess.PIPE)
    url = f"http://127.0.0.1:{port}"
    for _ in range(50):
        try:
            urllib.request.urlopen(url + "/", timeout=1)
            break
        except OSError:
            time.sleep(0.1)
    yield url, tmp_path
    proc.terminate()
    proc.wait(timeout=10)


class Browser:
    """A requester's browser over plain HTTP; the lobby's cookie is Secure, so it is carried by hand here."""

    def __init__(self, url):
        self.url, self.cookie = url, None

    def go(self, path, form=None):
        data = urllib.parse.urlencode(form, doseq=True).encode() if form is not None else None
        req = urllib.request.Request(self.url + path, data=data)
        if self.cookie:
            req.add_header("Cookie", self.cookie)
        try:
            r = urllib.request.urlopen(req, timeout=10)
        except urllib.error.HTTPError as e:
            r = e
        c = r.headers.get("Set-Cookie")
        if c:
            self.cookie = c.split(";")[0]
        return r.status, r.read().decode()


def test_a_round_trip_through_the_go_lobby(go_lobby, tmp_path):
    url, d = go_lobby
    h = LobbyHome("home-a", HOME_SIGN, [ENC], edge.public_hex(LOBBY_SIGN), url, tmp_path / "home-state.json")
    entries = [{"id": "visitors", "public": {"titles": {"en": "Visitors"}, "notice": "https://example.org/privacy",
                                             "broker_hosts": ["id.example.org"], "wait_days": 7,
                                             "organisation": {"en": "Acme Logistics"}, "listed": True},
                "routing": {"kind": "open", "values": []}}]
    assert h.publish(entries)["manifest_serial"] == 1
    with pytest.raises(LobbyRefusal) as stale:                       # the same serial again
        h._post("/home/manifest", edge.seal(HOME_SIGN, {**edge.opened(h.manifest(entries)), "serial": 1}, "kc-lobby-manifest-v1"), None)
    assert stale.value.code == "stale"

    b = Browser(url)
    status, page = b.go("/en/access")
    assert status == 200 and "Visitors" in page
    status, page = b.go("/en/start", {"entry": entry_id(), "address": "Zoe@Example.ORG", "f_name": "Zoe"})
    assert status == 200 and "If this is in order" in page
    mail = next((d / "mail").iterdir()).read_text(encoding="utf-8")
    code = re.search(r"code is (\d{4} \d{4})", mail).group(1)
    status, page = b.go("/en/confirm", {"code": code})
    ref = re.search(r'class="ref">(r-[0-9a-f ]{19})<', page).group(1).replace(" ", "")

    got = h.pull()
    assert not got.failed and not got.alerts, (got.failed, got.alerts)
    [req] = got.requests
    assert (req.reference, req.address, req.fields, req.kind, req.lang) == (ref, "Zoe@example.org", {"name": "Zoe"},
                                                                         "access", "en")
    ans = h.acknowledge([req.digest], [])
    assert ans["acked"] == [req.digest]
    assert h.pull().requests == []                                   # acknowledged and past the cursor

    h.publish_status(ref, "needs_evidence", {"en": "Upload your contract at the broker.",
                                              "nl": "Laad uw contract op bij de broker."}, who="you")
    status, page = b.go("/en/status", {"ref": ref})
    assert "Waiting for something from you" in page and "Upload your contract" in page


def test_the_home_pins_an_announced_next_key_and_follows_only_forward(tmp_path):
    h = home(tmp_path)
    nxt = Ed25519PrivateKey.from_private_bytes(bytes(range(5, 37)))
    base = {"home": "home-a", "nonce": "n", "at": "2026-11-28T12:00:00Z", "kind": "fetch"}
    announced = dict(base, lobby=h.lobby_id, next_lobby_key=edge.public_hex(nxt))
    h._answer(edge.seal(LOBBY_SIGN, announced, "kc-lobby-answer-v1"), "n")
    assert h.state["lobby_pins"] == [edge.public_hex(LOBBY_SIGN), edge.public_hex(nxt)]
    assert h.lobby_id == edge.key_id(edge.public_hex(LOBBY_SIGN))           # not yet switched
    h._answer(edge.seal(nxt, dict(base, lobby=edge.key_id(edge.public_hex(nxt))), "kc-lobby-answer-v1"), "n")
    assert h.lobby_id == edge.key_id(edge.public_hex(nxt))                   # the lobby now signs with the new key
    h._answer(edge.seal(LOBBY_SIGN, dict(base, lobby=edge.key_id(edge.public_hex(LOBBY_SIGN))), "kc-lobby-answer-v1"), "n")
    assert h.lobby_id == edge.key_id(edge.public_hex(nxt))                   # an old-key answer never moves it back
    again = home(tmp_path)                                                   # and it survives a restart
    assert again.lobby_id == edge.key_id(edge.public_hex(nxt))
    stranger = Ed25519PrivateKey.from_private_bytes(bytes(range(9, 41)))
    with pytest.raises(LobbyRefusal):                                        # an unannounced key never counts
        h._answer(edge.seal(stranger, dict(base, lobby=edge.key_id(edge.public_hex(stranger))), "kc-lobby-answer-v1"), "n")


def test_a_reminder_names_its_request_and_the_opt_in_is_read(tmp_path):
    h = home(tmp_path)
    r = h.open(item(h, kind="remind", entry="", _fields={"reference": "r-1111111111111111"}))
    assert (r.kind, r.fields["reference"], r.entry) == ("remind", "r-1111111111111111", "")
    assert h.open(item(h, _fields={"name": "Zoe", "notify": "yes"})).notify is True
    assert h.open(item(h)).notify is False


def test_a_withdrawal_applies_only_from_the_requests_own_address():
    """#27: the reference alone is not enough; another address that holds it cannot end the request."""
    from datetime import datetime, timezone
    from keyclerk.lobby.home import Request, withdrawal_applies
    at = datetime(2026, 11, 29, tzinfo=timezone.utc)

    def req(ref, kind, address, fields=None):
        return Request(ref, kind, "" if kind == "withdraw" else "k/private-contractors", address, fields or {}, at, None,
                       "code", 1, "d" * 64)
    original = req("r-8693fae302d5a729", "access", "hugo@contractor.test")
    mine = req("r-823eb3ab67f26d6c", "withdraw", "Hugo@Contractor.test", {"reference": "r-8693fae302d5a729"})
    theirs = req("r-823eb3ab67f26d6c", "withdraw", "intruder@elsewhere.test", {"reference": "r-8693fae302d5a729"})
    assert withdrawal_applies(mine, original)
    assert not withdrawal_applies(theirs, original)
    assert not withdrawal_applies(mine, None)                                              # unknown reference
    assert not withdrawal_applies(req("r-1", "withdraw", "hugo@contractor.test", {"reference": "r-other"}), original)
    assert not withdrawal_applies(mine, req("r-8693fae302d5a729", "withdraw", "hugo@contractor.test"))
