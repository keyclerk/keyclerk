# SPDX-License-Identifier: EUPL-1.2
"""private_key_jwt for the reconciler's writer and reader (roadmap 0.32.x item 4)."""
from __future__ import annotations

import base64
import hashlib
import json
import urllib.parse

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from keyclerk import clientkey as K
from keyclerk import reconcile as Rc

AUD = "https://id.example/realms/home"


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _pem(key) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def _parts(jwt: str):
    h, c, s = jwt.split(".")
    return json.loads(_unb64(h)), json.loads(_unb64(c)), (h + "." + c).encode(), _unb64(s)


def test_new_writes_a_p256_key_0600_and_never_overwrites(tmp_path):
    p = tmp_path / "writer.key"
    jwk = K.new(p)
    key, alg = K.load(p)
    assert alg == "ES256" and jwk == K.public_jwk(key) and jwk["kty"] == "EC" and "d" not in jwk
    with pytest.raises(FileExistsError):
        K.new(p)
    assert K.main(["new", str(p)]) == 2


def test_the_kid_is_the_rfc7638_thumbprint(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    jwk = K.public_jwk(key)
    n = key.public_key().public_numbers()
    core = '{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}' % (
        base64.urlsafe_b64encode(n.x.to_bytes(32, "big")).rstrip(b"=").decode(),
        base64.urlsafe_b64encode(n.y.to_bytes(32, "big")).rstrip(b"=").decode())
    assert jwk["kid"] == base64.urlsafe_b64encode(hashlib.sha256(core.encode()).digest()).rstrip(b"=").decode()
    r = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rj = K.public_jwk(r)
    assert rj["alg"] == "RS256" and rj["e"] == "AQAB" and len(_unb64(rj["n"])) == 256


def test_an_es256_assertion_verifies_and_carries_rfc7523_claims():
    key = ec.generate_private_key(ec.SECP256R1())
    jwt = K.assertion(key, "ES256", "keyclerk-writer", AUD, now=1_800_000_000)
    head, claims, signing, sig = _parts(jwt)
    assert head == {"alg": "ES256", "typ": "JWT", "kid": K.public_jwk(key)["kid"]}
    assert claims["iss"] == claims["sub"] == "keyclerk-writer" and claims["aud"] == AUD
    assert claims["iat"] == claims["nbf"] == 1_800_000_000 and claims["exp"] - claims["iat"] == K.ASSERTION_SECONDS
    assert len(sig) == 64                                           # raw r || s, as JWS needs
    der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    key.public_key().verify(der, signing, ec.ECDSA(hashes.SHA256()))
    with pytest.raises(InvalidSignature):
        key.public_key().verify(der, signing + b"x", ec.ECDSA(hashes.SHA256()))
    assert _parts(K.assertion(key, "ES256", "keyclerk-writer", AUD))[1]["jti"] != claims["jti"]


def test_an_rs256_assertion_verifies():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    head, _, signing, sig = _parts(K.assertion(key, "RS256", "keyclerk-reader", AUD))
    assert head["alg"] == "RS256"
    key.public_key().verify(sig, signing, padding.PKCS1v15(), hashes.SHA256())


@pytest.mark.parametrize("make, why", [
    (lambda: ec.generate_private_key(ec.SECP384R1()), "P-256"),
    (lambda: rsa.generate_private_key(public_exponent=65537, key_size=1024), "2048"),
])
def test_weak_or_other_keys_are_refused(tmp_path, make, why):
    p = tmp_path / "k.pem"
    p.write_bytes(_pem(make()))
    with pytest.raises(K.KeyRefused, match=why):
        K.load(p)


def test_an_encrypted_or_garbage_key_is_refused_without_its_content(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    enc = tmp_path / "enc.pem"
    enc.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.BestAvailableEncryption(b"pw")))
    junk = tmp_path / "junk.pem"
    junk.write_text("not a key", encoding="utf-8")
    for p in (enc, junk, tmp_path / "missing.pem"):
        with pytest.raises(K.KeyRefused) as e:
            K.load(p)
        assert "BEGIN" not in str(e.value)


class _Resp:
    def __init__(self, body: dict):
        self.body = json.dumps(body).encode()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _capture(monkeypatch) -> list:
    sent = []

    def fake_urlopen(req, timeout=None):
        sent.append((req.full_url, urllib.parse.parse_qs(req.data.decode())))
        return _Resp({"access_token": "tok"})

    monkeypatch.setattr(Rc.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(Rc.guard, "read_response", lambda r: json.loads(r.body))
    return sent


def test_token_with_a_key_sends_an_assertion_and_no_secret(tmp_path, monkeypatch):
    sent = _capture(monkeypatch)
    p = tmp_path / "w.key"
    K.new(p)
    assert Rc.token("https://id.example", "home", "keyclerk-writer", key_file=str(p)) == "tok"
    url, form = sent[0]
    assert url == "https://id.example/realms/home/protocol/openid-connect/token"
    assert "client_secret" not in form and form["client_id"] == ["keyclerk-writer"]
    assert form["client_assertion_type"] == [K.CLIENT_ASSERTION_TYPE]
    assert _parts(form["client_assertion"][0])[1]["aud"] == "https://id.example/realms/home"
    Rc.token("http://localhost:8080", "home", "keyclerk-writer", key_file=str(p),
             audience="https://id.example/realms/home")
    assert _parts(sent[1][1]["client_assertion"][0])[1]["aud"] == "https://id.example/realms/home"


def test_token_with_a_secret_is_unchanged(monkeypatch):
    sent = _capture(monkeypatch)
    Rc.token("https://id.example", "home", "keyclerk-writer", "s3cret")
    assert sent[0][1]["client_secret"] == ["s3cret"] and "client_assertion" not in sent[0][1]
    with pytest.raises(Rc.Refused, match="neither"):
        Rc.token("https://id.example", "home", "keyclerk-writer")


def test_a_bad_key_file_is_a_refused_run(tmp_path, monkeypatch):
    _capture(monkeypatch)
    p = tmp_path / "bad.key"
    p.write_text("x", encoding="utf-8")
    with pytest.raises(Rc.Refused, match="PEM"):
        Rc.token("https://id.example", "home", "keyclerk-writer", key_file=str(p))


BASE = ["--config", "c", "--records", "r", "--keycloak", "https://id.example", "--realm", "home", "--state", "s"]


@pytest.mark.parametrize("extra, ok", [
    (["--secret-file", "w"], True),
    (["--key-file", "w"], True),
    ([], False),
    (["--secret-file", "w", "--key-file", "k"], False),
    (["--key-file", "w", "--reader-client", "keyclerk-reader", "--reader-key-file", "r"], True),
    (["--key-file", "w", "--reader-client", "keyclerk-reader", "--reader-secret-file", "r"], True),
    (["--key-file", "w", "--reader-client", "keyclerk-reader"], False),
    (["--key-file", "w", "--reader-client", "keyclerk-reader", "--reader-secret-file", "r", "--reader-key-file", "k"],
     False),
    (["--key-file", "w", "--reader-key-file", "k"], False),
    (["--key-file", "w", "--assertion-audience", "https://id.example/realms/home"], True),
    (["--secret-file", "w", "--assertion-audience", "https://id.example/realms/home"], False),
])
def test_the_command_line_takes_one_credential_per_client(extra, ok):
    argv = BASE + extra + ["--allow-unsigned"]
    if ok:
        Rc.parse(argv)
    else:
        with pytest.raises(SystemExit):
            Rc.parse(argv)
