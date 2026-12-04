# SPDX-License-Identifier: EUPL-1.2
"""Client keys for the reconciler's own broker clients: private_key_jwt (RFC 7523) instead of a shared secret.

With a key, the writer and the reader prove who they are with a client assertion signed by a private key that never
leaves the reconciler's host; the broker holds only the public key (the client's JWKS). No secret exists that a setup
client, a realm export or a backup of the broker could read.

    python -m keyclerk.clientkey new /etc/keyclerk/writer.key      # a P-256 key, written 0600, never overwritten
    python -m keyclerk.clientkey jwks /etc/keyclerk/writer.key     # the public JWKS for the client (jwks.string)

Keys: EC P-256 (ES256, the default) or RSA of 2048 bits or more (RS256), PEM, unencrypted (the file's permissions
protect it, as a secret file's do). The key id is the key's RFC 7638 thumbprint, so the JWKS and every assertion agree
without configuration. An assertion lives 60 seconds and is used once (a random jti).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from keyclerk import guard

ASSERTION_SECONDS = 60
MAX_KEY_BYTES = 16384
CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


class KeyRefused(Exception):
    """A client key file that cannot be used, with a reason safe to log (never the key)."""


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _int(n: int, size: int | None = None) -> str:
    return _b64(n.to_bytes(size or (n.bit_length() + 7) // 8, "big"))


def load(path) -> tuple[object, str]:
    """The private key in a PEM file and its JWS algorithm; refused when it is not P-256 or RSA >= 2048."""
    try:
        raw = guard.read_bounded(Path(path), MAX_KEY_BYTES).encode()
        key = serialization.load_pem_private_key(raw, password=None)
    except (OSError, ValueError, TypeError, guard.InputRejected):
        raise KeyRefused("the client key file does not read as an unencrypted PEM private key") from None
    if isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(key.curve, ec.SECP256R1):
        return key, "ES256"
    if isinstance(key, rsa.RSAPrivateKey) and key.key_size >= 2048:
        return key, "RS256"
    raise KeyRefused("the client key must be EC P-256 (ES256) or RSA of 2048 bits or more (RS256)")


def public_jwk(key) -> dict:
    """The public key as a JWK with its RFC 7638 thumbprint as kid."""
    pub = key.public_key()
    if isinstance(pub, ec.EllipticCurvePublicKey):
        n = pub.public_numbers()
        core = {"crv": "P-256", "kty": "EC", "x": _int(n.x, 32), "y": _int(n.y, 32)}
        alg = "ES256"
    else:
        n = pub.public_numbers()
        core = {"e": _int(n.e), "kty": "RSA", "n": _int(n.n)}
        alg = "RS256"
    kid = _b64(hashlib.sha256(json.dumps(core, separators=(",", ":"), sort_keys=True).encode()).digest())
    return {**core, "kid": kid, "use": "sig", "alg": alg}


def assertion(key, alg: str, client: str, audience: str, now: float | None = None) -> str:
    """A client assertion (RFC 7523 section 2.2): iss and sub the client, aud the broker, 60 seconds, a fresh jti."""
    now = int(time.time() if now is None else now)
    head = {"alg": alg, "typ": "JWT", "kid": public_jwk(key)["kid"]}
    claims = {"iss": client, "sub": client, "aud": audience, "jti": secrets.token_urlsafe(18),
              "iat": now, "nbf": now, "exp": now + ASSERTION_SECONDS}
    signing = (_b64(json.dumps(head, separators=(",", ":")).encode()) + "."
               + _b64(json.dumps(claims, separators=(",", ":")).encode())).encode()
    if alg == "ES256":
        r, s = decode_dss_signature(key.sign(signing, ec.ECDSA(hashes.SHA256())))
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    else:
        sig = key.sign(signing, padding.PKCS1v15(), hashes.SHA256())
    return signing.decode() + "." + _b64(sig)


def new(path) -> dict:
    """Write a new P-256 key to path (0600; an existing file is never overwritten); its public JWK."""
    p = Path(path)
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    return public_jwk(key)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="keyclerk.clientkey", description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("new", help="write a new P-256 key (0600) and print its public JWKS").add_argument("path")
    sub.add_parser("jwks", help="print the public JWKS of a key file").add_argument("path")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "new":
            if Path(a.path).exists():
                print(f"{a.path} exists: never overwritten; remove it first to replace the key", file=sys.stderr)
                return 2
            jwk = new(a.path)
        else:
            jwk = public_jwk(load(a.path)[0])
    except KeyRefused as e:
        print(str(e), file=sys.stderr)
        return 2
    print(json.dumps({"keys": [jwk]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
