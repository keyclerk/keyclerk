# SPDX-License-Identifier: EUPL-1.2
"""Write tests/conformance/lobby-crypto.json: the byte-level formats the Go lobby (cmd/keyclerk-lobby) and the Python
homes must agree on (decision 0036, answer Q3): canonical JSON, sealed objects (keyclerk.edge seal and unseal) and the
kc-relay-v1 envelope (keyclerk.relay), each with the answers Python gives, refusals included. Deterministic: fixed keys,
fixed ephemeral keys and nonces, so the file changes only when a format does.

    python tools/gen_lobby_conformance.py
"""
import base64
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from keyclerk import edge as E  # noqa: E402
from keyclerk import relay as R  # noqa: E402

OUT = ROOT / "tests" / "conformance" / "lobby-crypto.json"
SIGN_SEED = bytes(range(32))                      # a fixed Ed25519 key: signatures are deterministic
OTHER_SEED = bytes(range(32, 64))
HOME_SEED = bytes(range(64, 96))                  # the home's X25519 key
EPH_SEED = bytes(range(96, 128))
NONCE = bytes(range(12))


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def canon_cases() -> list[dict]:
    """Bytes and whether keyclerk.edge._parse accepts them."""
    raws = {
        "sorted, compact": b'{"a":1,"b":"x"}',
        "unicode kept as it is": '{"name":"Zoë ☃"}'.encode("utf-8"),
        "control character escaped": b'{"a":"x\\u0001y"}',
        "unsorted keys": b'{"b":1,"a":2}',
        "a space": b'{"a": 1}',
        "a float": b'{"a":1.5}',
        "a negative number": b'{"a":-1}',
        "above 2^53-1": b'{"a":9007199254740992}',
        "a duplicate key": b'{"a":1,"a":1}',
        "unicode escaped needlessly": b'{"a":"\\u00e9"}',
        "a list at the top": b"[1]",
        "not UTF-8": b'{"a":"\xff"}',
        "nested": b'{"a":{"b":[1,true,null,"c"]}}',
    }
    out = []
    for name, raw in raws.items():
        try:
            E._parse(raw)
            ok, err = True, ""
        except ValueError as x:
            ok, err = False, str(x)
        out.append({"name": name, "bytes": b64(raw), "ok": ok, "error": err})
    return out


def seal_cases() -> dict:
    key = Ed25519PrivateKey.from_private_bytes(SIGN_SEED)
    other = Ed25519PrivateKey.from_private_bytes(OTHER_SEED)
    pub = E.public_hex(key)
    obj = {"home": "home-a", "entry": "visitors", "n": 3, "list": ["x", "é"], "nested": {"ok": True, "none": None}}
    good = E.seal(key, obj, "kc-lobby-entry-v1")
    refusals = []

    def refuse(name, sealed, fmt="kc-lobby-entry-v1", pinned=pub):
        try:
            E.unseal(sealed, pinned, fmt)
            raise SystemExit(f"{name}: Python accepted it")
        except ValueError as x:
            refusals.append({"name": name, "sealed": sealed, "pinned": pinned, "format": fmt, "error": str(x)})

    refuse("another key", E.seal(other, obj, "kc-lobby-entry-v1"))
    refuse("another format", good, fmt="kc-lobby-status-v1")
    refuse("an extra field", {**good, "x": 1})
    refuse("a flipped signature", {**good, "signature": ("0" if good["signature"][0] != "0" else "1") + good["signature"][1:]})
    raw = base64.b64decode(good["bytes"])
    refuse("base64 without padding", {**good, "bytes": good["bytes"].rstrip("=")} if good["bytes"].endswith("=")
           else {**good, "bytes": good["bytes"] + "="})
    spaced = json.dumps(json.loads(raw), sort_keys=True).encode("utf-8")      # canonical but for the spaces
    refuse("signed bytes with spaces", {**good, "bytes": b64(spaced), "signature": key.sign(spaced).hex()})
    return {"seed_hex": SIGN_SEED.hex(), "public_hex": pub, "key_id": E.key_id(pub), "format": "kc-lobby-entry-v1",
            "object": obj, "sealed": good, "refusals": refusals}


def relay_cases() -> dict:
    home = X25519PrivateKey.from_private_bytes(HOME_SEED)
    rpk = home.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    eph = X25519PrivateKey.from_private_bytes(EPH_SEED)
    epk = eph.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    context = "kc-lobby-request-v1|r-0123456789abcdef"
    plain = json.dumps({"entry": "visitors", "address": "zoe@example.org"}, sort_keys=True).encode("utf-8")
    key = R._key(eph.exchange(home.public_key()), epk, rpk, context)
    ct = AESGCM(key).encrypt(NONCE, plain, context.encode("utf-8"))
    env = {"format": R.FORMAT, "epk": R.b64e(epk), "nonce": R.b64e(NONCE), "ct": R.b64e(ct), "context": context}
    assert R.decrypt(HOME_SEED, env) == plain
    refusals = []

    def refuse(name, e):
        try:
            R.check(e)
            R.decrypt(HOME_SEED, e)
            ok = True
        except Exception as x:                    # noqa: BLE001 - Python's answer, whatever the exception
            ok, err = False, f"{type(x).__name__}: {x}"
        if ok:
            refusals.append({"name": name, "envelope": e, "python_accepts": True})
        else:
            refusals.append({"name": name, "envelope": e, "python_accepts": False, "error": err})

    refuse("another context", {**env, "context": "kc-lobby-request-v1|r-other"})
    refuse("a flipped ciphertext byte", {**env, "ct": R.b64e(bytes([ct[0] ^ 1]) + ct[1:])})
    refuse("a low-order ephemeral key (all zero)", {**env, "epk": R.b64e(bytes(32))})
    refuse("an extra field", {**env, "x": "y"})
    refuse("padded base64url", {**env, "nonce": R.b64e(NONCE) + "=="})
    return {"home_private_hex": HOME_SEED.hex(), "home_public": R.b64e(rpk), "envelope": env,
            "plaintext_b64": b64(plain), "refusals": refusals,
            "note": "Go refuses everything Python refuses; where python_accepts is true Go may refuse too (stricter)"}


def main() -> int:
    data = {"about": "tools/gen_lobby_conformance.py; replayed by go/kccanon and tests/test_lobby_conformance.py",
            "canonical": canon_cases(), "seal": seal_cases(), "relay": relay_cases()}
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else OUT      # a test writes its own copy: others read this file
    out.write_text(json.dumps(data, indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
