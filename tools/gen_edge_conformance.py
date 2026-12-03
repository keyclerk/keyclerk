# SPDX-License-Identifier: EUPL-1.2
"""Write tests/conformance/edge.json: input and expected output pairs for the edge policy (decision 0014 point 6).

KeyClerk's tests evaluate every pair against keyclerk/policy/edge.wasm and ceiling.wasm; an edge agent runs the same
file against the module it received in a bundle, so the two cannot drift. Run it after changing edge.rego or
ceiling.rego, and commit the result.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))   # edge_verifier_vectors
from keyclerk import policy_wasm  # noqa: E402

L = {"lease_id": "L-1", "person": "idp:7c1f-ann", "target": "plc-ssh", "class": "privileged", "from": 1000, "until": 100000}
V = {"lease_id": "V-1", "person": "idp:7c1f-ann", "targets": ["plc-ssh"], "from": 1000, "until": 300000}
C = {"persons": ["idp:7c1f-ann"], "roles": ["operators"], "targets": ["plc-ssh"], "classes": ["low", "elevated"],
     "max_lease_hours": 8, "max_offline_hours": 72, "profile": "assured"}
CU = {**C, "unlock": {"persons": ["idp:7c1f-ann"], "roles": ["operators"], "targets": ["plc-ssh"], "max_minutes": 30,
                     "basic": False}}
UE = {"kind": "unlock", "person": "idp:1111-bo", "roles": ["operators"], "targets": ["plc-ssh"], "minutes": 15,
      "attested_profile": "assured"}
ADMIT = {"person": "idp:7c1f-ann", "target": "plc-ssh", "leases": [L], "visit_leases": [V], "revoked": []}

CASES = [
    ("edge", "settings", "the default settings", {}),
    ("edge", "admit", "a lease inside its window and horizon admits", {**ADMIT, "now": 2000, "issued": 1500, "visit_leases": []}),
    ("edge", "admit", "past the privileged horizon a lease no longer admits", {**ADMIT, "now": 9000, "issued": 1500, "visit_leases": []}),
    ("edge", "admit", "a visit lease admits in its own window", {**ADMIT, "now": 200000, "issued": 1500}),
    ("edge", "admit", "a revoked lease never admits", {**ADMIT, "now": 2000, "issued": 1500, "visit_leases": [], "revoked": ["L-1"]}),
    ("edge", "admit", "a start is judged on the earlier reading: a wall clock set forward opens nothing early (1.5)",
     {**ADMIT, "now": 1200, "now_start": 900, "issued": 1100, "visit_leases": []}),
    ("edge", "admit", "a visit lease's start is judged on the earlier reading too (1.5)",
     {**ADMIT, "leases": [], "now": 1200, "now_start": 900, "issued": 1100}),
    ("edge", "admit", "with the earlier reading past the start, the lease admits (1.5)",
     {**ADMIT, "now": 1200, "now_start": 1100, "issued": 1100, "visit_leases": []}),
    ("edge", "admit", "another person is not admitted", {**ADMIT, "person": "idp:0000-x", "now": 2000, "issued": 1500}),
    ("edge", "admit", "another target is not admitted", {**ADMIT, "target": "db", "now": 2000, "issued": 1500}),
    ("edge", "visit_window", "inside policy and ceiling", {"hours": 48, "max_offline_hours": 72}),
    ("edge", "visit_window", "longer than policy", {"hours": 96, "max_offline_hours": 200}),
    ("edge", "visit_window", "longer than the ceiling", {"hours": 48, "max_offline_hours": 24}),
    ("edge", "attestation", "PCR 7 at its baseline: assured", {"quote": {"pcrs": {"7": "0000000000000000000000000000000000000000000000000000000000000000"}}, "baseline": {"7": "0000000000000000000000000000000000000000000000000000000000000000"}, "ek_certified": False}),
    ("edge", "attestation", "PCR 7 moved: not assured", {"quote": {"pcrs": {"7": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}, "baseline": {"7": "0000000000000000000000000000000000000000000000000000000000000000"}, "ek_certified": True}),
    ("edge", "attestation", "PCR 7 not quoted: not assured", {"quote": {"pcrs": {"0": "0000000000000000000000000000000000000000000000000000000000000000"}}, "baseline": {"7": "0000000000000000000000000000000000000000000000000000000000000000"}, "ek_certified": True}),
    ("ceiling", "decision", "inside the ceiling", {"ceiling": C, "entry": {"kind": "lease", "person": "idp:7c1f-ann", "targets": ["plc-ssh"], "class": "low", "hours": 4}}),
    ("ceiling", "decision", "a role inside the ceiling", {"ceiling": C, "entry": {"kind": "lease", "person": "idp:1111-bo", "roles": ["operators"], "targets": ["plc-ssh"], "class": "low", "hours": 4}}),
    ("ceiling", "decision", "outside on every count", {"ceiling": C, "entry": {"kind": "lease", "person": "idp:0000-x", "targets": ["db"], "class": "privileged", "hours": 9}}),
    ("ceiling", "decision", "a visit on a basic attestation", {"ceiling": C, "entry": {"kind": "visit", "person": "idp:7c1f-ann", "targets": ["plc-ssh"], "hours": 24, "attested_profile": "basic"}}),
    ("ceiling", "decision", "a visit on an assured attestation", {"ceiling": C, "entry": {"kind": "visit", "person": "idp:7c1f-ann", "targets": ["plc-ssh"], "hours": 24, "attested_profile": "assured"}}),
    # edge protocol 1.7: phoned unlock, judged by the ceiling module (kind unlock); roles are the person's low-class leases
    ("ceiling", "decision", "an unlock without the ceiling's unlock rules", {"ceiling": C, "entry": UE}),
    ("ceiling", "decision", "an unlock for a named person", {"ceiling": CU, "entry": {**UE, "person": "idp:7c1f-ann", "roles": []}}),
    ("ceiling", "decision", "an unlock for a role", {"ceiling": CU, "entry": UE}),
    ("ceiling", "decision", "an unlock outside the persons and roles", {"ceiling": CU, "entry": {**UE, "roles": ["visitors"]}}),
    ("ceiling", "decision", "an unlock onto another target", {"ceiling": {**CU, "targets": ["plc-ssh", "db"]}, "entry": {**UE, "targets": ["db"]}}),
    ("ceiling", "decision", "an unlock longer than the rules allow", {"ceiling": CU, "entry": {**UE, "minutes": 45}}),
    ("ceiling", "decision", "an unlock without minutes", {"ceiling": CU, "entry": {k: v for k, v in UE.items() if k != "minutes"}}),
    ("ceiling", "decision", "an unlock without a target", {"ceiling": CU, "entry": {**UE, "targets": []}}),
    ("ceiling", "decision", "an unlock on a basic attestation", {"ceiling": CU, "entry": {**UE, "attested_profile": "basic"}}),
    ("ceiling", "decision", "an unlock on a basic attestation with consent", {"ceiling": {**CU, "unlock": {**CU["unlock"], "basic": True}}, "entry": {**UE, "attested_profile": "basic"}}),
]


def evaluate(policy: str, entry: str, inp: dict):
    return policy_wasm.load(policy).eval(f"keyclerk/{policy}/{entry}", inp)


def _key(n: int):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.from_private_bytes(bytes([n]) * 32)      # fixed keys: the vectors are reproducible


def raw_seal(key, sealed: dict, edit) -> dict:
    """A sealed object whose signed bytes were edited, then signed again: valid signature, malformed content."""
    import base64
    raw = edit(base64.b64decode(sealed["bytes"]))
    return {"bytes": base64.b64encode(raw).decode("ascii"), "signature": key.sign(raw).hex(), "key": sealed["key"],
            "key_id": sealed["key_id"]}


def reseal(key, sealed: dict, edit) -> dict:
    """The same bundle with its document edited and sealed again (canonical bytes, valid signature)."""
    import base64
    import json
    doc = edit(json.loads(base64.b64decode(sealed["bytes"])))
    raw = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return {"bytes": base64.b64encode(raw).decode("ascii"), "signature": key.sign(raw).hex(), "key": sealed["key"],
            "key_id": sealed["key_id"]}


def trailing_bits(b64: str) -> str:
    """The same bytes with a non-zero unused bit in the last base64 character (the bytes' length is not a multiple of
    three): lenient decoders accept it, a canonical check does not."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    body, pad = b64.rstrip("="), len(b64) - len(b64.rstrip("="))
    assert pad, "the bytes' length is a multiple of three: no unused bits"
    return body[:-1] + alphabet[alphabet.index(body[-1]) | 1] + "=" * pad


def verifier_cases() -> dict:
    """Bundles and the reference verifier's answers (keyclerk.edge.verify_bundle): an agent in any language checks
    the same bytes give the same verdicts. Keys are fixed seeds; never use them for anything else."""
    from datetime import datetime, timezone
    from keyclerk import edge as E
    bk, ok, other = _key(1), _key(2), _key(3)
    t0 = datetime(2026, 10, 23, 12, 0, tzinfo=timezone.utc)
    ceiling = {"format": E.CEILING_FORMAT, "edge": "edge-a", "serial": 2, "persons": ["idp:7c1f-ann"], "roles": [], "targets": ["plc-ssh"],
               "classes": ["low", "elevated", "privileged"], "max_lease_hours": 720, "max_offline_hours": 12, "profile": "assured",
               "remote_reach": "off", "ports": [22], "signed_at": "2026-10-23T10:00:00Z"}
    sig = E.seal_ceiling(ok, ceiling)                    # amendment 0014d: sealed by the officer
    lease = {"lease_id": "L-1", "person": "idp:7c1f-ann", "username": "ann", "target": "plc-ssh", "role": "operator", "class": "low",
             "roles": [], "from": "2026-10-23T11:00:00Z", "until": "2026-11-23T11:00:00Z"}
    hz = {"low": 168, "elevated": 24, "privileged": 1}
    pol = {"modules": {}, "release": None, "entrypoints": []}
    good = E.build_bundle("edge-a", 7, t0, hz, [lease], [], [], sig, pol, bk)
    pins = {"edge": "edge-a", "bundle_key": E.public_hex(bk), "officer_key": E.public_hex(ok), "release_key": None}
    padded = next(b for b in (E.build_bundle("edge-a", 7, t0, hz, [{**lease, "lease_id": "L-1" + "0" * i}], [], [], sig, pol, bk)
                              for i in range(3)) if b["bytes"].endswith("="))      # unused bits need padding
    cases = [
        ("a valid bundle", good, pins, {"serial": 6}, "2026-10-23T13:00:00Z"),
        ("a bundle for another edge", good, {**pins, "edge": "edge-b"}, {"serial": 6}, "2026-10-23T13:00:00Z"),
        ("an old serial", good, pins, {"serial": 7}, "2026-10-23T13:00:00Z"),
        ("issued in the future", good, pins, {"serial": 6}, "2026-10-23T11:00:00Z"),
        ("a wrong signer", E.build_bundle("edge-a", 7, t0, hz, [lease], [], [], sig, pol, other), pins, {"serial": 6}, "2026-10-23T13:00:00Z"),
        ("leases without a ceiling", E.build_bundle("edge-a", 7, t0, hz, [lease], [], [], None, pol, bk), pins, {"serial": 6}, "2026-10-23T13:00:00Z"),
        ("a ceiling older than the one held", good, pins, {"serial": 6, "ceiling_serial": 3}, "2026-10-23T13:00:00Z"),
        ("the ceiling caps a low lease at 12 hours offline", good, pins, {"serial": 6}, "2026-10-24T01:00:00Z"),
        # found while porting the verifier to Go: each is refused, none raises
        ("a fractional float in the signed bytes", raw_seal(bk, good, lambda s: s.replace(b'"serial":7', b'"serial":7.5')), pins, {"serial": 6}, "2026-10-23T13:00:00Z"),
        ("NaN in the signed bytes", raw_seal(bk, good, lambda s: s.replace(b'"serial":7', b'"serial":NaN')), pins, {"serial": 6}, "2026-10-23T13:00:00Z"),
        ("a bundle without horizons", E.seal(bk, {k: v for k, v in E.unseal(good, E.public_hex(bk), E.BUNDLE_FORMAT).items() if k not in ("horizons", "format", "key_id")}, E.BUNDLE_FORMAT), pins, {"serial": 6}, "2026-10-23T13:00:00Z"),
        ("a lease with a malformed until", reseal(bk, good, lambda d: {**d, "leases": [{**d["leases"][0], "until": "soon"}]}), pins, {"serial": 6}, "2026-10-23T13:00:00Z"),
        ("serial true in the signed bytes", reseal(bk, good, lambda d: {**d, "serial": True}), pins, {"serial": 0}, "2026-10-23T13:00:00Z"),
        ("issued with a one-digit hour", reseal(bk, good, lambda d: {**d, "issued": "2026-10-23T1:00:00Z"}), pins, {"serial": 6}, "2026-10-23T13:00:00Z"),
        ("an upper-case signature", {**good, "signature": good["signature"].upper()}, pins, {"serial": 6}, "2026-10-23T13:00:00Z"),
        ("base64 with non-zero trailing bits", {**padded, "bytes": trailing_bits(padded["bytes"])}, pins, {"serial": 6}, "2026-10-23T13:00:00Z"),
        ("an outer key_id that is not the pinned key's", {**good, "key_id": "0" * 16}, pins, {"serial": 6}, "2026-10-23T13:00:00Z"),
        ("a module named by a short hash, without a release key", E.build_bundle("edge-a", 7, t0, hz, [lease], [], [], sig,
            {"modules": {"edge": {"sha256": "0" * 63}}, "release": None, "entrypoints": []}, bk), pins, {"serial": 6}, "2026-10-23T13:00:00Z"),
        # edge protocol 1.4: the records head the bundle was cut from, echoed in the edge's report
        ("a bundle with its records head (1.4)", E.build_bundle("edge-a", 7, t0, hz, [lease], [], [], sig, pol, bk,
            records_head={"revision": 12, "size": 40, "head": "ab" * 32}), pins, {"serial": 6}, "2026-10-23T13:00:00Z"),
        ("a records head without its head (1.4)", E.build_bundle("edge-a", 7, t0, hz, [lease], [], [], sig, pol, bk,
            records_head={"revision": 12}), pins, {"serial": 6}, "2026-10-23T13:00:00Z"),
        ("a records head in upper-case hex (1.4)", E.build_bundle("edge-a", 7, t0, hz, [lease], [], [], sig, pol, bk,
            records_head={"revision": 12, "head": "AB" * 32}), pins, {"serial": 6}, "2026-10-23T13:00:00Z"),
        ("a null records head (1.4)", reseal(bk, good, lambda d: {**d, "records_head": None}), pins, {"serial": 6},
         "2026-10-23T13:00:00Z"),
        # edge protocol 1.6: what the signer left out and why; it informs, it never grants
        ("a bundle saying why a lease was dropped (1.6)", E.build_bundle("edge-a", 7, t0, hz, [lease], [], [], sig, pol, bk,
            dropped=[{"lease_id": "L-9", "why": ["longer than the ceiling's longest lease"]},
                     {"lease_id": None, "why": ["the edge's officer is not independent of the core: no leases"]}]),
         pins, {"serial": 6}, "2026-10-23T13:00:00Z"),
        ("a dropped entry without a reason (1.6)", reseal(bk, good, lambda d: {**d, "dropped": [{"lease_id": "L-9", "why": []}]}),
         pins, {"serial": 6}, "2026-10-23T13:00:00Z"),
        ("a dropped entry with another member (1.6)", reseal(bk, good, lambda d: {**d, "dropped": [
            {"lease_id": "L-9", "why": ["x"], "lease": {"person": "p"}}]}), pins, {"serial": 6}, "2026-10-23T13:00:00Z"),
        ("a reason past 200 characters (1.6)", reseal(bk, good, lambda d: {**d, "dropped": [{"lease_id": "L-9", "why": ["x" * 201]}]}),
         pins, {"serial": 6}, "2026-10-23T13:00:00Z"),
        ("a null dropped (1.6)", reseal(bk, good, lambda d: {**d, "dropped": None}), pins, {"serial": 6},
         "2026-10-23T13:00:00Z"),
        ("a bundle with the unlock limits (1.7)", reseal(bk, good, lambda d: {**d, "unlock_limits": {"max_minutes": 60,
                                                                                                    "per_hour": 3}}),
         pins, {"serial": 6}, "2026-10-23T13:00:00Z"),
        ("unlock limits past a day (1.7)", reseal(bk, good, lambda d: {**d, "unlock_limits": {"max_minutes": 1441,
                                                                                            "per_hour": 3}}),
         pins, {"serial": 6}, "2026-10-23T13:00:00Z"),
        ("unlock limits with another member (1.7)", reseal(bk, good, lambda d: {**d, "unlock_limits": {
            "max_minutes": 60, "per_hour": 3, "per_day": 9}}), pins, {"serial": 6}, "2026-10-23T13:00:00Z"),
        ("a null unlock_limits (1.7)", reseal(bk, good, lambda d: {**d, "unlock_limits": None}), pins, {"serial": 6},
         "2026-10-23T13:00:00Z"),
        # edge protocol 1.8 (#53): a rolling lease carries its membership's end; a window past it is refused
        ("a rolled window inside its membership's end (1.8)", reseal(bk, good, lambda d: {**d, "leases": [
            {**d["leases"][0], "until": "2026-10-24T11:00:00Z", "ends": "2026-11-23T11:00:00Z"}]}),
         pins, {"serial": 6}, "2026-10-23T13:00:00Z"),
        ("a rolled window past its membership's end (1.8)", reseal(bk, good, lambda d: {**d, "leases": [
            {**d["leases"][0], "until": "2026-10-24T11:00:00Z", "ends": "2026-10-24T10:00:00Z"}]}),
         pins, {"serial": 6}, "2026-10-23T13:00:00Z"),
        ("a malformed ends (1.8)", reseal(bk, good, lambda d: {**d, "leases": [{**d["leases"][0], "ends": "later"}]}),
         pins, {"serial": 6}, "2026-10-23T13:00:00Z"),
        # edge protocol 1.9: the officer binds a person's username; the bundle names a two-node edge's active node
        ("a lease with the username the officer bound (1.9)", reseal(bk, good, lambda d: {**d, "ceiling": E.seal_ceiling(
            ok, {**ceiling, "bindings": {"idp:7c1f-ann": {"username": "ann"}}})}), pins, {"serial": 6},
         "2026-10-23T13:00:00Z"),
        ("a lease with another username than the officer bound (1.9)", reseal(bk, good, lambda d: {
            **d, "ceiling": E.seal_ceiling(ok, {**ceiling, "bindings": {"idp:7c1f-ann": {"username": "mallory"}}})}),
         pins, {"serial": 6}, "2026-10-23T13:00:00Z"),
        ("a lease whose person key the officer did not bind (1.9)", reseal(bk, good, lambda d: {
            **d, "ceiling": E.seal_ceiling(ok, {**ceiling, "bindings": {"idp:7c1f-ann": {"keys": ["0" * 32]}}})}),
         pins, {"serial": 6}, "2026-10-23T13:00:00Z"),
        ("this node named active (1.9)", reseal(bk, good, lambda d: {**d, "active": {
            "node_key": "a1" * 8, "since": "2026-10-23T11:30:00Z"}}), {**pins, "node_key": "a1" * 8}, {"serial": 6},
         "2026-10-23T13:00:00Z"),
        ("another node named active: this one takes no lease (1.9)", reseal(bk, good, lambda d: {**d, "active": {
            "node_key": "b2" * 8, "since": "2026-10-23T11:30:00Z"}}), {**pins, "node_key": "a1" * 8}, {"serial": 6},
         "2026-10-23T13:00:00Z"),
        ("a malformed active (1.9)", reseal(bk, good, lambda d: {**d, "active": {"node_key": "a1"}}),
         {**pins, "node_key": "a1" * 8}, {"serial": 6}, "2026-10-23T13:00:00Z"),
    ]
    import edge_verifier_vectors                        # an edge implementation's vectors, verdicts from this checkout
    cases += edge_verifier_vectors.cases()
    out = []
    for name, sealed, p, st, now in cases:
        errs, applied = E.verify_bundle(sealed, p, st, datetime.strptime(now, E.ISO).replace(tzinfo=timezone.utc))
        out.append({"name": name, "sealed": sealed, "pins": p, "state": st, "now": now,
                    "expected": {"ok": not errs, "leases": [x["lease_id"] for x in applied.get("leases", [])],
                                 "visit_leases": [x["lease_id"] for x in applied.get("visit_leases", [])],
                                 "governed_roles": applied.get("governed_roles") if not errs else None,
                                 "dropped": applied.get("dropped") if not errs else None,
                                 "refused_by_ceiling": applied.get("refused_by_ceiling") if not errs else None,
                                 "standby": applied.get("standby") if not errs else None,
                                 "state": applied.get("state") if not errs else None}})
    return {"note": "verify_bundle(sealed, pins, state, now); ok means no errors; leases and visit_leases are the live "
                    "ids; state is what the edge stores after a bundle it accepts; governed_roles is the displayName list of an accepted "
                    "bundle's governed_roles, null when the bundle has none; dropped is an accepted bundle's dropped member as "
                    "carried (edge protocol 1.6), an empty list when it has none; refused_by_ceiling the lease ids the "
                    "ceiling refused; standby (edge protocol 1.9) true when the bundle names another node of the edge "
                    "active (pins.node_key is this node's enrolment key id), so no lease applies", "cases": out}


def ssh_line(kind: str, *fields: bytes, comment: str = "", blob_kind: str | None = None) -> str:
    """A public key line built from its wire fields (RFC 4251 strings): the type, then the fields. blob_kind puts
    another type inside the blob than the line names (a refusing case)."""
    import base64
    s = lambda b: len(b).to_bytes(4, "big") + b      # noqa: E731
    blob = s((blob_kind or kind).encode()) + b"".join(s(f) for f in fields)
    return " ".join(x for x in (kind, base64.b64encode(blob).decode(), comment) if x)


def site_pin_cases() -> list:
    """Edge protocol 1.7: the site key's pin. Fixed seed keys; never use them for anything else."""
    from datetime import datetime, timezone
    from keyclerk import edge as E
    from keyclerk import edge_relay as R
    site, officer, other = (E.Ed25519PrivateKey.from_private_bytes(bytes([b]) * 32) for b in (0x51, 0x4f, 0x6f))
    S, OK = E.public_hex(site), E.public_hex(officer)
    at = datetime(2026, 11, 30, 9, 0, tzinfo=timezone.utc)
    sign = lambda st, *ks: __import__("functools").reduce(lambda o, k: E.cosign(k, o, R.SITE_PIN_FORMAT), ks, st)  # noqa: E731
    good = sign(R.site_pin_statement("edge-a", S, OK, at), site, officer)
    return [{"name": n, "sealed": s, "edge": e, "site_key": S, "officer_key": OK} for n, s, e in (
        ("a pin the site key and the officer signed", good, "edge-a"),
        ("for another edge", good, "edge-b"),
        ("signed by the officer only", sign(R.site_pin_statement("edge-a", S, OK, at), officer), "edge-a"),
        ("signed by another key than the site key", sign(R.site_pin_statement("edge-a", S, OK, at), other, officer), "edge-a"),
        ("naming another site key", sign(R.site_pin_statement("edge-a", E.public_hex(other), OK, at), site, officer), "edge-a"),
        ("with another member", sign({**R.site_pin_statement("edge-a", S, OK, at), "note": "x"}, site, officer), "edge-a"))]


def unlock_binding_cases() -> tuple[list, list]:
    """the phoned-unlock binding, KeyClerk 0.29.1: the type of a key line read from its blob (ssh-ed25519, RFC 8709;
    sk-ssh-ed25519 and sk-ecdsa-sha2-nistp256, OpenSSH PROTOCOL.u2f, for an application starting "ssh:"), its
    fingerprint as the edge computes it from the key the person presents, and what a phoned unlock may be bound to.
    Fixed bytes and a fixed P-256 scalar; never use these keys for anything else."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from keyclerk import edge_records as ER
    ED, SK, EC = "ssh-ed25519", "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com"
    point = ec.derive_private_key(0x6b6579636c65726b2d636f6e666f726d616e63652d736b2d6563647361, ec.SECP256R1())         .public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    off_curve = b"" + bytes(range(1, 65))
    sk = ssh_line(SK, bytes(range(32)), b"ssh:", comment="ann@yubikey 5 nano")
    ecdsa = ssh_line(EC, b"nistp256", point, b"ssh:", comment="ann@yubikey bio")
    soft = ssh_line(ED, bytes(range(100, 132)), comment="ann@laptop")
    other = ssh_line(SK, bytes(range(200, 232)), b"ssh:", comment="eve@yubikey")
    relabelled = ssh_line(SK, bytes(range(100, 132)), blob_kind=ED, comment="ann@laptop")   # soft's blob, an sk label
    fp = {n: ER.ssh_fingerprint(k) for n, k in (("sk", sk), ("ecdsa", ecdsa), ("soft", soft), ("other", other))}
    good = (("sk-ssh-ed25519", sk), ("sk-ecdsa-sha2-nistp256", ecdsa), ("ssh-ed25519", soft))
    bad = (("not a key line", "ssh-ed25519 !!!"),
           ("a software key labelled as a hardware key", relabelled),
           ("an sk-ecdsa line whose blob is sk-ssh-ed25519", ssh_line(EC, bytes(range(32)), b"ssh:", blob_kind=SK)),
           ("a truncated sk-ecdsa blob", ssh_line(EC, b"nistp256", point)),
           ("an sk-ecdsa point off the curve", ssh_line(EC, b"nistp256", off_curve, b"ssh:")),
           ("an sk key for a web origin", ssh_line(SK, bytes(range(32)), b"https://example")),
           ("trailing bytes after the key", ssh_line(ED, bytes(range(32)), b"x")))
    prints = [{"name": n, "ssh_key": k} for n, k in good + bad]
    rows = [("the person's own hardware key, with a lease", [sk], fp["sk"], True),
            ("an sk-ecdsa hardware key, with a lease", [soft, ecdsa], fp["ecdsa"], True),
            ("another person's key", [sk], fp["other"], True),
            ("no enrolled key", [], fp["sk"], True),
            ("a software key", [soft], fp["soft"], True),
            ("a software key enrolled under a hardware key's label", [relabelled], fp["soft"], True),
            ("no lease for the target", [sk], fp["sk"], False),
            ("not a fingerprint", [sk], "SHA256:abc", True),
            ("an MD5 fingerprint", [sk], "MD5:aa:bb", True)]
    binding = [{"name": n, "live_keys": ks, "fingerprint": f, "holds_lease": hl} for n, ks, f, hl in rows]
    return prints, binding


def families() -> dict:
    """The families beside the bundle verifier (keyclerk/edge_conformance.py): the multi-signed statement, the sealed
    ceiling, the ended notice, kc-unlock-v2 codes, fetched modules. Fixed seed keys; never use them for anything else."""
    import base64
    from datetime import datetime, timezone
    from keyclerk import edge as E
    from keyclerk import edge_conformance as EC
    ok, n1, n2, other, bk = _key(2), _key(5), _key(6), _key(3), _key(1)
    OK_, N1, N2, OT = (E.public_hex(k) for k in (ok, n1, n2, other))
    st1 = E.officer_statement("edge-a", "idp:51aa-eva", OK_, [E.node(N1)])
    st2 = E.officer_statement("edge-a", "idp:51aa-eva", OK_, [E.node(N1), E.node(N2)])
    one = E.cosign(n1, E.cosign(ok, st1))
    two = E.cosign(n2, E.cosign(n1, E.cosign(ok, st2)))
    F = E.OFFICER_FORMAT
    statements = [
        ("officer and node, one node", one, [OK_, N1], F),
        ("officer and both nodes (the HA profile)", two, [OK_, N1, N2], F),
        ("a node's signature missing", E.cosign(ok, st2) | {}, [OK_, N1, N2], F),
        ("an extra signature", E.cosign(other, one), [OK_, N1], F),
        ("the same key twice", {**one, "signatures": one["signatures"] + one["signatures"][:1]}, [OK_, N1], F),
        ("a wrong key_id", {**one, "signatures": [{**s, "key_id": "0" * 16} for s in one["signatures"]]}, [OK_, N1], F),
        ("an upper-case signature", {**one, "signatures": [{**s, "signature": s["signature"].upper()} for s in one["signatures"]]},
         [OK_, N1], F),
        ("non-canonical bytes signed by all", (lambda raw: {"bytes": base64.b64encode(raw).decode(), "signatures": sorted(
            [{"key": E.public_hex(k), "key_id": E.key_id(E.public_hex(k)), "signature": k.sign(raw).hex()} for k in (ok, n1)],
            key=lambda s: s["key"])})(json.dumps({**st1}, sort_keys=True).encode()), [OK_, N1], F),
        ("another format", E.cosign(n1, E.cosign(ok, {**st1, "format": E.CEILING_FORMAT}, E.CEILING_FORMAT), E.CEILING_FORMAT),
         [OK_, N1], F),
        ("an extra member beside bytes and signatures", {**one, "note": "x"}, [OK_, N1], F),
    ]
    cdoc = {"edge": "edge-a", "serial": 2, "persons": ["idp:7c1f-ann"], "roles": [], "targets": ["plc-ssh"], "classes": ["low"],
            "max_lease_hours": 720, "max_offline_hours": 12, "profile": "assured", "remote_reach": "off", "ports": [22],
            "signed_at": "2026-10-23T10:00:00Z"}
    sc = E.seal_ceiling(ok, cdoc)
    unlock_rules = {"persons": ["idp:7c1f-ann"], "roles": [], "targets": ["plc-ssh"], "max_minutes": 30, "basic": False}
    ceilings = [
        ("a sealed ceiling", sc, "edge-a", OK_, 0),
        ("below the floor held", sc, "edge-a", OK_, 3),
        ("for another edge", sc, "edge-b", OK_, 0),
        ("sealed by another key", E.seal_ceiling(other, cdoc), "edge-a", OK_, 0),
        ("a member missing", E.seal_ceiling(ok, {k: v for k, v in cdoc.items() if k != "ports"}), "edge-a", OK_, 0),
        ("the bytes re-encoded with spaces", {**sc, "bytes": base64.b64encode(json.dumps(E.opened(sc), sort_keys=True).encode()).decode()},
         "edge-a", OK_, 0),
        ("with phoned-unlock rules (1.7)", E.seal_ceiling(ok, {**cdoc, "unlock": unlock_rules}), "edge-a", OK_, 0),
        ("phoned-unlock rules without a target", E.seal_ceiling(ok, {**cdoc, "unlock": {**unlock_rules, "targets": []}}),
         "edge-a", OK_, 0),
        ("phoned-unlock rules with an unknown member", E.seal_ceiling(ok, {**cdoc, "unlock": {**unlock_rules, "hours": 1}}),
         "edge-a", OK_, 0),
        ("an unknown member beside unlock", E.seal_ceiling(ok, {**cdoc, "relock": unlock_rules}), "edge-a", OK_, 0),
        ("rolling leases (1.8)", E.seal_ceiling(ok, {**cdoc, "rolling": True}), "edge-a", OK_, 0),
        ("rolling false: true or absent (1.8)", E.seal_ceiling(ok, {**cdoc, "rolling": False}), "edge-a", OK_, 0),
        ("rolling with no window (1.8)", E.seal_ceiling(ok, {**cdoc, "rolling": True, "max_lease_hours": 0}),
         "edge-a", OK_, 0),
        ("bindings of a username and a key (1.9)", E.seal_ceiling(ok, {**cdoc, "bindings": {
            "idp:7c1f-ann": {"username": "ann", "keys": ["0123456789abcdef" * 2]}}}), "edge-a", OK_, 0),
        ("a binding for someone the ceiling does not name (1.9)", E.seal_ceiling(ok, {**cdoc, "bindings": {
            "idp:nobody": {"username": "x"}}}), "edge-a", OK_, 0),
        ("a binding of an e-mail address (1.9)", E.seal_ceiling(ok, {**cdoc, "bindings": {
            "idp:7c1f-ann": {"email": "ann"}}}), "edge-a", OK_, 0),
        ("a binding key that is not a fingerprint (1.9)", E.seal_ceiling(ok, {**cdoc, "bindings": {
            "idp:7c1f-ann": {"keys": ["SHA256:abc"]}}}), "edge-a", OK_, 0),
    ]
    t = datetime(2026, 10, 24, 9, 0, tzinfo=timezone.utc)
    pins = {"edge": "edge-a", "bundle_key": E.public_hex(bk), "officer_key": OK_, "release_key": None}
    notice = E.ended_notice(bk, "edge-a", t, "decommissioned", [N1])
    ended = [
        ("this node's notice", notice, pins, N1),
        ("a notice for the other node's key", notice, pins, N2),
        ("a notice for another edge", E.ended_notice(bk, "edge-b", t, "decommissioned", [N1]), pins, N1),
        ("both nodes ended (the HA profile)", E.ended_notice(bk, "edge-a", t, "decommissioned", [N1, N2]), pins, N2),
        ("the v1 shape: no enrolment keys", E.seal(bk, {"edge": "edge-a", "ended": "2026-10-24T09:00:00Z", "reason": "x"},
                                                   E.ENDED_FORMAT), pins, N1),
        ("signed by another key", E.ended_notice(other, "edge-a", t, "decommissioned", [N1]), pins, N1),
    ]
    dp, ep = "1" * 63 + "7", "2" * 63 + "9"           # fixed P-256 scalars for the vectors only
    dpub, epub = (E.unlock_public(E.unlock_private(x)) for x in (dp, ep))
    nid = E.key_id(N1)
    u = {"desk_private": dp, "edge_private": ep, "desk_public": dpub, "edge_public": epub, "edge": "edge-a", "node": nid,
         "person": "idp:7c1f-ann", "fingerprint": "SHA256:abcdefghijklmnop", "target": "plc-ssh", "nonce": "n0nce0001",
         "minutes": 30}
    unlock = [
        ("a code both sides compute", u),
        ("another node gives another code", {**u, "node": E.key_id(N2)}),
        ("another nonce gives another code", {**u, "nonce": "n0nce0002"}),
        ("a field with a pipe is refused", {**u, "target": "plc|ssh"}),
        ("an unlock key that is not on the curve", {**u, "edge_public": E._b64u(b"\x04" + b"\x01" * 64)}),
    ]
    code_u = E.unlock_code(E.unlock_secret(E.unlock_private(dp), dpub, epub, "edge-a", nid), "edge-a", nid,
                           u["person"], u["fingerprint"], u["target"], u["nonce"], u["minutes"])
    receipts = [                                         # edge protocol 1.7: what the node shows once it granted
        ("the receipt both sides compute", {**u, "code": code_u}),
        ("another code gives another receipt", {**u, "code": "A" * 10}),
        ("another nonce gives another receipt", {**u, "nonce": "n0nce0002", "code": code_u}),
        ("a field with a pipe is refused", {**u, "target": "plc|ssh", "code": code_u}),
    ]
    rk = _key(7)
    RK = E.public_hex(rk)
    T = 1793102400                                       # fixed moment of the signed requests

    def req(name, path, method="GET", body=b"", signed_path=None, signed_body=None, key=rk, now=T):
        header = E.sign_request(key, "edge-a", method, signed_path or path, body if signed_body is None else signed_body,
                                seconds=T, nonce="bm9uY2Utb2YtdGhlLWNhc2U")
        return (name, {"edge": "edge-a", "method": method, "path": path, "body": base64.b64encode(body).decode(),
                       "seconds": T, "nonce": "bm9uY2Utb2YtdGhlLWNhc2U", "header": header, "public_key": RK, "now": now})
    bundle = "/api/v1/edge/bundle"
    requests = [
        req("a plain pull", bundle),
        req("a long-poll: after and wait are in the signed path", bundle + "?after=7&wait=55"),
        req("the wait changed after signing", bundle + "?after=7&wait=55", signed_path=bundle + "?after=7&wait=5"),
        req("the parameters reordered after signing", bundle + "?wait=55&after=7", signed_path=bundle + "?after=7&wait=55"),
        req("a report with a body", "/api/v1/edge/report", "POST", b'{"applied":[]}'),
        req("the body changed after signing", "/api/v1/edge/report", "POST", b'{"applied":[1]}',
            signed_body=b'{"applied":[]}'),
        req("signed by another key", bundle, key=_key(8)),
        req("the clock more than five minutes off", bundle, now=T + 301),
    ]
    wasm = b"\x00asm\x01\x00\x00\x00"
    import hashlib
    modules = [
        ("bytes matching the hash", wasm, hashlib.sha256(wasm).hexdigest()),
        ("bytes not matching the hash", wasm + b"\x00", hashlib.sha256(wasm).hexdigest()),
        ("not WebAssembly", b"\x7fELF", hashlib.sha256(b"\x7fELF").hexdigest()),
    ]
    nonce = "bm9uY2Utb2YtdGhlLWNhc2U"
    ann = "kc:" + "a" * 32

    address = "ann" + "@" + "example.org"           # inside the sealed bytes only: the vectors record its digest

    def answer(email=address, edge="edge-a", lease="L-example-0001", n=nonce, key=bk):
        return E.email_answer(key, edge, lease, ann, email, n, t)
    email = [
        ("the address for this lease and request", answer()),
        ("no verified address: null", answer(email=None)),
        ("an answer for another edge", answer(edge="edge-b")),
        ("an answer for another lease", answer(lease="L-example-0002")),
        ("an answer to another request (replayed)", answer(n="b3RoZXItcmVxdWVzdC1ub25jZQ")),
        ("signed by another key", answer(key=other)),
        ("not an address", answer(email="ann")),
        ("an ended notice is not an answer", notice),
    ]
    def clock(edge="edge-a", n=nonce, key=bk):
        return E.time_answer(key, edge, n, t)
    times = [
        ("the desk's time for this request, on time", clock(), 2),
        ("held back past the wait on the boot clock", clock(), 31),
        ("an answer for another edge", clock(edge="edge-b"), 2),
        ("an answer to another request (replayed)", clock(n="b3RoZXItcmVxdWVzdC1ub25jZQ"), 2),
        ("signed by another key", clock(key=other), 2),
        ("an e-mail answer is not a time answer", answer(), 2),
    ]
    hours = [
        ("exactly eight hours", "2026-10-23T10:00:00Z", "2026-10-23T18:00:00Z"),
        ("one second over eight hours", "2026-10-23T10:00:00Z", "2026-10-23T18:00:01Z"),
        ("eight hours and 59 minutes", "2026-10-23T10:00:00Z", "2026-10-23T18:59:00Z"),
        ("one minute", "2026-10-23T10:00:00Z", "2026-10-23T10:01:00Z"),
        ("a week", "2026-10-23T10:00:00Z", "2026-10-30T10:00:00Z"),
    ]
    verified = "2026-11-05T10:00:00Z"            # the last verified bundle: wall clock then, boot clock then 1000 s
    clocks = [
        ("honest clocks, an hour on", "2026-11-05T11:00:00Z", verified, 1000, 4600, True),
        ("the wall clock set back an hour: the boot clock wins", "2026-11-05T10:00:00Z", verified, 1000, 4600, True),
        ("the wall clock held at the last bundle for a day", "2026-11-05T10:00:00Z", verified, 1000, 87400, True),
        ("the wall clock set forward a day: it stands, leases end early", "2026-11-06T11:00:00Z", verified, 1000, 4600,
         True),
        ("within the skew: the wall clock stands", "2026-11-05T10:56:00Z", verified, 1000, 4600, True),
        ("rebooted since the last bundle: nothing is live", "2026-11-05T11:00:00Z", verified, 1000, 30, False),
        ("no verified bundle in this boot", "2026-11-05T11:00:00Z", None, None, 30, True),
    ]
    def wake(h, wall, boot):                         # a wake h hours after the anchor: its wall clock and boot clock
        return {"wall": wall, "boot": boot}
    day = 86400
    ratchets = [
        ("honest clocks, hourly wakes for a day", verified, 1000,
         [wake(i, f"2026-11-05T{10 + i:02d}:00:00Z", 1000 + 3600 * i) for i in range(1, 6)],
         {"wall": "2026-11-05T16:00:00Z", "boot": 1000 + 3600 * 6}),
        ("the boot clock frozen a day while the wall stays honest, then thawed, then the wall set back a day", verified,
         1000, [wake(0, "2026-11-05T16:00:00Z", 1000), wake(0, "2026-11-05T22:00:00Z", 1000),
                wake(0, "2026-11-06T10:00:00Z", 1000), wake(0, "2026-11-06T11:00:00Z", 1000 + 3600)],
         {"wall": "2026-11-05T12:00:00Z", "boot": 1000 + 7200}),
        ("the wall set back 4 minutes before every hourly wake: no lag accumulates", verified, 1000,
         [wake(i, f"2026-11-05T{9 + i:02d}:56:00Z", 1000 + 3600 * i) for i in range(1, 6)],
         {"wall": "2026-11-05T15:56:00Z", "boot": 1000 + 3600 * 6}),
        ("both clocks held back together: beyond what the edge can see (the stated limit)", verified, 1000,
         [wake(0, "2026-11-05T10:00:00Z", 1000), wake(0, "2026-11-05T10:00:00Z", 1000)],
         {"wall": "2026-11-05T10:00:00Z", "boot": 1000 + 0 * day}),
    ]
    starts = [                                     # (name, wall, signed_at, boot_at_signed, boot, same_boot)
        ("honest clocks: the earlier reading is the wall clock", "2026-11-05T12:00:00Z", "2026-11-05T10:00:00Z", 1000,
         1000 + 7200, True),
        ("the wall set forward a day: the start anchor plus the boot clock holds the start back", "2026-11-06T12:00:00Z",
         "2026-11-05T10:00:00Z", 1000, 1000 + 7200, True),
        ("the wall set forward and hourly wakes since: the ratchet raised its anchor, the start anchor did not",
         "2026-11-06T17:00:00Z", "2026-11-05T10:00:00Z", 1000, 1000 + 3600 * 7, True),
        ("the boot clock frozen: the start is delayed, never opened early", "2026-11-05T22:00:00Z",
         "2026-11-05T10:00:00Z", 1000, 1000, True),
        ("after a reboot, before verified time: nothing starts", "2026-11-05T12:00:00Z", "2026-11-05T10:00:00Z", 1000,
         50, False),
    ]
    base = {"applied_serial": 7, "attestation": {"profile": "basic"}, "drift": []}
    removal = {"lease_id": "L-example-0001", "system": "bastion-a", "at": "2026-11-04T09:30:00+01:00"}
    decl = {"product": "warpgate", "version": "0.30.1", "capabilities": ["expires_grants", "records_sessions"],
            "adapter": ["reads_hardening"]}
    reports = [
        ("a report of version 1.3", base),
        ("the records head echoed", {**base, "records_head": {"revision": 12, "size": 40, "head": "ab" * 32}}),
        ("a records head of a desk without the log", {**base, "records_head": {"revision": 12, "head": "ab" * 32}}),
        ("a records head without its revision", {**base, "records_head": {"head": "ab" * 32}}),
        ("a removal confirmed", {**base, "removals": [removal]}),
        ("a removal without a zone", {**base, "removals": [{**removal, "at": "2026-11-04T09:30:00"}]}),
        ("a removal after now", {**base, "removals": [{**removal, "at": "2026-11-04T13:00:00Z"}]}),
        ("a removal without its bastion", {**base, "removals": [{"lease_id": "L-example-0001", "at": removal["at"]}]}),
        ("a bastion declared", {**base, "bastion": decl}),
        ("a token this version does not know", {**base, "bastion": {**decl, "capabilities": ["records_sessions",
                                                                                           "a_later_token"]}}),
        ("a bastion without capabilities", {**base, "bastion": {"product": "warpgate", "version": "0.30.1"}}),
        ("an unknown report member", {**base, "note": "x"}),
        ("a node active by the witness (1.5)", {**base, "activation": {"by": "witness", "at": "2026-11-04T09:00:00Z"}}),
        ("a break-glass activation without its statement (1.5)",
         {**base, "activation": {"by": "break_glass", "at": "2026-11-04T09:00:00Z"}}),
        ("a node active on its own timer (1.5)", {**base, "activation": {"by": "timer", "at": "2026-11-04T09:00:00Z"}}),
    ]
    from datetime import timedelta
    from keyclerk import edge_relay as R
    ofk, rlk, other = _key(7), _key(8), _key(9)
    t0 = datetime(2026, 11, 5, 11, 0, tzinfo=timezone.utc)

    def cert(edges=("edge-a",), ops=R.OPERATIONS, key=ofk, days=7):
        return E.cosign(key, R.relay_certificate(E.public_hex(key), E.public_hex(rlk), list(edges), list(ops), 1, t0,
                                                 t0 + timedelta(days=days)), R.RELAY_FORMAT)
    c = cert()

    def tighten(ops, counter=1, parent=12, cert_=c, key=rlk):
        return E.seal(key, R.tightening(cert_, "edge-a", parent, counter, ops, t0 + timedelta(hours=1)), R.TIGHTEN_FORMAT)
    rpins = {"edge": "edge-a", "officer_key": E.public_hex(ofk)}
    rstate = {"serial": 12, "newest": "2026-11-05T11:30:00Z", "relay_counters": {}}
    applied = {"leases": [{"lease_id": "L-example-0001", "until": "2026-11-05T18:00:00Z"}], "visit_leases": []}
    revoke = [{"op": "revoke_lease", "lease_id": "L-example-0001"}]
    relays = [
        ("a certified relay revokes a lease", c, tighten(revoke), rstate),
        ("ends a lease earlier", c, tighten([{"op": "end_lease", "lease_id": "L-example-0001",
                                              "until": "2026-11-05T13:00:00Z"}]), rstate),
        ("ends a lease later: refused", c, tighten([{"op": "end_lease", "lease_id": "L-example-0001",
                                                    "until": "2026-11-06T00:00:00Z"}]), rstate),
        ("a lease the edge does not hold", c, tighten([{"op": "revoke_lease", "lease_id": "L-example-0009"}]), rstate),
        ("an operation the certificate does not allow", cert(ops=["revoke_lease"]),
         tighten([{"op": "suspend_edge"}], cert_=cert(ops=["revoke_lease"])), rstate),
        ("a certificate not from the pinned officer", cert(key=other), tighten(revoke, cert_=cert(key=other)), rstate),
        ("signed by another key than the certified relay key", c, tighten(revoke, key=other), rstate),
        ("made against an older parent bundle", c, tighten(revoke, parent=11), rstate),
        ("a counter at or below the last one", c, tighten(revoke, counter=2),
         {**rstate, "relay_counters": {E.public_hex(rlk): 2}}),
        ("a certificate expired in trusted time", cert(days=1), tighten(revoke, cert_=cert(days=1)),
         {**rstate, "newest": "2026-11-07T00:00:00Z"}),
        ("another edge's certificate", cert(edges=["edge-b"]), tighten(revoke, cert_=cert(edges=["edge-b"])), rstate),
    ]
    raw = {
        "statements": [{"name": n, "sealed": s, "required": r, "format": f} for n, s, r, f in statements],
        "ceilings": [{"name": n, "sealed": s, "edge": e, "officer_key": k, "floor": fl} for n, s, e, k, fl in ceilings],
        "ended": [{"name": n, "sealed": s, "pins": p, "enrolment_key": k} for n, s, p, k in ended],
        "unlock": [{"name": n, **c} for n, c in unlock],
        "unlock_receipt": [{"name": n, **c} for n, c in receipts],          # edge protocol 1.7
        "site_pin": site_pin_cases(),                                       # edge protocol 1.7
        "ssh_fingerprint": unlock_binding_cases()[0],
        "unlock_binding": unlock_binding_cases()[1],
        "module_bytes": [{"name": n, "wasm": base64.b64encode(w).decode(), "sha256": h} for n, w, h in modules],
        "requests": [{"name": n, **c} for n, c in requests],
        "email": [{"name": n, "sealed": s, "pins": pins, "lease_id": "L-example-0001", "nonce": nonce} for n, s in email],
        "ceiling_hours": [{"name": n, "from": a, "until": b} for n, a, b in hours],
        "rolling_window": [{"name": n, "hours": h, "now": nw, "start": s, "end": e} for n, h, nw, s, e in [   # 1.8
            ("a day's window, mid-step", 24, "2026-12-01T09:17:23Z", None, None),
            ("the same step, fifty minutes on", 24, "2026-12-01T10:07:23Z", None, None),
            ("just before the tick, inside the skew", 24, "2026-12-01T12:04:59Z", None, None),
            ("at the tick plus the skew", 24, "2026-12-01T12:05:00Z", None, None),
            ("an hour's window", 1, "2026-12-01T09:17:23Z", None, None),
            ("a membership started inside the step", 8, "2026-12-01T09:17:23Z", "2026-12-01T09:10:00Z", None),
            ("a membership ending inside the window", 8, "2026-12-01T09:17:23Z", None, "2026-12-01T11:00:00Z"),
        ]],
        "time": [{"name": n, "sealed": sl, "pins": pins, "nonce": nonce, "waited": w} for n, sl, w in times],
        "start_time": [{"name": n, "wall": w, "signed_at": sa, "boot_at_signed": bs, "boot": b, "same_boot": sb}
                       for n, w, sa, bs, b, sb in starts],
        "ratchet": [{"name": n, "anchor": an, "boot_at_anchor": ba, "wakes": ws, "now": nw} for n, an, ba, ws, nw in ratchets],
        "trusted_time": [{"name": n, "wall": w, "wall_at_verify": wv, "boot_at_verify": bv, "boot": b, "same_boot": sb}
                         for n, w, wv, bv, b, sb in clocks],
        "reports": [{"name": n, "body": b, "now": "2026-11-04T12:00:00Z"} for n, b in reports],
        "relays": [{"name": n, "cert": ce, "tighten": t, "pins": rpins, "state": st, "applied": applied,
                    "now": "2026-11-05T12:30:00Z", "release": {"serial": 5, "floor": 3}} for n, ce, t, st in relays],
    }
    from keyclerk import edge_relay as ER           # edge protocol 1.6, section 14: the site key's statements
    sk, nk = E.Ed25519PrivateKey.from_private_bytes(b"s" * 32), E.Ed25519PrivateKey.from_private_bytes(b"m" * 32)
    st0 = datetime(2026, 11, 5, 11, 0, tzinfo=timezone.utc)

    def site(purpose="promotion", edge="edge-a", hours=None, fmt=None, node=True):
        body = ER.site_statement(purpose, edge, E.public_hex(sk), E.public_hex(nk), st0, "no witness on site",
                                 st0 + timedelta(hours=hours) if hours else None)
        if fmt:
            body = {k: v for k, v in body.items() if k != "not_after"} | {"format": fmt}
        f = fmt or ER.site_format(purpose)
        sealed = E.cosign(sk, body, f)
        return E.cosign(nk, sealed, f) if node else sealed
    later = "2026-11-06T12:00:00Z"
    raw["site"] = [{"name": n, "sealed": sd, "site_key": E.public_hex(sk), "edge": "edge-a", "purpose": pu, "now": nw}
                   for n, sd, pu, nw in (
                       ("a promotion inside its window", site(), "promotion", "2026-11-05T12:00:00Z"),
                       ("a promotion after its not_after", site(), "promotion", later),
                       ("a promotion valid for more than a day", site(hours=48), "promotion", "2026-11-05T12:00:00Z"),
                       ("a 1.5 statement (kc-edge-site-v1) used as a promotion",
                        site(fmt=ER.SITE_FORMAT), "promotion", "2026-11-05T12:00:00Z"),
                       ("a provisional replacement (kc-edge-site-v1)", site("provisional"), "provisional", later),
                       ("another edge's promotion", site(edge="edge-b"), "promotion", "2026-11-05T12:00:00Z"),
                       ("signed by the site key without the node", site(node=False), "promotion",
                        "2026-11-05T12:00:00Z"))]
    notes = {"statements": "unseal_multi(sealed, required, format); ok, and what it says when ok",
             "ssh_fingerprint": "a public key line's type read from its blob (key_type) and its OpenSSH SHA256 "
                                "fingerprint: SHA256: and the unpadded base64 of the key blob's SHA-256; null for both "
                                "when the blob is not a key of the type the line names (KeyClerk 0.29.1)",
             "site_pin": "a site key's pin (kc-edge-site-pin-v1, edge protocol 1.7): {edge, site_key, officer_key, at}, "
                         "signed by exactly the site key and the officer over the same bytes, for this edge, site key "
                         "and officer key: ok",
             "unlock_receipt": "the receipt a node shows once it granted from a phoned unlock code (edge protocol 1.7): "
                               "base32 of HMAC-SHA256 under the unlock secret over kc-unlock-v2-receipt and the unlock's "
                               "fields and the code, the first 6 characters; computed from either side as for unlock, "
                               "both equal expected.receipt, or both refuse (null)",
             "unlock_binding": "what a phoned unlock may be bound to (the phoned-unlock binding, KeyClerk 0.29.1): "
                               "bound, or the first of format, no_key, not_enrolled, software_key, no_lease, for the "
                               "person's live key lines, the request's fingerprint and whether they hold a lease for "
                               "the target at this edge now; the desk and the checking signer refuse unless bound",
             "ceilings": "check_ceiling(edge, officer_key, sealed, floor)", "ended": "verify_ended(sealed, pins, enrolment_key)",
             "unlock": "kc-unlock-v2: the node (edge_private, desk_public) and the desk (desk_private, edge_public) reach "
                       "the same code, or both refuse (code null)",
             "module_bytes": "verify_module(bytes, sha256)",
             "requests": "kc-edge-request-v2 (section 3): message is the bytes the edge signs, base64; ok is the desk's check "
                         "of the header against the request as received (method, path with its query, body), the pinned "
                         "key and the moment now (unix seconds); the query is signed exactly as sent",
             "reports": "edge protocol 1.4: whether the desk accepts a report body (section 7) at the moment now, and the "
                        "bastion declaration it keeps: tokens it knows as capabilities and adapter, the rest as "
                        "unknown, never refused",
             "site": "edge protocol 1.6, section 14: verify_site(sealed, site_key, edge, purpose, now): a provisional "
                     "replacement is kc-edge-site-v1; a promotion is kc-edge-site-v2 with not_after, after at and at "
                     "most 24 hours later, refused once now passes it",
             "relays": "edge protocol 1.5, section 14: verify_tighten(cert, tighten, pins, state, applied, now, release):"
                       " ok, and the state the edge stores after a tightening it applies",
             "rolling_window": "edge protocol 1.8 (#53): roll_window(hours, now, start, end): step = "
                               "hours * 3600 // 2 seconds; tick = the latest multiple of step since the epoch at or "
                               "before now - 300 s; from = max(start, tick), until = min(from + hours, end); start and "
                               "end null when absent. The same window for every cut between two ticks",
             "ceiling_hours": "edge protocol 1.4: the hours the ceiling policy judges a lease or visit lease by, "
                              "from its from (or the moment of the cut) to its until: whole hours rounded up, at "
                              "least one",
             "ratchet": "edge protocol 1.5, section 1: from an anchor and the boot clock at it, each wake (wall, boot) "
                        "records ratchet(anchor, boot_at_anchor, boot, wall), the later raw reading; then the anchor "
                        "and trusted_time at now (same boot)",
             "start_time": "edge protocol 1.5, section 1: start_time(wall, signed_at, boot_at_signed, boot, same_boot): "
                           "the earlier reading on which starts are judged (admit's now_start), from the start anchor, "
                           "verified time only (the newest bundle's issue time or the desk's time answer) and the boot "
                           "clock at its arrival; never the ratchet's anchor; null after a reboot until verified time",
             "time": "edge protocol 1.5, section 1: verify_time(sealed, pins, nonce, waited): the desk's time for one "
                     "signed request of this edge (its nonce), arrived within 30 seconds of the request on the edge's "
                     "boot clock (waited, seconds); ok, and the issued time it anchors on after a reboot",
             "trusted_time": "edge protocol 1.5, section 1: the moment an edge acts on, from its wall clock, the trusted "
                             "time it recorded and its boot clock (seconds, counting suspend) at its last verified "
                             "bundle, the boot "
                             "clock now, and whether it is the same boot; skew 300 s. live is false when no bundle "
                             "verified in this boot: nothing is live until a fresh one does",
             "email": "verify_email(sealed, pins, lease_id, nonce), edge protocol 1.3: ok, and email_sha256, the sha256 hex "
                      "of the address it gives (null when ok with no address, or when refused); nonce is the nonce of the "
                      "edge's own signed request the answer is for"}
    out = {}
    for fam, cases in raw.items():
        for c in cases:
            c["expected"] = EC.verdict(fam, c)
        out[fam] = {"note": notes[fam], "cases": cases}
    return out


def build() -> dict:
    mods = {p: hashlib.sha256((ROOT / "keyclerk" / "policy" / f"{p}.wasm").read_bytes()).hexdigest() for p in ("edge", "ceiling")}
    cases = [{"policy": p, "entrypoint": f"keyclerk/{p}/{e}", "name": n, "input": i, "expected": evaluate(p, e, i)}
             for p, e, n, i in CASES]
    return {"format": "kc-conformance-v1", "modules": mods,
            "note": "evaluate each input against the module named; the result must equal expected (sets as sorted lists)",
            "cases": cases, "verifier": verifier_cases(), **families()}


def main() -> int:
    out = ROOT / "tests" / "conformance" / "edge.json"
    out.write_text(json.dumps(build(), indent=1, sort_keys=True, default=sorted) + "\n", encoding="utf-8", newline="\n")
    print(out.relative_to(ROOT), len(CASES), "cases")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
