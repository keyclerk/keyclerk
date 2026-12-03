# SPDX-License-Identifier: EUPL-1.2
"""Edges in the records (decision 0014 points 1, 5 and 7): what makes an edge, a person key and a visit lease valid.

Each is a governed change: an edge is enrolled by the root with the security officer's key; a person key is registered
by the person with a second key from the security officer or a named approver; a visit lease takes a second key from
the security officer or a named approver. The edge's officer is never a core administrator.
"""
from __future__ import annotations

import base64
import hashlib
import re
from datetime import datetime, timezone

from keyclerk import delegation as D

HEX64 = re.compile(r"[0-9a-f]{64}")
SSH_KEY = re.compile(r"(ssh-ed25519|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) "
                     r"[A-Za-z0-9+/=]{40,800}( [ -~]{0,80})?")
FIDO_SSH = ("sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com")   # a hardware key that proves presence
EDGE_KINDS = (("edges", "edge_id"), ("person_keys", "key_id"), ("edge_visit_leases", "lease_id"))


def _ts(v) -> datetime:
    return D._ts(v)


def _ended(doc: dict, rid: str, at: datetime) -> bool:
    return bool(D._revs(doc, rid, at))


SITE_PIN_FROM = datetime(2026, 11, 30, tzinfo=timezone.utc)   # 1.7: a site key set from here carries its pin;
                                                               # earlier ones came from a signed-YAML store


FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")      # OpenSSH: SHA256: and the unpadded base64 of 32 bytes


def _strings(blob: bytes) -> list[bytes] | None:
    """An SSH wire blob as its length-prefixed strings (RFC 4251 section 5), or None when a length runs past the end."""
    out, i = [], 0
    while i < len(blob):
        if i + 4 > len(blob):
            return None
        n = int.from_bytes(blob[i:i + 4], "big")
        if i + 4 + n > len(blob):
            return None
        out.append(blob[i + 4:i + 4 + n])
        i += 4 + n
    return out


def _ssh_application(app: bytes) -> bool:
    """A FIDO key made for SSH: OpenSSH makes and uses sk keys only for an application starting "ssh:"; one made for a
    web origin is a WebAuthn credential, not an SSH key."""
    return app.startswith(b"ssh:") and len(app) <= 256


def ssh_key_type(ssh_key: str | None) -> str | None:
    """The type of a public key line, read from its blob, not from its label; None unless the blob parses as the type
    the line names: ssh-ed25519 (RFC 8709: type, 32-byte key); sk-ssh-ed25519 (PROTOCOL.u2f: type, 32-byte key,
    application); sk-ecdsa-sha2-nistp256 (type, "nistp256", a 65-byte uncompressed point on P-256, application);
    the application starts "ssh:".
    A software key relabelled as a hardware key, a truncated blob or trailing bytes is None."""
    parts = (ssh_key or "").split()
    if len(parts) < 2 or not SSH_KEY.fullmatch(" ".join(parts[:2])):
        return None
    try:
        s = _strings(base64.b64decode(parts[1], validate=True))
    except ValueError:
        return None
    if not s or s[0].decode("ascii", "replace") != parts[0]:
        return None
    kind = parts[0]
    if kind == "ssh-ed25519":
        return kind if len(s) == 2 and len(s[1]) == 32 else None
    if kind == "sk-ssh-ed25519@openssh.com":
        return kind if len(s) == 3 and len(s[1]) == 32 and _ssh_application(s[2]) else None
    if kind == "sk-ecdsa-sha2-nistp256@openssh.com":
        if len(s) != 4 or s[1] != b"nistp256" or len(s[2]) != 65 or s[2][0] != 4 or not _ssh_application(s[3]):
            return None
        from cryptography.hazmat.primitives.asymmetric import ec
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), s[2])     # on the curve
        except ValueError:
            return None
        return kind
    return None


def ssh_fingerprint(ssh_key: str | None) -> str | None:
    """The OpenSSH SHA256 fingerprint of a public key line ("ssh-ed25519 AAAA... comment"), as `ssh-keygen -l` shows
    it: SHA256: and the unpadded base64 of the key blob's SHA-256. None unless the line is a key of the type it names
    (ssh_key_type)."""
    parts = (ssh_key or "").split()
    if len(parts) < 2 or ssh_key_type(ssh_key) is None:
        return None
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except ValueError:
        return None
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def unlock_binding_errors(doc: dict, e: dict, person: str, target: str, fingerprint, at: datetime,
                      horizons: dict) -> list[str]:
    """Why a phoned unlock may not be bound to this key for this person and target (the phoned-unlock binding, 0.29.1): the
    fingerprint is one of the person's enrolled hardware keys (person_keys with an ssh_key, not ended), and the person
    holds a lease for that target at this edge now. Before this, the fingerprint was free text: whoever talked an
    approver into a code got their own key installed. Desk and checking signer both ask; the first reason is shown."""
    from keyclerk import edge_grants
    if D.person_rec(doc, person) is None:
        return ["that person is not in the records"]
    keys = [k["ssh_key"] for k in doc.get("person_keys", []) if D.same(doc, k["anchor"], person) and k.get("ssh_key")
            and not _ended(doc, k["key_id"], at)]
    leased = any(D.same(doc, x["person"], person) and x["target"] == target
                 for x in edge_grants.leases(doc, e, at, horizons))
    code = binding_verdict(keys, fingerprint, leased)
    return [] if code == "bound" else [BINDING_REASONS[code].format(target=target)]


BINDING_REASONS = {
    "format": "key_fingerprint: the hardware key's OpenSSH fingerprint, SHA256: and 43 base64 characters",
    "no_key": "that person has no enrolled hardware key with an SSH key: enrol one first (enrol_person_key)",
    "not_enrolled": "the key fingerprint is not one of that person's enrolled hardware keys: a code is bound only to the "
                    "person's own key",
    "software_key": "that key is a software key: a phoned unlock binds only a FIDO hardware key (sk-ssh-ed25519 or "
                    "sk-ecdsa-sha2-nistp256), which proves presence at the edge",
    "no_lease": "that person holds no lease for {target} at this edge now: a code opens only what they may use"}


def unlock_ceiling_errors(doc: dict, e: dict, ceiling: dict | None, person: str, target: str, minutes: int,
                          attested: str | None, at: datetime, horizons: dict) -> list[str]:
    """Edge protocol 1.7: the officer's sealed ceiling allows this phoned unlock (ceiling.rego, kind unlock), or the
    reasons it does not. The person's roles are those of their live low-class leases for the target: as for leases
    (decision 0014), a role admits only at the low class, because core administrators control group membership (red
    team A5, operator 2026-11-29). No ceiling, or one without unlock rules, allows none, and neither does an officer
    who is not independent of the core (0.30 review A6). The desk and the checking signer ask the same question; the edge
    asks it again, with the roles of the person's low-class leases for the target in the bundle it last verified, any
    window, never a revoked one (edge protocol 1.7, section 10): it can only refuse more."""
    if officer_errors(doc, e, at):
        return ["the edge's officer is not independent of the core: no phoned unlock"]
    if not ceiling:
        return ["no ceiling the officer signed is held for this edge: no phoned unlock"]
    from keyclerk import edge_grants, policy_wasm
    roles = sorted({r for x in edge_grants.leases(doc, e, at, horizons)
                    if D.same(doc, x["person"], person) and x["target"] == target and x.get("class") == "low"
                    for r in x.get("roles", [])})
    d = policy_wasm.ceiling({"ceiling": ceiling, "entry": {"kind": "unlock", "person": person, "roles": roles,
                                                           "targets": [target], "minutes": minutes,
                                                           "attested_profile": attested}})
    return [] if d["allow"] else sorted(d["refusals"])


def binding_verdict(live_keys: list[str], fingerprint, holds_lease: bool) -> str:
    """The binding decision on its own (conformance family unlock_binding): "bound", or the first reason, in this
    order: format, no_key, not_enrolled, software_key, no_lease. live_keys: the person's enrolled, not ended SSH key
    lines; holds_lease: the person holds a lease for the target at this edge now."""
    if not isinstance(fingerprint, str) or not FINGERPRINT.fullmatch(fingerprint):
        return "format"
    if not live_keys:
        return "no_key"
    match = [k for k in live_keys if ssh_fingerprint(k) == fingerprint]
    if not match:
        return "not_enrolled"
    if not any(ssh_key_type(k) in FIDO_SSH for k in match):    # the blob's type, never the label alone
        return "software_key"
    return "bound" if holds_lease else "no_lease"


def _second_key(doc: dict, approved_by: list, not_by: list, at: datetime) -> bool:
    """The security officer's key, or a named approver's, from someone who is none of not_by."""
    officer = (doc.get("root") or {}).get("officer")
    for a in approved_by or []:
        if any(D.same(doc, a, x) for x in not_by if x):
            continue
        if D.same(doc, a, officer) or D.named_approver(doc, a, at):
            return True
    return False


def _privileged_member(doc: dict, anchor: str, at: datetime) -> bool:
    for g in doc.get("groups", []):
        if D.effective_risk(doc, g["group_id"]) == "privileged" and any(
                D.same(doc, anchor, m) for m in D.effective_members(doc, g["group_id"], at)):
            return True
    return False


def officer_errors(doc: dict, e: dict, at: datetime) -> list[str]:
    """The edge's officer is independent of the core at `at`: never the root, the security officer or a member of a
    privileged group. Checked at enrolment, at every ceiling and at every bundle cut."""
    o, eid = e["officer"], e["edge_id"]
    officer = (doc.get("root") or {}).get("officer")
    if D.same(doc, o, D.root_at(doc, at)) or D.same(doc, o, officer) or _privileged_member(doc, o, at):
        return [f"{eid}: the edge's officer is never a core administrator (the root, the security officer or a member of a "
                "privileged group): a core administrator must not be able to widen an edge's ceiling"]
    return []


def edge_errors(doc: dict, e: dict) -> list[str]:
    from keyclerk import edge as E
    eid, t0, errs = e["edge_id"], _ts(e["at"]), []
    officer = (doc.get("root") or {}).get("officer")
    root = D.root_at(doc, t0)
    if not D.same(doc, e["by"], root):
        errs.append(f"{eid}: an edge is enrolled by the root trust owner of that time")
    if not _second_key(doc, [x for x in e.get("approved_by", []) if D.same(doc, x, officer)], [e["by"]], t0):
        errs.append(f"{eid}: enrolling an edge needs the security officer's key")
    if not (HEX64.fullmatch(e["enrolment_key"]) and HEX64.fullmatch(e["officer_key"])):
        errs.append(f"{eid}: keys are Ed25519 public keys, 64 hex characters")
    if e["enrolment_key"] == e["officer_key"]:
        errs.append(f"{eid}: the edge's enrolment key and its officer's key are different keys")
    o = e["officer"]
    if D.kind_of(doc, o) != "tenant":
        errs.append(f"{eid}: the edge's officer is a person of the organisation")
    errs += officer_errors(doc, e, t0)
    tpm, terrs = e.get("tpm"), []
    if tpm is not None:
        terrs = tpm_errors(eid, tpm)
        errs += terrs
    errs += unlock_key_errors(eid, e.get("unlock_key"))
    if e.get("site_key") and e["site_key"] in (e["enrolment_key"], e["officer_key"],
                                               (e.get("node2") or {}).get("enrolment_key")):
        errs.append(f"{eid}: the site key is a key of its own, never a node's or the officer's (decision 0027)")
    if e.get("site_key") and (e.get("site_pin") is not None or _ts(e["at"]) >= SITE_PIN_FROM):
        from keyclerk import edge_relay
        errs += [f"{eid}: {x}" for x in edge_relay.site_pin_errors(e.get("site_pin"), eid, e["site_key"], e["officer_key"])]
    nodes, nerrs = _nodes(eid, e, tpm if not terrs else None)
    errs += nerrs
    st = E.officer_statement(eid, o, e["officer_key"], nodes)
    errs += statement_errors(eid, e.get("statement"), st)
    if any(r.get("id") == eid and _ts(r["at"]) < t0 for r in doc.get("admin_revocations", [])):
        errs.append(f"{eid}: that edge id was ended before; an ended edge id is never used again: "
                    "enrol the machine under a new id")
    mine = node_keys(e) + ([e["site_key"]] if e.get("site_key") else [])
    others = set().union(*[keys_ever(doc, x["edge_id"]) for x in doc.get("edges", []) if x is not e])
    if any(k in others for k in mine) or len(set(node_keys(e))) != len(node_keys(e)):
        errs.append(f"{eid}: an enrolment key serves one edge (0.30 review B3: never a key another edge has held)")
    cust = e.get("custodians") or []
    if cust and (len({D.person_rec(doc, c) and D.person_rec(doc, c)["person"] for c in cust}) < 2
                 or any(D.kind_of(doc, c) != "tenant" for c in cust)):
        errs.append(f"{eid}: escrow custodians are at least two different people of the organisation")
    cat = {c["entitlement"] for c in doc.get("catalogue", [])}
    for t in e.get("targets", []):
        if t["entitlement"] not in cat:
            errs.append(f"{eid}: target {t['target']} names an entitlement not in the catalogue ({t['entitlement']})")
    if len({t["target"] for t in e.get("targets", [])}) != len(e.get("targets", [])):
        errs.append(f"{eid}: a target appears twice")
    return errs


def unlock_key_errors(rid: str, key) -> list[str]:
    if key is None:
        return []
    from keyclerk import edge as E
    try:
        E.load_unlock_public(key)
        return []
    except ValueError as x:
        return [f"{rid}: unlock_key: {x}"]


def statement_errors(rid: str, sealed, expected: dict) -> list[str]:
    """The statement the officer and each node of the edge signed over the same bytes (amendment 0014d) says exactly
    what the record holds: who signs what is checked over bytes, never over a document rebuilt here."""
    from keyclerk import edge as E
    if not isinstance(sealed, dict):
        return [f"{rid}: the statement the officer and the edge sign is missing (python -m keyclerk.edge_cli statement, "
                "then cosign by the officer and by the edge)"]
    good = E.multi_signers(sealed)
    errs = []
    if expected["officer_key"] not in good:
        errs.append(f"{rid}: the officer signs the statement with their own key (the root cannot choose it)")
    for n in expected["nodes"]:
        if n["enrolment_key"] not in good:
            errs.append(f"{rid}: the edge signs the statement with its enrolment key ({E.key_id(n['enrolment_key'])})")
    if errs:
        return errs
    try:
        body = E.unseal_multi(sealed, E.statement_signers(expected), E.OFFICER_FORMAT)
    except ValueError as x:
        return [f"{rid}: the statement: {x}"]
    if body != expected:
        diff = sorted(k for k in set(body) | set(expected) if body.get(k) != expected.get(k))
        return [f"{rid}: the signed statement is not this record's ({', '.join(diff)} differ): the officer and the edge "
                "sign what the records hold"]
    return []


def person_key_errors(doc: dict, k: dict) -> list[str]:
    kid, t0, errs = k["key_id"], _ts(k["at"]), []
    if not D.same(doc, k["by"], k["anchor"]):
        errs.append(f"{kid}: a person registers their own key")
    if D.person_rec(doc, k["anchor"]) is None:
        errs.append(f"{kid}: no such person")
    if not _second_key(doc, k.get("approved_by", []), [k["anchor"]], t0):
        errs.append(f"{kid}: registering a person key needs a second key from the security officer or a named approver")
    if k.get("user_verification") is not True:
        errs.append(f"{kid}: the authenticator must verify the user (PIN or biometric)")
    try:
        from keyclerk import relay
        relay.public_key(k["public_key"])
    except ValueError as x:
        errs.append(f"{kid}: public_key: {x}")
    if k.get("ssh_key") and (not SSH_KEY.fullmatch(k["ssh_key"]) or ssh_key_type(k["ssh_key"]) is None):
        errs.append(f"{kid}: ssh_key is an ssh-ed25519, sk-ssh-ed25519 or sk-ecdsa-sha2-nistp256 public key line whose "
                    "key is of the type it names")
    return errs


def visit_lease_errors(doc: dict, v: dict, horizon_hours: int) -> list[str]:
    lid, t0, t1, errs = v["lease_id"], _ts(v["from"]), _ts(v["until"]), []
    edges = {e["edge_id"]: e for e in doc.get("edges", [])}
    e = edges.get(v["edge"])
    if e is None:
        errs.append(f"{lid}: no such edge {v['edge']}")
    else:
        names = {t["target"] for t in e.get("targets", [])}
        if not set(v["targets"]) <= names:
            errs.append(f"{lid}: targets not on edge {v['edge']}: {', '.join(sorted(set(v['targets']) - names))}")
        if e.get("profile") != "assured":
            errs.append(f"{lid}: visit leases need an assured edge")
    if t1 <= t0:
        errs.append(f"{lid}: ends before it starts")
    elif (t1 - t0).total_seconds() > horizon_hours * 3600:
        errs.append(f"{lid}: a visit window longer than {horizon_hours} hours (set in edge.rego)")
    keys = [k for k in doc.get("person_keys", []) if D.same(doc, k["anchor"], v["person"]) and k.get("ssh_key")
            and not _ended(doc, k["key_id"], t0)]
    if not any(k["ssh_key"] == v["ssh_key"] for k in keys):
        errs.append(f"{lid}: the SSH key is not a registered key of that person")
    if not _second_key(doc, v.get("approved_by", []), [v["person"], v["by"]], t0):
        errs.append(f"{lid}: a visit lease needs a second key from the security officer or a named approver")
    return errs


def current(doc: dict, e: dict, at: datetime) -> dict:
    """An edge as it stands at `at`: its record with the latest rotation in force applied (decision 0014c)."""
    return _as_of(e, [r for r in doc.get("edge_rotations", []) if r["edge"] == e["edge_id"] and _ts(r["at"]) <= at])


def _as_of(e: dict, rots: list[dict]) -> dict:
    """An edge after these rotations, in the order they were applied."""
    if not rots:
        return e
    r = rots[-1]
    out = {**e, "enrolment_key": r["enrolment_key"], "officer": r["officer"], "officer_key": r["officer_key"],
           "unlock_key": r.get("unlock_key")}       # the rotation statement states the nodes whole (0014d)
    out.pop("node2", None)
    if r.get("node2"):
        out["node2"] = r["node2"]
    for x in rots:                                  # #18: the newest rotation that set a site key; else the enrolment's
        if x.get("site_key"):
            out["site_key"] = x["site_key"]
    return out


def keys_ever(doc: dict, edge_id: str) -> set[str]:
    """Every node and site key an edge has held, at enrolment and in each rotation (0.30 review B3, B4): none of them ever
    serves another edge. The officer's key is left out: one officer may serve many edges."""
    out = set()
    for x in [y for y in doc.get("edges", []) if y["edge_id"] == edge_id] + \
            [y for y in doc.get("edge_rotations", []) if y["edge"] == edge_id]:
        out |= {k for k in (x.get("enrolment_key"), (x.get("node2") or {}).get("enrolment_key"), x.get("site_key")) if k}
    return out


def node_keys(e: dict) -> list[str]:
    """The enrolment keys of an edge's nodes: one, or two for a high-availability edge (decision 0031)."""
    return [e["enrolment_key"]] + ([e["node2"]["enrolment_key"]] if e.get("node2") else [])


def _nodes(rid: str, rec: dict, tpm: dict | None) -> tuple[list[dict], list[str]]:
    """The nodes the officer's statement must state, and what is wrong with the second one."""
    from keyclerk import edge as E
    nodes = [E.node(rec["enrolment_key"], rec.get("unlock_key"), E.tpm_commitment(tpm) if tpm and not tpm_errors(rid, tpm) else None)]
    n2, errs = rec.get("node2"), []
    if n2:
        if not HEX64.fullmatch(str(n2.get("enrolment_key"))):
            errs.append(f"{rid}: the second node's enrolment key is an Ed25519 public key in hex")
        if n2.get("enrolment_key") in (rec.get("enrolment_key"), rec.get("officer_key")):
            errs.append(f"{rid}: each node has its own enrolment key, and neither is the officer's")
        errs += unlock_key_errors(rid, n2.get("unlock_key"))
        t2 = n2.get("tpm")
        if t2 is not None:
            errs += tpm_errors(rid, t2)
        nodes.append(E.node(n2["enrolment_key"], n2.get("unlock_key"), E.tpm_commitment(t2) if t2 and not tpm_errors(rid, t2) else None))
    return nodes, errs


def _new_keys_errors(doc: dict, rid: str, r: dict) -> list[str]:
    """What an enrolment requires of its keys and officer, for the keys and officer a rotation brings: two different
    keys, a person of the organisation as officer, and an enrolment key no other edge has ever used (decision 0014a)."""
    errs = []
    if not (HEX64.fullmatch(str(r.get("enrolment_key"))) and HEX64.fullmatch(str(r.get("officer_key")))):
        errs.append(f"{rid}: the enrolment and officer keys are Ed25519 public keys in hex")
    if r.get("enrolment_key") == r.get("officer_key"):
        errs.append(f"{rid}: the edge's enrolment key and its officer's key are different keys")
    if D.kind_of(doc, r.get("officer")) != "tenant":
        errs.append(f"{rid}: the edge's officer is a person of the organisation")
    used = {x["enrolment_key"] for x in doc.get("edges", []) if x["edge_id"] != r["edge"]} |            {x["enrolment_key"] for x in doc.get("edge_rotations", []) if x["edge"] != r["edge"]}
    if r.get("enrolment_key") in used:
        errs.append(f"{rid}: an enrolment key serves one edge")
    return errs


def node_end_errors(doc: dict, r: dict) -> list[str]:
    """One node of a two-node edge ended alone (0041 point 3): proposed by the root or the edge's officer, completed
    with the security officer's key, as a rotation; the node is named by its enrolment key id."""
    from keyclerk import edge as E
    rid, t0, errs = r["end_id"], _ts(r["at"]), []
    e = next((x for x in doc.get("edges", []) if x["edge_id"] == r["edge"]), None)
    if e is None:
        return [f"{rid}: no such edge {r['edge']}"]
    cur = current(doc, e, t0)
    if not cur.get("node2"):
        errs.append(f"{rid}: only a node of a two-node edge ends alone; end the edge itself")
    if r.get("node_key") not in {E.key_id(k) for k in node_keys(cur)}:
        errs.append(f"{rid}: node_key names one of the edge's enrolment keys by its id")
    officer = (doc.get("root") or {}).get("officer")
    if not (D.same(doc, r["by"], D.root_at(doc, t0)) or D.same(doc, r["by"], cur["officer"])):
        errs.append(f"{rid}: ending a node is proposed by the root or the edge's officer")
    if not _second_key(doc, [x for x in r.get("approved_by", []) if D.same(doc, x, officer)], [r["by"]], t0):
        errs.append(f"{rid}: ending a node needs the security officer's key")
    return errs


def rotation_errors(doc: dict, r: dict) -> list[str]:
    from keyclerk import edge as E
    rid, t0, errs = r["rotation_id"], _ts(r["at"]), []
    e = next((x for x in doc.get("edges", []) if x["edge_id"] == r["edge"]), None)
    if e is None:
        return [f"{rid}: no such edge {r['edge']}"]
    officer = (doc.get("root") or {}).get("officer")
    if not (D.same(doc, r["by"], D.root_at(doc, t0)) or D.same(doc, r["by"], current(doc, e, t0)["officer"])):
        errs.append(f"{rid}: a rotation is proposed by the root or the edge's officer")
    if not _second_key(doc, [x for x in r.get("approved_by", []) if D.same(doc, x, officer)], [r["by"]], t0):
        errs.append(f"{rid}: rotating an edge's keys needs the security officer's key")
    errs += _new_keys_errors(doc, rid, r)                 # the enrolment's own invariants hold for a rotation too
    tpm = e.get("tpm")
    errs += unlock_key_errors(rid, r.get("unlock_key"))
    nodes, nerrs = _nodes(rid, r, tpm)
    errs += nerrs
    if r.get("site_key"):
        from keyclerk import edge_relay
        errs += [f"{rid}: {x}" for x in edge_relay.site_pin_errors(r.get("site_pin"), r["edge"], r["site_key"], r["officer_key"])]
    n2 = (r.get("node2") or {}).get("enrolment_key")
    new = [k for k in (r.get("enrolment_key"), n2, r.get("site_key")) if k]
    others = set().union(*[keys_ever(doc, x["edge_id"]) for x in doc.get("edges", []) if x["edge_id"] != r["edge"]])
    if any(k in others for k in new):                     # 0.30 review B3: no key serves two edges, now or ever
        errs.append(f"{rid}: a key of this rotation is, or was, another edge's")
    before = [x for x in doc.get("edge_rotations", []) if x["edge"] == r["edge"]]
    before = before[:before.index(r)] if r in before else before
    held = {k for x in [e] + before for k in (x.get("enrolment_key"), (x.get("node2") or {}).get("enrolment_key"),
                                              x.get("site_key")) if k}
    now_held = _as_of(e, before)                          # the edge as it stood before this rotation
    in_force = set(node_keys(now_held)) | ({now_held["site_key"]} if now_held.get("site_key") else set())
    if any(k in held - in_force for k in new):            # 0.30 review B4: a retired key does not come back
        errs.append(f"{rid}: a key this edge retired comes back: a retired key may have been lost, so it never returns")
    site = r.get("site_key") or now_held.get("site_key")  # 0.30 review B2: the site key in force after this rotation
    if site and site in (r["enrolment_key"], r["officer_key"], n2):
        errs.append(f"{rid}: the site key is a key of its own, never a node's or the officer's (decision 0027)")
    if any(_ts(x["at"]) > t0 for x in before):            # 0.30 review B5: an older rotation never undoes a newer one
        errs.append(f"{rid}: a newer rotation of this edge was applied first: propose this one again")
    st = E.officer_statement(r["edge"], r["officer"], r["officer_key"], nodes, purpose="rotation")
    errs += statement_errors(rid, r.get("statement"), st)
    errs += [x.replace(e["edge_id"] + ":", rid + ":") for x in officer_errors(doc, {**e, "officer": r["officer"]}, t0)]
    return errs


def _end_of(doc: dict, rid: str, end: datetime) -> datetime:
    times = [_ts(r["at"]) for r in doc.get("admin_revocations", []) if r["id"] == rid]
    return min([end] + times)


def exclusion_errors(doc: dict) -> list[str]:
    """An exclusion names existing edges; no person holds two of its edges in overlapping windows, counting visit
    leases and direct memberships of groups that carry an edge's targets (access through rules and included groups
    is held apart when a bundle is derived, edge_grants.excluded)."""
    errs, edges = [], {e["edge_id"]: e for e in doc.get("edges", [])}
    ents = {eid: {t["entitlement"] for t in e.get("targets", [])} for eid, e in edges.items()}
    for x in doc.get("edge_exclusions", []):
        xid = x["exclusion_id"]
        missing = [eid for eid in x["edges"] if eid not in edges]
        if missing:
            errs.append(f"{xid}: no such edge {', '.join(missing)}")
            continue
        if any(r["id"] == xid for r in doc.get("admin_revocations", [])):
            continue
        since = _ts(x["at"])                             # X3: overlaps ended before the exclusion are history
        spans = []                                       # (person, edge, from, until, record id)
        for v in doc.get("edge_visit_leases", []):
            if v["edge"] in x["edges"]:
                spans.append((v["person"], v["edge"], _ts(v["from"]), _end_of(doc, v["lease_id"], _ts(v["until"])),
                              v["lease_id"]))
        groups = {g["group_id"]: {c.get("entitlement") for c in g.get("carries", [])} for g in doc.get("groups", [])}
        for m in doc.get("memberships", []):
            a = (m.get("member") or {}).get("anchor")
            if not a:
                continue
            for eid in x["edges"]:
                if groups.get(m["group"], set()) & ents[eid]:
                    spans.append((a, eid, _ts(m["start"]), _end_of(doc, m["membership_id"], _ts(m["end"])),
                                  m["membership_id"]))
        seen = set()
        spans = [(p, eid, max(t0, since), t1, rid) for p, eid, t0, t1, rid in spans if t1 > since]
        for i, (p, e1, a0, a1, r1) in enumerate(spans):
            for q, e2, b0, b1, r2 in spans[i + 1:]:
                if e1 != e2 and D.same(doc, p, q) and a0 < b1 and b0 < a1 and a0 < a1 and b0 < b1:
                    k = tuple(sorted((r1, r2)))
                    if k not in seen:
                        seen.add(k)
                        errs.append(f"{xid}: {r1} gives one person both {e1} and {e2}: its group carries a target "
                                    f"of each; split the targets over two groups" if r1 == r2 else
                                    f"{xid}: {r1} on {e1} and {r2} on {e2} give one person both edges at the same "
                                    f"time; end one, or let them not overlap")
    return errs


def check(doc: dict) -> list[str]:
    from keyclerk import policy_wasm
    errs = exclusion_errors(doc)
    for e in doc.get("edges", []):
        errs += edge_errors(doc, e)
    now_keys = [k for k in doc.get("person_keys", []) if not _ended(doc, k["key_id"], _ts(k["at"]))]
    for k in doc.get("person_keys", []):
        errs += person_key_errors(doc, k)
    seen_pub, active = {}, {}
    for k in now_keys:
        if k["public_key"] in seen_pub and not D.same(doc, seen_pub[k["public_key"]], k["anchor"]):
            errs.append(f"{k['key_id']}: the same public key is registered for another person")
        seen_pub.setdefault(k["public_key"], k["anchor"])
    keys = doc.get("person_keys", [])
    for i, k in enumerate(keys):                          # one active key per person: a newer one needs the old one ended
        others = [o for o in keys[:i] if D.same(doc, o["anchor"], k["anchor"]) and not _ended(doc, o["key_id"], _ts(k["at"]))]
        if others:
            errs.append(f"{k['key_id']}: one key per person: end {others[0]['key_id']} first")
        active[k["anchor"]] = k
    for r in doc.get("edge_rotations", []):
        errs += rotation_errors(doc, r)
    for r in doc.get("edge_node_ends", []):
        errs += node_end_errors(doc, r)
    ssh = {}
    for k in now_keys:                                   # an SSH key belongs to one person
        if k.get("ssh_key"):
            body = " ".join(k["ssh_key"].split()[:2])
            if body in ssh and not D.same(doc, ssh[body], k["anchor"]):
                errs.append(f"{k['key_id']}: that SSH key is registered for another person")
            ssh.setdefault(body, k["anchor"])
    if doc.get("edge_visit_leases"):
        hours = int(policy_wasm.edge("settings", {})["visit_max_hours"])
        for v in doc["edge_visit_leases"]:
            errs += visit_lease_errors(doc, v, hours)
    return errs


def tpm_errors(eid: str, tpm: dict) -> list[str]:
    """An edge's TPM record (decision 0016): an RSA EK and its fingerprint, a restricted AK fixed to its TPM, a PCR
    baseline. Whether the EK certificate chains to a manufacturer root is checked at activation, against the roots the
    deployment lists then."""
    import base64
    import binascii
    import re
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from keyclerk import attest as A
    errs = []
    try:
        ek = serialization.load_der_public_key(base64.b64decode(str(tpm.get("ek_public", "")), validate=True))
    except (binascii.Error, ValueError, TypeError):
        return [f"{eid}: tpm.ek_public is the endorsement key's SubjectPublicKeyInfo, base64 DER"]
    if not isinstance(ek, rsa.RSAPublicKey) or ek.key_size < 2048:
        errs.append(f"{eid}: tpm.ek_public is an RSA 2048 endorsement key (the TCG default template)")
    elif A.spki_sha256(ek) != str(tpm.get("ek_sha256", "")).lower():
        errs.append(f"{eid}: tpm.ek_sha256 is not the fingerprint of tpm.ek_public")
    try:
        A.check_ak(A.parse_public(base64.b64decode(str(tpm.get("ak_public", "")), validate=True)))
    except (A.AttestError, binascii.Error, ValueError) as x:
        errs.append(f"{eid}: tpm.ak_public: {x}")
    base = tpm.get("pcr_baseline")
    if not isinstance(base, dict) or not base or not all(
            str(k).isdigit() and 0 <= int(k) <= 23 and re.fullmatch(r"[0-9a-f]{64}", str(v).lower()) for k, v in base.items()):
        errs.append(f"{eid}: tpm.pcr_baseline maps PCR numbers (0 to 23) to 64 hex characters")
    if tpm.get("ek_cert") is not None:
        try:
            base64.b64decode(str(tpm["ek_cert"]), validate=True)
        except (binascii.Error, ValueError):
            errs.append(f"{eid}: tpm.ek_cert is the EK certificate, base64 DER")
    return errs
