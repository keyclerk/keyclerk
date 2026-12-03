# SPDX-License-Identifier: EUPL-1.2
"""The conformance families beside the bundle verifier (amendment 0014d, kc-unlock-v2, the ended notice), as they sit in
tests/conformance/edge.json: an agent in any language runs the same cases and must reach the same verdicts.

    statements  unseal_multi(sealed, required, format): ok, and what it says when ok
    ceilings    check_ceiling(edge, officer_key, sealed, floor): ok
    ended       verify_ended(sealed, pins, enrolment_key): ok
    unlock      the code from either side: the node with its key and the desk's public key, the desk with its key and
                the node's public key; both equal expected.code, or both refuse (expected.code null)
    module_bytes  verify_module(bytes, sha256): ok
    email       verify_email(sealed, pins, lease_id, nonce): ok, and sha256 of the address when ok (edge protocol 1.3)
    ssh_fingerprint  a key line's type read from its blob, and its OpenSSH SHA256 fingerprint; null for both when
                     the blob is not a key of the type the line names (KeyClerk 0.29.1)
    unlock_binding   what a phoned unlock may be bound to: bound or a reason code (the phoned-unlock binding, 0.29.1)
    site_pin    a site key's pin (kc-edge-site-pin-v1), signed by the site key and the officer: ok (edge protocol 1.7)
    unlock_receipt   the receipt a node shows after granting from a code, from either side as for unlock; both equal
                     expected.receipt, or both refuse (null) (edge protocol 1.7)
"""
from __future__ import annotations

import base64
import hashlib

from keyclerk import edge as E

FAMILIES = ("statements", "ceilings", "ended", "unlock", "module_bytes", "requests", "email", "ceiling_hours", "reports", "relays",
            "trusted_time", "time", "ratchet", "start_time", "site", "ssh_fingerprint", "unlock_binding", "unlock_receipt",
            "site_pin", "rolling_window")


def verdict(family: str, c: dict) -> dict:
    """What this checkout's reference says for one case."""
    if family == "statements":
        try:
            return {"ok": True, "says": E.unseal_multi(c["sealed"], c["required"], c["format"])}
        except ValueError:
            return {"ok": False, "says": None}
    if family == "ceilings":
        errs, _ = E.check_ceiling(c["edge"], c["officer_key"], c["sealed"], c["floor"])
        return {"ok": not errs}
    if family == "ended":
        errs, _ = E.verify_ended(c["sealed"], c["pins"], c["enrolment_key"])
        return {"ok": not errs}
    if family == "unlock":
        codes = []
        for own in ("edge_private", "desk_private"):
            try:
                secret = E.unlock_secret(E.unlock_private(c[own]), c["desk_public"], c["edge_public"], c["edge"], c["node"])
                codes.append(E.unlock_code(secret, c["edge"], c["node"], c["person"], c["fingerprint"], c["target"],
                                           c["nonce"], c["minutes"]))
            except ValueError:
                codes.append(None)
        return {"code": codes[0] if codes[0] == codes[1] else "the two sides differ"}
    if family == "site_pin":
        from keyclerk import edge_relay
        return {"ok": not edge_relay.site_pin_errors(c["sealed"], c["edge"], c["site_key"], c["officer_key"])}
    if family == "unlock_receipt":
        receipts = []
        for own in ("edge_private", "desk_private"):
            try:
                secret = E.unlock_secret(E.unlock_private(c[own]), c["desk_public"], c["edge_public"], c["edge"], c["node"])
                receipts.append(E.unlock_receipt(secret, c["edge"], c["node"], c["person"], c["fingerprint"], c["target"],
                                                 c["nonce"], c["minutes"], c["code"]))
            except ValueError:
                receipts.append(None)
        return {"receipt": receipts[0] if receipts[0] == receipts[1] else "the two sides differ"}
    if family == "requests":                     # kc-edge-request-v2: the bytes an edge signs, and the desk's verdict
        body = base64.b64decode(c["body"])
        message = E.request_message(c["edge"], c["method"], c["path"], c["seconds"], c["nonce"], body)
        try:
            E.check_request(c["header"], c["method"], c["path"], body,
                            lambda e: c["public_key"] if e == c["edge"] else None, E.Replay(), c["now"])
            ok = True
        except ValueError:
            ok = False
        return {"message": base64.b64encode(message).decode(), "ok": ok}
    if family == "email":
        errs, m = E.verify_email(c["sealed"], c["pins"], c["lease_id"], c["nonce"])
        email = m.get("email") if not errs else None     # by its digest: no address in a published file
        return {"ok": not errs, "email_sha256": hashlib.sha256(email.encode()).hexdigest() if email else None}
    if family == "reports":                      # what the desk accepts of a report (edge protocol 1.4)
        from keyclerk import desk, guard
        body = c["body"]
        try:
            if not isinstance(body, dict) or not set(body) <= desk.REPORT_FIELDS:
                raise guard.InputRejected("an unknown report member")
            _, _, bastion = desk._report_14(body, E._ts(c["now"]))
            desk._activation(body, E._ts(c["now"]))                # 1.5: the shape; its statement is section 14's
            return {"ok": True, "bastion": bastion}
        except guard.InputRejected:
            return {"ok": False, "bastion": None}
    if family == "relays":                       # edge protocol 1.5, section 14
        from keyclerk import edge_relay
        errs, eff = edge_relay.verify_tighten(c["cert"], c["tighten"], c["pins"], c["state"], c["applied"],
                                              E._ts(c["now"]), c.get("release"))
        return {"ok": not errs, "state": eff.get("state") if not errs else None}
    if family == "site":                         # edge protocol 1.6, section 14: the site key's statements
        from keyclerk import edge_relay
        try:
            edge_relay.verify_site(c["sealed"], c["site_key"], c["edge"], c["purpose"], E._ts(c["now"]))
            return {"ok": True}
        except ValueError:
            return {"ok": False}
    if family == "time":                         # edge protocol 1.5, section 1: the desk's time, for one request
        errs, m = E.verify_time(c["sealed"], c["pins"], c["nonce"], c["waited"])
        return {"ok": not errs, "issued": m.get("issued") if not errs else None}
    if family == "ratchet":                      # edge protocol 1.5, section 1: wakes, then the moment acted on
        anchor, at = E._ts(c["anchor"]), c["boot_at_anchor"]
        for w in c["wakes"]:
            anchor, at = E.ratchet(anchor, at, w["boot"], E._ts(w["wall"])), w["boot"]
        t = E.trusted_time(E._ts(c["now"]["wall"]), anchor, at, c["now"]["boot"], True)
        return {"anchor": anchor.strftime("%Y-%m-%dT%H:%M:%SZ"), "trusted": t["trusted"].strftime("%Y-%m-%dT%H:%M:%SZ")}
    if family == "start_time":                   # edge protocol 1.5, section 1: the earlier reading, for starts
        t = E.start_time(E._ts(c["wall"]), E._ts(c["signed_at"]) if c["signed_at"] else None, c["boot_at_signed"],
                         c["boot"], c["same_boot"])
        return {"start_now": t.strftime("%Y-%m-%dT%H:%M:%SZ") if t else None}
    if family == "trusted_time":                 # edge protocol 1.5, section 1
        t = E.trusted_time(E._ts(c["wall"]), E._ts(c["wall_at_verify"]) if c["wall_at_verify"] else None,
                           c["boot_at_verify"], c["boot"], c["same_boot"])
        return {"trusted": t["trusted"].strftime("%Y-%m-%dT%H:%M:%SZ"), "skewed": t["skewed"], "live": t["live"]}
    if family == "rolling_window":               # edge protocol 1.8 (#53)
        f, u = E.roll_window(c["hours"], E._ts(c["now"]), E._ts(c["start"]) if c["start"] else None,
                             E._ts(c["end"]) if c["end"] else None)
        return {"from": E._iso(f), "until": E._iso(u)}
    if family == "ceiling_hours":
        return {"hours": E.ceiling_hours(E._ts(c["from"]), E._ts(c["until"]))}
    if family == "module_bytes":
        return {"ok": not E.verify_module(base64.b64decode(c["wasm"]), c["sha256"])}
    if family == "ssh_fingerprint":
        from keyclerk import edge_records
        return {"key_type": edge_records.ssh_key_type(c["ssh_key"]), "fingerprint": edge_records.ssh_fingerprint(c["ssh_key"])}
    if family == "unlock_binding":
        from keyclerk import edge_records
        return {"verdict": edge_records.binding_verdict(c["live_keys"], c["fingerprint"], c["holds_lease"])}
    raise ValueError(f"no conformance family {family}")


def failures(doc: dict) -> list[str]:
    return [f"{fam}: {c['name']}" for fam in FAMILIES for c in doc.get(fam, {}).get("cases", [])
            if verdict(fam, c) != c["expected"]]


def count(doc: dict) -> int:
    return sum(len(doc.get(f, {}).get("cases", [])) for f in ("verifier",) + FAMILIES)
