# SPDX-License-Identifier: EUPL-1.2
"""One effective end (decision 0038 point 12, N28, N60): the only place the end of an access record is computed.

    effective_end(doc, store, kind, rec, at) -> datetime | None     the earliest bound, None when nothing bounds it
    bounds(doc, store, kind, rec, at) -> [(source, datetime)]       every bound found, for the approval page and tests

The earliest of: the record's own end; a lease's request, category cap, contract end and binding proofs' expiry; its
engagement's end, or its erasure (erased details count as ended at `at`, never as no end, 0038 point 4); the kind's
max_days from the engagement's start; a required end the record lacks (counted as `at`, review M1); the sponsor's
engagement end plus the shorter of the kind's sponsor_grace_days and the delegation's retire_grace_days (Q4); the
organisation's agreement_end; for a seat, its pool's end, its confirmation deadline with grace and the chain of the
sponsor's delegation the pool rests on (#28); the delegation chain's end plus its grace. The shortest bound wins. Not yet folded (later steps of slice 1a): the membership review
deadline and, during engagement_rule warn, the enforce date.
"""
from __future__ import annotations

from datetime import datetime, timedelta

from keyclerk.grants import _ts


def _end(rec: dict):
    v = rec.get("end") or rec.get("until")
    return _ts(v) if v else None


def _lease_bounds(rec: dict) -> list[tuple[str, datetime]]:
    from keyclerk import leases
    out = []
    if rec.get("requested_end"):
        out.append(("requested end", _ts(rec["requested_end"])))
    cat = (leases.rules().get("categories") or {}).get(rec.get("category"))
    if cat and rec.get("start"):
        out.append((f"{rec['category']} cap", _ts(rec["start"]) + timedelta(days=cat["max_days"])))
    if rec.get("contract_end"):
        out.append(("contract end", _ts(rec["contract_end"])))
    out += [("proof expiry", _ts(p["expiry"])) for p in rec.get("proofs") or [] if p.get("binds_lease") and p.get("expiry")]
    return out


NOT_ACCEPTED = "invitation not accepted"


def _activated(doc: dict, eid: str, at: datetime) -> bool:
    """An activation of this engagement made by `at` (0038 slice 1b); its rules are judged when it is signed."""
    return any(a["engagement"] == eid and _ts(a["at"]) <= at for a in doc.get("activations", []))


def _engagement_bounds(doc: dict, store, eid: str, at: datetime, invitation: bool = True) -> list[tuple[str, datetime]]:
    from keyclerk import delegation as D
    from keyclerk import engagements as G
    rec = next((e for e in doc.get("engagements", []) if e["engagement_id"] == eid), None)
    if rec is None:
        return [("engagement not in the records", at)]
    d = G.details(store, rec)
    if d is None:
        return [("engagement details erased or altered", at)]       # ended at the erasure, never endless
    kinds, out = G.kinds(doc), []
    k = kinds.get(d["kind"])
    if k is None:
        return [(f"unknown engagement kind {d['kind']}", at)]
    if invitation and d.get("accept_by") and not _activated(doc, eid, at):
        out.append((NOT_ACCEPTED, at))                           # slice 1b: no access before the person accepts
    if d.get("end"):
        out.append(("engagement end", _ts(d["end"])))
    elif k["end_required"]:
        out.append(("engagement end required but missing", at))     # review M1
    if k["max_days"]:
        out.append((f"{d['kind']} cap", _ts(d["start"]) + timedelta(days=k["max_days"])))
    org = next((o for o in doc.get("connected_organisations", []) if o.get("issuer") == d.get("organisation")), None)
    if org and org.get("agreement_end"):
        out.append(("organisation agreement end", _ts(org["agreement_end"])))
    if d.get("sponsor"):
        sponsor_end = _sponsor_end(doc, store, d["sponsor"], at)
        if sponsor_end is not None:
            grace = min(k["sponsor_grace_days"], D.R["retire_grace_days"])
            out.append(("sponsor's engagement end and grace", sponsor_end + timedelta(days=grace)))
    return out


def _sponsor_end(doc: dict, store, sponsor: str, at: datetime) -> datetime | None:
    """When the sponsor's last internal engagement ends; None when it has none on record (before the migration) or no
    end. A sponsor whose engagements are all erased or ended counts as ended at `at`."""
    from keyclerk import delegation as D
    from keyclerk import engagements as G
    mine = [e for e in doc.get("engagements", []) if D.same(doc, e["person"], sponsor)]
    if not mine:
        return None
    kinds, ends = G.kinds(doc), []
    for e in mine:
        d = G.details(store, e)
        if d is None or not kinds.get(d["kind"], {}).get("internal"):
            continue
        if not d.get("end"):
            return None                                              # an open internal engagement: no bound from it
        ends.append(_ts(d["end"]))
    return max(ends) if ends else at


def _seat_bounds(doc: dict, rec: dict, at: datetime) -> list[tuple[str, datetime]]:
    from keyclerk import seats
    under = rec.get("under") or ""
    if not under.startswith("pool:"):
        return []
    p = next((x for x in doc.get("seat_pools", []) if x["pool_id"] == under[5:]), None)
    if p is None:
        return [("pool not in the records", at)]
    return [("pool end", _ts(p["end"])),
            ("pool list confirmation", seats.confirm_due(doc, p, at) + timedelta(days=seats.setting(p, "confirm_grace_days"))),
            *_revoked(doc, p["pool_id"], "pool ended early"),                # review V8: the pool's early end
            *_chain_bounds(doc, {"under": p.get("under")}, at)]             # the sponsor's delegation the pool rests on


def _revoked(doc: dict, rid: str, label: str) -> list[tuple[str, datetime]]:
    """An early end under this id (an admin revocation, retire or revoke), as a bound (review V8)."""
    ts = [_ts(r["at"]) for r in doc.get("admin_revocations", []) if r["id"] == rid]
    return [(label, min(ts))] if ts else []


def _chain_bounds(doc: dict, rec: dict, at: datetime | None = None) -> list[tuple[str, datetime]]:
    """The delegation chain a record rests on, as D.chain_status judges it: a chain that does not reach the root is
    broken now (review V1); a link a compromised person made after the compromise ends then (V3); a retirement stops
    a link early, with grace (#28); a revocation for cause ends it at once."""
    from keyclerk import delegation as D
    under = rec.get("under") or rec.get("parent")
    if not under or under == "root" or str(under).startswith("pool:"):
        return []
    links = D.chain(doc, under)
    if not links or links[-1]["parent"] != "root":
        return [("delegation chain broken", at)] if at is not None else []
    out = []
    for d in links:
        revs = [r for r in doc.get("admin_revocations", []) if r["id"] == d["delegation_id"]]
        cause = [_ts(r["at"]) for r in revs if r.get("mode") == "revoke"]
        if cause:
            out.append(("delegation chain revoked", min(cause)))           # for cause: no grace
        if at is not None:
            bad = D.compromised_from(doc, d["by"], at)
            if bad is not None and _ts(d["start"]) >= bad:
                out.append(("delegation chain revoked", bad))              # V3: made by someone compromised
        stop = min([_ts(d["end"])] + [_ts(r["at"]) for r in revs])
        out.append(("delegation chain end and grace", stop + timedelta(days=D.R["retire_grace_days"])))
    t = min(x[1] for x in out)
    return [next(x for x in out if x[1] == t)]


def bounds(doc: dict, store, kind: str, rec: dict, at: datetime, invitation: bool = True) -> list[tuple[str, datetime]]:
    out = []
    own = _end(rec)
    if own is not None:
        out.append(("own end", own))
    if kind == "leases":
        out += _lease_bounds(rec)
    if rec.get("engagement"):
        out += _engagement_bounds(doc, store, rec["engagement"], at, invitation)
    from keyclerk import records as R
    rid = rec.get(R.KIND_IDS.get(kind, kind[:-1] + "_id"))
    if rid:
        out += _revoked(doc, rid, "ended early")          # review V8: its own early end
    if kind == "memberships":
        out += _seat_bounds(doc, rec, at)
    if kind in ("memberships", "delegations"):
        out += _chain_bounds(doc, rec, at)
    return out


def effective_end(doc: dict, store, kind: str, rec: dict, at: datetime, invitation: bool = True) -> datetime | None:
    found = bounds(doc, store, kind, rec, at, invitation)
    return min(t for _, t in found) if found else None


# --- N60 and N61 (decision 0038 points 14 and 16): one implementation, for the desk and the checking signer ----------

N60_KINDS = ("memberships", "grants", "leases", "delegations", "seat_pools", "pool_deputies")


def n60_errors(cand: dict, store, add: dict, at: datetime) -> list[str]:
    """N60: no record a change adds carries an own end later than its effective end (the earliest of every other
    bound). Judged on the added records that rest on an engagement and have an end; a record without an engagement is
    in the warn phase (Q5), and a reduction is never refused for what it does to other records (review H4)."""
    from keyclerk import records
    out = []
    for kind in N60_KINDS:
        id_key = records.KIND_IDS.get(kind, kind[:-1] + "_id")
        for rec in add.get(kind, []):
            own = _end(rec)
            if own is None or not rec.get("engagement"):
                continue
            others = [(src, t) for src, t in bounds(cand, store, kind, rec, at, invitation=False)   # access waits for
                      if src != "own end"]                                                          # the acceptance
            if others:
                src, t = min(others, key=lambda x: x[1])
                if t < own:
                    out.append(f"{rec.get(id_key, kind)}: ends {_iso(own)}, after its {src} ({_iso(t)}): it must end by "
                               "then (N60)")
    return out


# R13: N61 judges the whole records, so it runs only for a change that can reach a group's members. These kinds never
# feed a group's effective members (keyclerk.delegation, access_state, situation; a test holds it): the edge's own
# records, visits and proofs, the bulk of what a signer signs while someone is suspended.
N61_INERT = frozenset({"edges", "person_keys", "edge_visit_leases", "edge_rotations", "edge_node_ends", "edge_exclusions",
                       "edge_unlocks",
                       "edge_escrows", "edge_escrow_confirms", "edge_activations", "custodian_recoveries", "visits",
                       "visit_events", "badges", "approval_proofs", "proposal_proofs"})


def n61_reaches(kinds) -> bool:
    """Whether a change touching these record kinds can raise anyone's group membership (R13)."""
    return any(k not in N61_INERT for k in kinds)


def n61_errors(old: dict, new: dict, at: datetime) -> list[str]:
    """N61 (review C2), by the before-and-after test: for each person suspended now, the groups they would be in were
    the suspension absent must not grow with this change, whatever records it names (a pool confirmation, a revived
    chain, an agreement extension, a sponsor's renewal)."""
    from keyclerk import delegation as D
    from keyclerk.access_state import suspended
    new_anchors = {p["person"]: p["anchors"] for p in new.get("persons", [])}
    people = {p["person"]: sorted(set(p["anchors"]) | set(new_anchors.get(p["person"], [])))   # R10: and the anchors
              for p in old.get("persons", []) if any(suspended(old, a, at) for a in p["anchors"][:1])}  # it adds
    for s in old.get("suspensions", []):                 # R9: a suspended anchor no person record names
        a = s.get("anchor")
        if a and D.person_of(old, a) is None and suspended(old, a, at):
            people.setdefault(a, [a])
    out = []
    for person, anchors in people.items():
        def groups(d, anchors=anchors):
            bare = {**d, "suspensions": [s for s in d.get("suspensions", [])
                                         if not any(D.same(d, s["anchor"], a) for a in anchors)]}
            return {g["group_id"] for g in bare.get("groups", [])
                    if set(anchors) & D.effective_members(bare, g["group_id"], at)}
        raised = groups(new) - groups(old)
        if raised:
            out.append(f"{person}: suspended, and this change would add them to {', '.join(sorted(raised))}: nothing "
                       "raises a suspended person's access (N61)")
    return out


# --- the lease state machine (0038 section 4), derived and never stored ---------------------------------------------

PRECEDENCE = ("archived", "offboarded", "suspended", "disabled", "expired", "recert", "active", "invited")
ACCESS_STATES = frozenset({"active", "recert"})


def derive(doc: dict, store, eid: str, at: datetime) -> dict:
    """An engagement's state at `at` as a pure function of the records and the clock (point 18), with the reasons that
    hold: {state, access, reasons [(state, why)], effective_end}. Every condition that holds is listed; the state is
    the first in N24's precedence. "proposed" and "reactivation" are changes not yet signed: the desk shows them from
    its pending changes, never from the records."""
    from keyclerk import engagements as G
    from keyclerk.access_state import suspended
    rec = next((e for e in doc.get("engagements", []) if e["engagement_id"] == eid), None)
    if rec is None:
        raise KeyError(eid)
    d = G.details(store, rec)
    if d is None:
        return {"state": "archived", "access": False, "reasons": [("archived", "details erased")], "effective_end": None}
    held: list[tuple[str, str]] = []
    if any(r["id"] == eid and _ts(r["at"]) <= at for r in doc.get("admin_revocations", [])):
        held.append(("offboarded", "ended early"))
    org = next((o for o in doc.get("connected_organisations", []) if o.get("issuer") == d.get("organisation")), None)
    if org and org.get("agreement_end") and _ts(org["agreement_end"]) <= at:
        held.append(("offboarded", "the organisation's agreement ended"))
    if suspended(doc, rec["person"], at):
        held.append(("suspended", "a suspension of the person holds"))
    why = _pools_unconfirmed(doc, rec["person"], d, at)
    if why:
        held.append(("disabled", why))
    end = effective_end(doc, store, "engagements", {"engagement": eid}, at, invitation=False)
    if d.get("accept_by") and not _activated(doc, eid, at):
        if at >= _ts(d["accept_by"]):
            held.append(("expired", f"not accepted by {d['accept_by']}"))
        else:
            held.append(("invited", f"waits for the person to accept by {d['accept_by']}"))
    if end is not None and at >= end:
        src = min(bounds(doc, store, "engagements", {"engagement": eid}, at, invitation=False), key=lambda x: x[1])[0]
        held.append(("expired", f"{src} passed"))
    if not held:
        k = G.kinds(doc).get(d["kind"]) or {}
        before = int(k.get("review_before_days") or 0)
        if end is not None and before and at >= end - timedelta(days=before):
            held.append(("recert", f"review due before {_iso(end)}"))
        else:
            held.append(("active", "accepted" if d.get("accept_by") else "in force"))
    state = min(held, key=lambda x: PRECEDENCE.index(x[0]))[0]
    return {"state": state, "access": state in ACCESS_STATES, "reasons": held,
            "effective_end": _iso(end) if end is not None else None}


def _pools_unconfirmed(doc: dict, person: str, d: dict, at: datetime) -> str | None:
    """The disabled state (0038 point 18): a coordinator's engagement whose pools in its organisation all wait for
    their list's confirmation past its grace (N26), or a partner_staff engagement whose seats all sit in such pools.
    None when the kind has no pools, or one of them is in order."""
    from keyclerk import delegation as D
    from keyclerk import seats as S
    if d.get("kind") not in ("coordinator", "partner_staff"):
        return None
    pools = [p for p in doc.get("seat_pools", []) if p.get("organisation") == d.get("organisation")]
    if d["kind"] == "coordinator":
        mine = [p for p in pools if D.same(doc, p.get("manager"), person)]
    else:
        mine = [p for p in pools if any(D.same(doc, (s.get("member") or {}).get("anchor"), person)
                                        and not (s.get("end") and _ts(s["end"]) <= at)       # the seat's own
                                        and not _revoked(doc, s["membership_id"], "x")      # end, not the pool's
                                        for s in S.seats(doc, p["pool_id"]))]
    states = [S.pool_status(doc, p, at) for p in mine]
    states = [s for s in states if s in ("ok", "unconfirmed")]
    if states and all(s == "unconfirmed" for s in states):
        return ("the coordinator has not confirmed the pool's list in time (N26)" if d["kind"] == "coordinator"
                else "the pool holding the seat waits for its coordinator's confirmation (N26)")
    return None


def _iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")
