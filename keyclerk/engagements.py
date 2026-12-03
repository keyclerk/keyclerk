# SPDX-License-Identifier: EUPL-1.2
"""Engagements, slice 1a of decision 0038 (KeyClerk's first slice of 0032). This module starts with the engagement
kinds: signed head data (point 5), read through hard floors the engine keeps whatever the head says.

    kinds(doc) -> {name: flags}      the deployment's kinds over the defaults, each with the floors applied
    kind_errors(doc) -> [text]       what is wrong with the head's engagement_kinds

Flags per kind: internal (a person of the organisation), sponsored (needs a sponsor), may_sponsor, end_required,
max_days, review_before_days, sponsor_grace_days, holds (the access records it may carry). Floors: a kind that is not
internal is always end_required and never may_sponsor (0038 point 5, review M1).
"""
from __future__ import annotations

FLAGS = {"internal": bool, "sponsored": bool, "may_sponsor": bool, "end_required": bool, "max_days": int,
         "review_before_days": int, "sponsor_grace_days": int, "holds": list}
HOLDS = ("memberships", "grants", "leases", "delegations", "seat_pools", "pool_deputies")

# the example configuration ships these (0038 point 5); a deployment's head replaces them by name
DEFAULT_KINDS = {
    "employee": {"internal": True, "sponsored": False, "may_sponsor": True, "end_required": False, "max_days": 0,
                 "review_before_days": 365, "sponsor_grace_days": 14, "holds": list(HOLDS)},
    "contractor": {"internal": False, "sponsored": True, "may_sponsor": False, "end_required": True, "max_days": 366,
                   "review_before_days": 90, "sponsor_grace_days": 14, "holds": ["memberships", "grants", "leases"]},
    "partner_staff": {"internal": False, "sponsored": True, "may_sponsor": False, "end_required": True, "max_days": 366,
                      "review_before_days": 90, "sponsor_grace_days": 14, "holds": ["memberships", "leases"]},
    "coordinator": {"internal": False, "sponsored": True, "may_sponsor": False, "end_required": True, "max_days": 366,
                    "review_before_days": 90, "sponsor_grace_days": 14,
                    "holds": ["memberships", "seat_pools", "pool_deputies"]},
    "visitor": {"internal": False, "sponsored": True, "may_sponsor": False, "end_required": True, "max_days": 31,
                "review_before_days": 0, "sponsor_grace_days": 0, "holds": ["leases"]},
}


def _floored(flags: dict) -> dict:
    out = dict(flags)
    if not out.get("internal"):                          # hard floors: an outsider always ends and never sponsors
        out["end_required"], out["may_sponsor"] = True, False
    return out


def kinds(doc: dict) -> dict[str, dict]:
    """The engagement kinds in force: the head's, or the defaults when the head names none, every one floored."""
    head = doc.get("engagement_kinds")
    src = head if isinstance(head, dict) and head else DEFAULT_KINDS
    return {name: _floored(flags) for name, flags in src.items() if isinstance(flags, dict)}


def kind_errors(doc: dict) -> list[str]:
    """What is wrong with the head's engagement_kinds: each kind a name with exactly the flags, of their types."""
    head = doc.get("engagement_kinds")
    if head is None:
        return []
    if not isinstance(head, dict):
        return ["engagement_kinds: a map of kind name to its flags"]
    errs = []
    for name, flags in head.items():
        if not isinstance(name, str) or not name.replace("_", "").isalnum() or not 1 <= len(name) <= 40:
            errs.append(f"engagement_kinds: {str(name)[:40]!r} is not a kind name")
            continue
        if not isinstance(flags, dict) or set(flags) != set(FLAGS):
            errs.append(f"engagement_kinds.{name}: exactly {', '.join(sorted(FLAGS))}")
            continue
        for k, t in FLAGS.items():
            v = flags[k]
            if t is int and (not isinstance(v, int) or isinstance(v, bool) or v < 0):
                errs.append(f"engagement_kinds.{name}.{k}: a whole number from 0")
            elif t is bool and not isinstance(v, bool):
                errs.append(f"engagement_kinds.{name}.{k}: true or false")
            elif t is list and (not isinstance(v, list) or not set(v) <= set(HOLDS)):
                errs.append(f"engagement_kinds.{name}.holds: some of {', '.join(HOLDS)}")
    if not any(isinstance(f, dict) and f.get("internal") is True for f in head.values()):
        errs.append("engagement_kinds: at least one internal kind, or no one could sponsor or approve")
    return errs


# --- engagement records (0038 points 2 to 4): the log holds the id, the person and a salted digest ----------------

DETAIL_FIELDS = {"engagement_id", "salt", "kind", "organisation", "start", "by", "approved_by"}
OPTIONAL_DETAILS = {"sponsor", "end", "accept_by", "source_ref", "contract_ref", "justification",
                    "migrated"}               # point 26: made by the migration, unconfirmed until confirmed


def digest(details: dict) -> str:
    """The salted digest the log carries for an engagement's details: canonical JSON, salt included."""
    import hashlib
    import json
    return hashlib.sha256(("kc-engagement-v1|" + json.dumps(details, sort_keys=True, separators=(",", ":"),
                                                             default=str)).encode("utf-8")).hexdigest()


def detail_errors(d) -> list[str]:
    """The shape of an engagement's details as kept beside the log: the required fields, the optional ones, nothing
    else; values are judged by the engine's checks, not here."""
    if not isinstance(d, dict):
        return ["an engagement's details are an object"]
    missing, extra = DETAIL_FIELDS - set(d), set(d) - DETAIL_FIELDS - OPTIONAL_DETAILS
    if missing or extra:
        return [f"an engagement's details hold {', '.join(sorted(DETAIL_FIELDS))} and optionally "
                f"{', '.join(sorted(OPTIONAL_DETAILS))}"]
    import re
    if not isinstance(d["salt"], str) or not re.fullmatch(r"[0-9a-f]{32}", d["salt"]):
        return ["salt: 32 hex characters"]
    if "migrated" in d and d["migrated"] is not True:
        return ["migrated: true when present"]
    stamp = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")          # review R17: UTC instants, one form
    for k in ("start", "end", "accept_by"):
        if d.get(k) is not None and not (isinstance(d[k], str) and stamp.fullmatch(d[k])):
            return [f"{k}: a UTC time as YYYY-MM-DDTHH:MM:SSZ"]
    for k in ("kind", "organisation", "sponsor", "by", "source_ref", "contract_ref", "justification"):
        if d.get(k) is not None and not (isinstance(d[k], str) and 0 < len(d[k]) <= 300):
            return [f"{k}: text of 1 to 300 characters"]
    if not isinstance(d["approved_by"], list) or not all(isinstance(a, str) for a in d["approved_by"]):
        return ["approved_by: a list of anchors"]
    return []


def make(store, person: str, details: dict) -> dict:
    """Keep an engagement's details beside the log and return the record the log carries: {engagement_id, person,
    digest}. details holds everything but the id and the salt, which are made here. They wait staged (R18), as an early
    end does: they take the engagement's own key only once the log vouches for them (details())."""
    import secrets
    eid = "E-" + secrets.token_hex(6)
    full = {**details, "engagement_id": eid, "salt": secrets.token_hex(16)}
    errs = detail_errors(full)
    if errs:
        raise ValueError(errs[0])
    dig = digest(full)
    store.aside_put("engagement_details", staged_key(eid, dig), full)
    return {"engagement_id": eid, "person": person, "digest": dig}


def erase(store, rec: dict) -> None:
    """An engagement's details gone, wherever they wait: under its own key and staged under the digest the log names."""
    store.aside_delete("engagement_details", rec["engagement_id"])
    drop_staged(store, [rec])


def drop_staged(store, records: list[dict]) -> None:
    """A change nobody signed leaves no details behind (R18): the staged versions its engagement records named go."""
    for rec in records:
        dig = rec.get("digest")
        if isinstance(dig, str):
            store.aside_delete("engagement_details", staged_key(rec["engagement_id"], dig))


def staged_key(eid: str, dig: str) -> str:
    """Where a changed version of an engagement's details waits (an early end, R16): beside the version the log vouches
    for now, never over it, so a change the signer refuses or that waits for approval leaves the engagement as it is."""
    return f"{eid}.{dig[:16]}"


def stage(store, old: dict, changes: dict, renewal: dict | None = None) -> tuple[dict, dict]:
    """A changed version of kept details, staged under its own key: (the details, the record the log carries)."""
    new = {**old, **changes}
    errs = detail_errors(new) + detail_transition_errors(old, new, renewal)
    if errs:
        raise ValueError(errs[0])
    dig = digest(new)
    store.aside_put("engagement_details", staged_key(new["engagement_id"], dig), new)
    return new, dig


def details(store, rec: dict) -> dict | None:
    """An engagement's details when they are kept and are the ones the log vouches for; None when erased or not the
    same. A caller judges None as an engagement that ended (0038 point 4), never as one without an end. A staged
    version the log now vouches for takes the engagement's own key, and the staged copy goes."""
    eid, want = rec["engagement_id"], rec.get("digest")
    d = store.aside_get("engagement_details", eid)
    if d and d.get("engagement_id") == eid and digest(d) == want:
        return d
    if not isinstance(want, str):
        return None
    s = store.aside_get("engagement_details", staged_key(eid, want))
    if not s or s.get("engagement_id") != eid or digest(s) != want:
        return None
    try:                                                  # promoted lazily; a reader racing another finds either copy
        store.aside_put("engagement_details", eid, s)
        store.aside_delete("engagement_details", staged_key(eid, want))
    except Exception:  # noqa: BLE001 - promotion is housekeeping; the staged copy still answers
        pass
    return s


# --- what rests on an engagement (0038 point 7, N59) -----------------------------------------------------------------

SUBJECT = {"memberships": lambda r: (r.get("member") or {}).get("anchor"), "grants": lambda r: (r.get("subject") or {}).get("anchor"),
           "leases": lambda r: r.get("anchor"), "delegations": lambda r: r.get("delegate"),
           "seat_pools": lambda r: r.get("manager"), "pool_deputies": lambda r: r.get("anchor")}
IDS = {"memberships": "membership_id", "grants": "grant_id", "leases": "lease_id", "delegations": "delegation_id",
       "seat_pools": "pool_id", "pool_deputies": "deputy_id"}


def record_errors(doc: dict) -> list[str]:
    """A record that names an engagement names one that exists and is its own person's (N59): a membership of a group
    or a rule names none. Whether the engagement's kind may hold the record, and is active at its start, needs the
    engagement's details and is judged where they are read (the desk, and the signer with the details handed over)."""
    from keyclerk import delegation as D
    people = {r["engagement_id"]: r["person"] for r in doc.get("engagements", [])}
    errs = []
    for kind, subject in SUBJECT.items():
        for r in doc.get(kind, []):
            eid = r.get("engagement")
            if eid is None:
                continue
            who = subject(r)
            if eid not in people:
                errs.append(f"{r.get(IDS[kind])}: names engagement {eid}, which is not in the records")
            elif who is None:
                errs.append(f"{r.get(IDS[kind])}: a group or a rule rests on no engagement")
            elif not D.same(doc, who, people[eid]):
                errs.append(f"{r.get(IDS[kind])}: names engagement {eid}, which is another person's")
    return errs


def detail_transition_errors(old: dict, new: dict, renewal: dict | None = None) -> list[str]:
    """What may change in an engagement's details (0038 point 6, review C1): person, kind, organisation and start
    never; end and accept_by only earlier (a renewal that lengthens is its own signed change); the sponsor only by a
    handover, which the desk judges with the grace rules."""
    errs = [f"an engagement's {k} never changes" for k in sorted((set(old) | set(new)) - {"end", "accept_by"})
            if old.get(k) != new.get(k)]                # review R1: migrated, sponsor, by, approved_by, salt too;
    for k in ("end", "accept_by"):                       # a sponsor handover is its own judged change (point 11)
        a, b = old.get(k), new.get(k)
        if k == "end" and renewal is not None and a is not None and b is not None:   # decision 0043 point 1
            if _ts(renewal["from"]) != _ts(a) or _ts(renewal["end"]) != _ts(b):
                errs.append("a renewal moves the end it names (from) to its own end, nothing else")
            continue
        if a is not None and (b is None or _ts(b) > _ts(a)):
            errs.append(f"an engagement's {k} only moves earlier; a renewal lengthens it as a change of its own")
    return errs


# --- the hand-over to the checking signer (0038 point 4, slice 1a step 3) ---------------------------------------------

def handover_errors(ops: list, details: list, stored) -> tuple[list[str], list[tuple[str, str, dict]]]:
    """The engagement details a desk hands the signer with a change, checked: each is well formed, belongs to an
    engagement the change puts, and matches the digest that put carries; an engagement put with a new digest comes with
    its details; a changed engagement's details move only as point 6 allows. stored(eid) gives the details kept now, or
    None. Returns (errors, the side records to keep)."""
    if not isinstance(details, list) or not all(isinstance(d, dict) for d in details):
        return ["details are a list of engagement details"], []
    puts = {op.get("key"): op.get("record") for op in ops or [] if isinstance(op, dict) and op.get("op") == "put"
            and op.get("kind") == "engagements" and isinstance(op.get("record"), dict)}
    renewals: dict = {}
    for op in ops or []:                                 # decision 0043: one renewal per engagement and change
        if isinstance(op, dict) and op.get("op") == "put" and op.get("kind") == "engagement_renewals" \
                and isinstance(op.get("record"), dict):
            eid = op["record"].get("engagement")
            renewals[eid] = None if eid in renewals else op["record"]
    given, errs, side = {}, [], []
    for d in details:
        eid = d.get("engagement_id")
        shape = detail_errors(d)
        if shape:
            errs.append(f"engagement details {str(eid)[:40]}: {shape[0]}")
        elif eid not in puts:
            errs.append(f"engagement details {str(eid)[:40]}: for no engagement this change puts")
        elif digest(d) != puts[eid].get("digest"):
            errs.append(f"engagement details {eid}: not the ones the engagement's digest vouches for")
        elif eid in given:
            errs.append(f"engagement details {eid}: given twice")
        else:
            given[eid] = d
    for eid, rec in puts.items():
        old = stored(eid)
        if old is not None and digest(old) == rec.get("digest"):
            continue                                   # unchanged details: nothing to hand over
        if eid not in given:
            errs.append(f"engagement {eid}: enters or changes with its details, handed over with the change")
            continue
        if old is not None:
            if eid in renewals and renewals[eid] is None:
                errs.append(f"engagement {eid}: one renewal per change")
            errs += [f"engagement {eid}: {e}" for e in detail_transition_errors(old, given[eid], renewals.get(eid))]
        side.append(("engagement_details", eid, given[eid]))
    return errs, side


def held_errors(doc: dict, added: list[tuple[str, dict]], details_of) -> list[str]:
    """The rules that need an engagement's details (point 7), for records a change adds: the engagement's kind is
    known, may hold that kind of record, and is active at the record's start; a sponsored kind names a sponsor, an
    end_required kind an end. details_of(eid) gives the vouched details or None (erased or missing: refused, as an
    engagement that ended). added holds (record kind, record)."""
    from datetime import datetime
    ks = kinds(doc)

    def ts(v):
        return v if isinstance(v, datetime) else datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    errs = []
    for kind, r in added:
        eid = r.get("engagement") if isinstance(r, dict) else None
        if eid is None or kind not in IDS:
            continue
        rid = r.get(IDS[kind])
        d = details_of(eid)
        if d is None:
            errs.append(f"{rid}: engagement {eid} has no details the signer can check (erased, or not handed over)")
            continue
        k = ks.get(d["kind"])
        if k is None:
            errs.append(f"{rid}: engagement {eid} is of kind {d['kind']}, which the head does not name")
            continue
        if not counts(doc, d):
            errs.append(f"{rid}: engagement {eid} was migrated and is not confirmed yet: nothing new rests on it until "
                        "someone other than its person confirms it")
        if kind not in k["holds"]:
            errs.append(f"{rid}: a {d['kind']} engagement does not hold {kind}")
        if k["sponsored"] and not d.get("sponsor"):
            errs.append(f"{rid}: engagement {eid} is of a sponsored kind and names no sponsor")
        if k["end_required"] and not d.get("end"):
            errs.append(f"{rid}: engagement {eid} is of a kind that needs an end and has none")
        start = r.get("start")
        if start is not None and (ts(start) < ts(d["start"]) or (d.get("end") and ts(start) >= ts(d["end"]))):
            errs.append(f"{rid}: starts outside its engagement ({d['start']} to {d.get('end') or 'open'})")
    return errs


# --- the sponsor rule (point 20) and what a new engagement needs ------------------------------------------------------

def _ts(v):
    from datetime import datetime
    return v if isinstance(v, datetime) else datetime.fromisoformat(str(v).replace("Z", "+00:00"))


def confirmed(doc: dict, eid: str) -> bool:
    """A migrated engagement counts only once confirmed (point 26); any other is confirmed by its own approval."""
    return any(c["engagement"] == eid for c in doc.get("engagement_confirmations", []))


def counts(doc: dict, d: dict) -> bool:
    """Whether an engagement's details give its person any power: not a migrated one still unconfirmed."""
    return not d.get("migrated") or confirmed(doc, d["engagement_id"])


def active(doc: dict, details_of, person: str, at, powered: bool = False) -> list[dict]:
    """A person's engagements active at `at`, as their vouched details: started, not past their end, not ended early
    (an admin revocation under the engagement's id). Erased or unvouched details count as ended. powered: only those
    that give their person power (a migrated one once confirmed, point 26)."""
    from keyclerk import delegation as D
    ended = {r["id"] for r in doc.get("admin_revocations", []) if _ts(r["at"]) <= at}
    out = []
    for e in doc.get("engagements", []):
        if not D.same(doc, e["person"], person) or e["engagement_id"] in ended:
            continue
        d = details_of(e["engagement_id"])
        if d and _ts(d["start"]) <= at and (not d.get("end") or at < _ts(d["end"])) and (not powered or counts(doc, d)):
            out.append(d)
    return out


def sponsor_facts(doc: dict, details_of, sponsor: str, person: str, organisation: str | None,
                  resource_owner: str | None, at) -> dict:
    """What identity.rego's sponsor rule decides from (point 20); code gathers, the policy decides."""
    from keyclerk import delegation as D
    from keyclerk.access_state import suspended
    ks = kinds(doc)
    mine = active(doc, details_of, sponsor, at, powered=True)     # an unconfirmed migrated one sponsors nothing
    return {"engagements": [{"kind": d["kind"], "internal_kind": bool(ks.get(d["kind"], {}).get("internal")),
                             **{f: bool(ks.get(d["kind"], {}).get(f)) for f in ("may_sponsor", "sponsored")}}
                            for d in mine],
            "suspended": suspended(doc, sponsor, at), "is_person": D.same(doc, sponsor, person),
            "is_resource_owner": bool(resource_owner) and D.same(doc, sponsor, resource_owner),
            "sponsored_by_person": any(bool(d.get("sponsor")) and D.same(doc, d["sponsor"], person) for d in mine),
            "in_organisation": bool(organisation) and any(d["organisation"] == organisation for d in mine),
            "organisation_is_home": organisation == "home"}


def sponsor_errors(doc: dict, details_of, sponsor: str, person: str, organisation: str | None = None,
                   resource_owner: str | None = None, at=None) -> list[str]:
    from keyclerk import policy_wasm
    return list(policy_wasm.identity("sponsor", {"sponsor": sponsor_facts(doc, details_of, sponsor, person,
                                                                          organisation, resource_owner, at)}))


BACKDATE_DAYS = 7                    # review R5: how far an engagement's start may lie before the moment it is signed
MIGRATED_MAX_DAYS = 366              # point 26: a migrated engagement ends within twelve months of the migration


def new_engagement_errors(doc: dict, eids: list[str], details_of, at, actor: str | None = None,
                          signing: bool = False) -> list[str]:
    """What an engagement a change adds needs (points 3, 5 and 20): a kind the head names; a sponsor where the kind is
    sponsored, who passes the sponsor rule; an end where the kind needs one, within the kind's max_days; its end after
    its start."""
    from datetime import timedelta
    from keyclerk import delegation as D
    ks, errs = kinds(doc), []
    people = {e["engagement_id"]: e["person"] for e in doc.get("engagements", [])}
    orgs = {o["issuer"] for o in doc.get("connected_organisations", []) if not o.get("refused")}
    for eid in eids:
        d = details_of(eid)
        if d is None:
            errs.append(f"engagement {eid}: no details the checks can read")
            continue
        k = ks.get(d["kind"])
        if k is None:
            errs.append(f"engagement {eid}: of kind {d['kind']}, which the head does not name")
            continue
        redeemed = any(r.get("engagement") == eid for r in doc.get("invitation_redemptions", []))   # 0042: the
        if signing and not D.same(doc, actor, D.root_at(doc, at)) and not redeemed:     # proposal flow's redemption
            errs.append(f"engagement {eid}: only the root makes an engagement, or the redemption of an approved "
                        "invitation (decision 0042)")
        if k["internal"] and d["organisation"] != "home":                     # R15: the organisation per kind
            errs.append(f"engagement {eid}: an internal kind's organisation is the home")
        elif not k["internal"] and d["organisation"] not in orgs | {"individual"}:
            errs.append(f"engagement {eid}: the organisation is a connected organisation's issuer or individual")
        if signing and d.get("migrated") and (not d.get("end") or _ts(d["end"]) > at + timedelta(
                days=MIGRATED_MAX_DAYS)):
            errs.append(f"engagement {eid}: a migrated engagement ends within twelve months")
        if signing and not d.get("migrated") and _ts(d["start"]) < at - timedelta(days=BACKDATE_DAYS):
            errs.append(f"engagement {eid}: starts more than {BACKDATE_DAYS} days before it is signed")
        if k["end_required"] and not d.get("end"):
            errs.append(f"engagement {eid}: a {d['kind']} engagement needs an end")
        if d.get("end") and _ts(d["end"]) <= _ts(d["start"]):
            errs.append(f"engagement {eid}: ends before it starts")
        if d.get("migrated"):                          # point 26: no power until confirmed, so no sponsor check here
            if k["sponsored"] and not d.get("sponsor"):
                errs.append(f"engagement {eid}: a migrated {d['kind']} engagement names its sponsor")
            continue
        if d.get("end") and k["max_days"] and (_ts(d["end"]) - _ts(d["start"])).days > k["max_days"]:
            errs.append(f"engagement {eid}: a {d['kind']} engagement lasts at most {k['max_days']} days")
        if k["sponsored"]:
            if not d.get("sponsor"):
                errs.append(f"engagement {eid}: a {d['kind']} engagement names its sponsor")
            else:                                      # R5: at signing, and at the start when it lies ahead
                moments = [at] if at is not None else []
                if at is None or _ts(d["start"]) > at:
                    moments.append(_ts(d["start"]))
                for m in moments:
                    errs += [f"engagement {eid}: {r}" for r in sponsor_errors(doc, details_of, d["sponsor"], people[eid],
                                                                              d["organisation"], None, m)]
    return list(dict.fromkeys(errs))


# --- confirmations and the migration (point 26, Q3) -------------------------------------------------------------------

def confirm_errors(doc: dict, confirms: list[dict], details_of, at) -> list[str]:
    """A confirmation a change adds: of a migrated engagement in the records, once, by someone other than its person
    who is the root or holds a powered internal engagement (an employee whose own migrated one is confirmed)."""
    from keyclerk import delegation as D
    people = {e["engagement_id"]: e["person"] for e in doc.get("engagements", [])}
    errs = []
    for c in confirms:
        eid, by, cid = c.get("engagement"), c.get("by"), c.get("confirm_id")
        d = details_of(eid) if eid in people else None
        if d is None:
            errs.append(f"{cid}: confirms {eid}, which is not an engagement whose details the checks can read")
            continue
        if not d.get("migrated"):
            errs.append(f"{cid}: only a migrated engagement is confirmed; a new one is approved as it is made")
        if sum(1 for x in doc.get("engagement_confirmations", []) if x["engagement"] == eid) > 1:
            errs.append(f"{cid}: {eid} is confirmed once")
        if D.same(doc, by, people[eid]):
            errs.append(f"{cid}: nobody confirms their own engagement")
            continue
        from keyclerk.access_state import suspended
        root = D.same(doc, by, D.root_at(doc, at))
        approver = any(D.same(doc, by, r["anchor"]) and _ts(r["from"]) <= at < _ts(r["to"])
                       for r in doc.get("approvers", []))                       # R19: point 26's "an approver"
        if not (root or approver):
            errs.append(f"{cid}: the root or a named approver confirms (point 26)")
        if suspended(doc, by, at) or suspended(doc, people[eid], at):           # R11
            errs.append(f"{cid}: nobody suspended confirms or is confirmed")
        if d.get("sponsor"):                           # the sponsor rule, skipped at migration, judged now (People.als)
            errs += [f"{cid}: {r}" for r in sponsor_errors(doc, details_of, d["sponsor"], people[eid], d["organisation"],
                                                           None, at)]
    return errs


# --- activations (0038 slice 1b, section 4): an invited person accepts, once, before accept_by -------------------

SECOND_FACTOR_AMR = frozenset({"mfa", "hwk", "otp", "swk", "sc"})     # RFC 8176 values that show a second factor


def strong_sign_in(amr, acr, strong_acr: str | None = None) -> bool:
    """N19's second factor: the sign-in's amr shows one (RFC 8176), or its acr is the level the realm binds to a
    passkey (the desk's approval acr, decision 0006)."""
    shown = set(amr) if isinstance(amr, list) else set()
    return bool(shown & SECOND_FACTOR_AMR) or bool(strong_acr and acr == strong_acr)


def activation_errors(doc: dict, acts: list[dict], details_of, store, at, strong_acr: str | None = None) -> list[str]:
    """An activation a change adds (N19, N20, N22): of an invited engagement in the records, by its own person, once,
    before accept_by, and only while the engagement would hold access at that instant: its effective end in the
    future (sponsor, agreement and every other bound folded in), no suspension, a sign-in with a second factor."""
    from keyclerk import delegation as D
    from keyclerk import lifecycle
    from keyclerk.access_state import suspended
    recs = {e["engagement_id"]: e for e in doc.get("engagements", [])}
    errs = []
    for a in acts:
        aid, eid, who = a.get("activation_id"), a.get("engagement"), a.get("anchor")
        d = details_of(eid) if eid in recs else None
        if d is None:
            errs.append(f"{aid}: activates {eid}, which is not an engagement whose details the checks can read")
            continue
        try:
            t = _ts(a["at"])
        except (KeyError, TypeError, ValueError):
            errs.append(f"{aid}: at, a time")
            continue
        if not d.get("accept_by"):
            errs.append(f"{aid}: only an invitation (an engagement with accept_by) is activated")
            continue
        if not D.same(doc, who, recs[eid]["person"]):
            errs.append(f"{aid}: only the engagement's own person accepts its invitation (N20)")
        if sum(1 for x in doc.get("activations", []) if x["engagement"] == eid) > 1:
            errs.append(f"{aid}: an invitation is accepted once (N20)")
        if t >= _ts(d["accept_by"]):
            errs.append(f"{aid}: accepted after its deadline ({d['accept_by']}): the invitation has expired (N22)")
        if suspended(doc, recs[eid]["person"], t):
            errs.append(f"{aid}: nobody suspended accepts an invitation (N19)")
        end = lifecycle.effective_end(doc, store, "engagements", {"engagement": eid}, t, invitation=False)
        if end is not None and end <= t:
            errs.append(f"{aid}: the engagement no longer holds (its effective end has passed): nothing to accept (N19)")
        if not strong_sign_in(a.get("amr"), a.get("acr"), strong_acr):
            errs.append(f"{aid}: an invitation is accepted with a second factor at sign-in (N19)")
    return errs


def _live(doc: dict, at) -> dict[str, list[str]]:
    """Per person: the ids of their live memberships, delegations and approver roles (who the migration covers)."""
    from keyclerk import delegation as D
    out: dict[str, list[str]] = {}

    def add(anchor, rid):
        p = D.person_of(doc, anchor)
        if p is not None:
            out.setdefault(p, []).append(rid)
    for m in doc.get("memberships", []):
        a = (m.get("member") or {}).get("anchor")
        if a and D.membership_status(doc, m, at) in ("active", "pending", "standby"):
            add(a, m["membership_id"])
    for d in doc.get("delegations", []):
        if D.chain_status(doc, d["delegation_id"], at)[0] != "dead":
            add(d["delegate"], d["delegation_id"])
    for r in doc.get("approvers", []):
        if _ts(r["from"]) <= at < _ts(r["to"]):
            add(r["anchor"], r["approver_id"])
    return out


def migration_plan(doc: dict, by: str, at) -> dict:
    """What the migration would make (point 26, Q3), derived from the records and changing nothing: an engagement per
    person with a live membership, delegation or approver role (a tenant an employee in the home), per chain of live
    leases of one identity and organisation, per seat holder (partner_staff) and pool manager (coordinator); none for a
    leaver or someone who already holds an engagement. Each starts unconfirmed and ends at the latest twelve months on,
    staggered so the reviews spread over those months. Returns {engagements: [{person, details, keeps}], needs_person,
    refused}. by is who proposes it (the root)."""
    from datetime import timedelta, timezone
    from keyclerk import delegation as D
    from keyclerk import seats as S
    ks = kinds(doc)
    holding = {D.person_of(doc, e["person"]) for e in doc.get("engagements", [])}
    persons = {p["person"]: p for p in doc.get("persons", [])}
    live = _live(doc, at)
    rows, needs_person, refused = [], [], []

    def add(person, kind, organisation, sponsor, start, end, keeps):
        if person in holding:
            return
        if kind not in ks:                               # review R20: listed, never dropped silently
            refused.append({"lease": (keeps or ["-"])[0], "why": f"{person}: the head names no {kind} kind"})
            return
        holding.add(person)
        rows.append({"person": persons[person]["anchors"][0], "name": person,
                     "details": {"kind": kind, "organisation": organisation, **({"sponsor": sponsor} if sponsor else {}),
                                 "start": start, **({"end": end} if end else {}), "by": by, "approved_by": [],
                                 "migrated": True, "justification": "migrated from the records before 0.31.0"},
                     "keeps": sorted(set(keeps))})
    for name, keeps in sorted(live.items()):
        p = persons.get(name)
        if p and p.get("kind") == "tenant":
            add(name, "employee", "home", None, at, None, keeps)
    for pool in doc.get("seat_pools", []):                 # a pool manager: a coordinator in the pool's organisation
        if S.pool_status(doc, pool, at) == "ended":
            continue
        m = D.person_of(doc, pool["manager"])
        if m in persons:
            add(m, "coordinator", pool["organisation"], pool["by"], at, _ts(pool["end"]), [pool["pool_id"]])
        for seat in S.seats(doc, pool["pool_id"]):          # a seat holder: partner staff in the pool's organisation
            h = D.person_of(doc, seat["member"].get("anchor"))
            if h in persons and D.membership_status(doc, seat, at) in ("active", "pending", "standby"):
                add(h, "partner_staff", pool["organisation"], pool["by"], at, _ts(pool["end"]),
                    [seat["membership_id"]])
    chains: dict = {}                                      # leases: one engagement per chain of one identity and org
    for ls in doc.get("leases", []):
        if _ts(ls["end"]) <= at:
            continue
        org = ls.get("issuer") or ("individual" if ls["category"] in ("visitor", "contractor") else None)
        if org is None:
            refused.append({"lease": ls["lease_id"], "why": f"a {ls['category']} lease names no issuer, so it has no "
                            "organisation: add the partner organisation's issuer first"})
            continue
        chains.setdefault((ls.get("identity_hash") or ls["anchor"], org), []).append(ls)
    for (_, org), chain in chains.items():
        chain.sort(key=lambda x: _ts(x["start"]))
        last = chain[-1]
        person = D.person_of(doc, last["anchor"])
        if person not in persons:
            needs_person.append({"anchor": last["anchor"], "leases": [x["lease_id"] for x in chain]})
            continue
        kind = last["category"] if last["category"] in ks and "leases" in ks[last["category"]]["holds"] else "contractor"
        add(person, kind, org, (last.get("sponsor") or {}).get("anchor"), _ts(chain[0]["start"]),
            max(_ts(x["end"]) for x in chain), [x["lease_id"] for x in chain])
    n = len(rows)
    for i, r in enumerate(sorted(rows, key=lambda x: x["name"])):     # reviews spread over the twelve months
        stagger = at + timedelta(days=30 + (335 * i) // max(n - 1, 1))
        own = r["details"].get("end")
        r["details"]["end"] = min(own, stagger) if own else stagger
        for k in ("start", "end"):                                       # details are kept as JSON: times as text
            r["details"][k] = r["details"][k].astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"engagements": rows, "needs_person": needs_person, "refused": refused}


def kinds_change_errors(old: dict, new: dict) -> list[str]:
    """Review R3: engagement_kinds changes only before any engagement exists; afterwards a widened flag would apply to
    every engagement of that kind at once. A new kind name is the way to a different rule (point 5)."""
    if old.get("engagements") and old.get("engagement_kinds") != new.get("engagement_kinds"):
        return ["engagement_kinds change only before the first engagement; add a kind under a new name instead"]
    return []
