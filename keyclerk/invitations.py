# SPDX-License-Identifier: EUPL-1.2
"""Invitations from the lobby, and the proposal flow (decision 0042).

    new_secrets() -> (token, code)               128 random bits as base64url; 8 characters of base32 (40 bits)
    digest(key, what, invitation_id, secret)     HMAC-SHA-256 under the signer's own key; never a plain hash
    state(doc, iid, at, store?) -> str           proposed, invited, redeemed, expired, cancelled, void (derived, never
                                                 stored; void needs the details store: the sponsor or the agreement)
    issuer_error(doc, details, idp)              the sign-in came through the invitation's organisation (point 5)
    proposal_errors / approval_errors / redemption_errors   what the desk and the signer judge

An invitation is the engagement it will make, minus the person: `invitations {invitation_id, request, group,
engagement, details, by, at}`; `details` is the digest of the engagement details, staged in the erasable details store
under the reserved engagement id, never copied. The sponsor proposes; a manager of the members of the entry's group
approves (`invitation_approvals {approval_id, invitation, by, at, accept_by, code_until, token_hmac, code_hmac}`), never
the sponsor or the proposer; the signer fills the two HMACs when it signs the approval, from the secrets the desk hands
it, and keeps neither secret. One signed change redeems: the engagement (the signed-in person, the staged details with
`start` the later of theirs and the redemption, `accept_by` the approval's), its activation (slice 1b) and
`invitation_redemptions {redemption_id, invitation, engagement, at, confirmed_by?}`.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets as _secrets
from datetime import datetime, timedelta

ACCEPT_DAYS = 14                     # accept_by: at most this long after the first approval, never later (N22)
CODE_HOURS = 72                      # the second-channel code's life from its approval (Q3)
MAX_WRONG = 5                        # wrong codes per invitation and signed-in person before it is void for them
TRIES_PER_PERSON = (10, 600)         # redemption attempts per signed-in person, per 10 minutes, before the signer
TRIES_PER_INVITATION = (10, 3600)    # and per invitation, whoever tries (a slow guess across many accounts)
END_STATES = ("expired", "cancelled", "void")
HEX64 = re.compile(r"[0-9a-f]{64}")
CODE = re.compile(r"[A-Z2-7]{8}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{22}")


def _ts(v) -> datetime:
    from keyclerk.grants import _ts as ts
    return ts(v)


def new_secrets() -> tuple[str, str]:
    token = base64.urlsafe_b64encode(_secrets.token_bytes(16)).rstrip(b"=").decode("ascii")
    code = base64.b32encode(_secrets.token_bytes(5)).decode("ascii")
    return token, code


def normal_code(code) -> str:
    """A code as people type it: case and spaces and dashes do not matter."""
    return re.sub(r"[\s-]", "", str(code or "")).upper()


def digest(key: bytes, what: str, invitation_id: str, secret: str) -> str:
    return hmac.new(key, f"kc-invitation-v1|{what}|{invitation_id}|{secret}".encode("utf-8"), hashlib.sha256).hexdigest()


def _of(doc: dict, kind: str, field: str, value: str) -> list[dict]:
    return [r for r in doc.get(kind, []) if r.get(field) == value]


def invitation(doc: dict, iid: str) -> dict | None:
    return next((r for r in doc.get("invitations", []) if r["invitation_id"] == iid), None)


def approvals(doc: dict, iid: str) -> list[dict]:
    """An invitation's approvals in signing order: the first sets accept_by; the last gives the code in force."""
    return sorted(_of(doc, "invitation_approvals", "invitation", iid), key=lambda a: _ts(a["at"]))


def cancelled(doc: dict, iid: str, at: datetime) -> bool:
    return any(r["id"] == iid and _ts(r["at"]) <= at for r in doc.get("admin_revocations", []))


def state(doc: dict, iid: str, at: datetime, store=None) -> str:
    """proposed (not yet approved), invited (approved, before accept_by), redeemed, expired (accept_by passed),
    cancelled (an end under its id), or void (point 7: its sponsor may no longer sponsor it, suspended or gone, or its
    organisation's agreement ended or was refused). Void needs the details store; without it, the redemption's own
    checks still refuse such an invitation (the sponsor rule on the engagement it makes)."""
    if _of(doc, "invitation_redemptions", "invitation", iid):
        return "redeemed"
    if cancelled(doc, iid, at):
        return "cancelled"
    if store is not None:
        inv = invitation(doc, iid)
        if inv is not None and void_reason(doc, store, inv, at):
            return "void"
    aps = [a for a in approvals(doc, iid) if _ts(a["at"]) <= at]
    if not aps:
        return "proposed"
    return "expired" if at >= _ts(aps[0]["accept_by"]) else "invited"


def _organisation(doc: dict, issuer) -> dict | None:
    return next((o for o in doc.get("connected_organisations", []) if o.get("issuer") == issuer), None)


def void_reason(doc: dict, store, inv: dict, at: datetime) -> str | None:
    """Why a pending invitation is void (point 7), or None: its details gone, its sponsor no longer passing the sponsor
    rule, or its organisation's agreement ended or refused."""
    from keyclerk import engagements as G
    d = staged_details(store, inv)
    if d is None:
        return "its details are no longer kept"
    org = d.get("organisation")
    if org not in (None, "", "individual"):
        o = _organisation(doc, org)
        if o is None or o.get("refused"):
            return "its organisation is not connected"
        if o.get("agreement_end") and _ts(o["agreement_end"]) <= at:
            return "its organisation's agreement ended"
    recs = {e["engagement_id"]: e for e in doc.get("engagements", [])}
    errs = G.sponsor_errors(doc, lambda eid: G.details(store, recs[eid]) if eid in recs else None,
                            d.get("sponsor") or "", "", org, None, at)
    return f"its sponsor may no longer sponsor it ({errs[0]})" if errs else None


def issuer_error(doc: dict, details: dict, idp, inv: dict | None = None) -> str | None:
    """Point 5: the person signed in at the home's broker through the invitation's organisation. A connected
    organisation names its identity provider's alias at the broker (`broker_alias`); the sign-in carries the alias it
    came through (`idp` on the acceptance). An individual's invitation has no organisation to check: the verified
    address and the code bind the person, and an account made at the home's broker itself (no identity provider)
    redeems only an individual invitation that allows it (`self_registration`)."""
    org = details.get("organisation")
    if org in (None, "", "individual"):
        if not idp and not (inv or {}).get("self_registration"):
            return ("an account made at the home itself accepts only an invitation that allows it: sign in with an "
                    "account of your own organisation, or ask your sponsor for an invitation that allows it")
        return None
    o = _organisation(doc, org)
    if o is None or not o.get("broker_alias"):
        return ("its organisation names no identity provider at the home's broker (broker_alias), so where the person "
                "signed in cannot be checked: the root adds it to the connected organisation")
    if not idp:                   # walk 2026-12-03: a missing claim read as "another organisation"
        return ("the sign-in does not say which organisation it came through: sign in with your organisation's button "
                "on the home's sign-in page; if you did, the home's broker does not pass it on (the identity_provider "
                "claim, seam K-desk-identity-provider): tell the root")
    if idp != o["broker_alias"]:
        return "the person signed in through another organisation than the invitation's: sign in with your organisation"
    return None


def cancel_errors(doc: dict, revs: list[dict], store, at: datetime) -> list[str]:
    """An end a change puts under an invitation's id (cancel_invitation): by its sponsor, a manager of the members of
    its group, or the root; of an invitation not redeemed yet."""
    from keyclerk import delegation as D
    errs = []
    for r in revs:
        inv = invitation(doc, r.get("id"))
        if inv is None:
            continue
        iid = inv["invitation_id"]
        t = _ts(r["at"])
        if _of(doc, "invitation_redemptions", "invitation", iid):
            errs.append(f"{iid}: a redeemed invitation is not cancelled: end the engagement it made")
        d = staged_details(store, inv) or {}
        by = r.get("by")
        if not (D.same(doc, by, d.get("sponsor")) or D.same(doc, by, inv["by"]) or D.same(doc, by, D.root_at(doc, t))
                or D.authority(doc, by, inv["group"], "members", t) is not None):
            errs.append(f"{iid}: its sponsor, a manager of the members of {inv['group']} or the root cancels it")
    return errs


def staged_details(store, inv: dict) -> dict | None:
    """The details an invitation vouches for, from the staged store, only if they match its digest."""
    from keyclerk import engagements as G
    d = store.aside_get("engagement_details", G.staged_key(inv["engagement"], inv["details"]))
    return d if d and G.digest(d) == inv["details"] and d.get("engagement_id") == inv["engagement"] else None


def proposal_errors(doc: dict, invs: list[dict], store, at: datetime) -> list[str]:
    """An invitation a change adds (point 2): its details vouched for, an outside kind, a group that exists, its
    proposer the sponsor, the sponsor rule, an engagement id not used yet."""
    from keyclerk import delegation as D
    from keyclerk import engagements as G
    kinds, used = G.kinds(doc), {e["engagement_id"] for e in doc.get("engagements", [])}
    recs = {e["engagement_id"]: e for e in doc.get("engagements", [])}

    def engagement_details(eid):                       # the sponsor's own engagements, for the sponsor rule
        return G.details(store, recs[eid]) if eid in recs else None
    errs = []
    for inv in invs:
        iid = inv.get("invitation_id")
        d = staged_details(store, inv)
        if d is None:
            errs.append(f"{iid}: its engagement details are not kept or not the ones it names")
            continue
        k = kinds.get(d.get("kind"))
        if k is None or k.get("internal"):
            errs.append(f"{iid}: an invitation makes an engagement of an outside kind")
        if d.get("accept_by"):
            errs.append(f"{iid}: accept_by is set by the approval, not by the proposal (N22)")
        if inv.get("group") not in D._groups(doc):
            errs.append(f"{iid}: names no group of the records; its managers approve it")
        if not d.get("sponsor") or not D.same(doc, inv.get("by"), d["sponsor"]):
            errs.append(f"{iid}: the sponsor proposes the invitation (point 19)")
        if inv.get("self_registration") and d.get("organisation") not in (None, "", "individual"):
            errs.append(f"{iid}: only an individual's invitation allows an account made at the home (point 5)")
        if inv.get("engagement") in used or sum(1 for x in doc.get("invitations", [])
                                                 if x["engagement"] == inv.get("engagement")) > 1:
            errs.append(f"{iid}: its engagement id is taken")
        if d.get("sponsor"):
            errs += [f"{iid}: {r}" for r in G.sponsor_errors(doc, engagement_details, d["sponsor"], "",
                                                             d.get("organisation"), None, at)]
    return errs


def approval_errors(doc: dict, apps: list[dict], at: datetime) -> list[str]:
    """An approval a change adds (points 2 and 3): of a proposed or invited invitation, by a manager of the members of
    its group then, never its sponsor or proposer; accept_by set once and never later; the code's life at most
    72 hours; both HMACs present."""
    from keyclerk import delegation as D
    errs = []
    for a in apps:
        aid, iid = a.get("approval_id"), a.get("invitation")
        inv = invitation(doc, iid)
        if inv is None:
            errs.append(f"{aid}: approves {iid}, which is not an invitation of the records")
            continue
        try:
            t, until, code_until = _ts(a["at"]), _ts(a["accept_by"]), _ts(a["code_until"])
        except (KeyError, TypeError, ValueError):
            errs.append(f"{aid}: at, accept_by and code_until are times")
            continue
        st = state({**doc, "invitation_approvals": [x for x in doc.get("invitation_approvals", [])
                                                     if x.get("approval_id") != aid]}, iid, t)
        if st not in ("proposed", "invited"):
            errs.append(f"{aid}: the invitation is {st}: nothing to approve")
        if D.same(doc, a.get("by"), inv["by"]):
            errs.append(f"{aid}: nobody approves an invitation they proposed or sponsor (point 19)")
        elif D.authority(doc, a.get("by"), inv["group"], "members", t) is None:
            errs.append(f"{aid}: a manager of the members of {inv['group']} approves it (point 19)")
        first = next((x for x in approvals(doc, iid) if x.get("approval_id") != aid and _ts(x["at"]) < t), None)
        if first is None and until > t + timedelta(days=ACCEPT_DAYS):
            errs.append(f"{aid}: accept_by at most {ACCEPT_DAYS} days after the approval (N22)")
        if first is not None and until != _ts(first["accept_by"]):
            errs.append(f"{aid}: accept_by is set once, by the first approval (N22, N31)")
        if not t < code_until <= t + timedelta(hours=CODE_HOURS):
            errs.append(f"{aid}: the code lives at most {CODE_HOURS} hours from its approval")
        if not (HEX64.fullmatch(str(a.get("token_hmac"))) and HEX64.fullmatch(str(a.get("code_hmac")))):
            errs.append(f"{aid}: the signer fills the token's and the code's HMACs")
    return errs


def redemption_errors(doc: dict, reds: list[dict], store, at: datetime, check_secrets=None) -> list[str]:
    """A redemption a change adds (point 6): of an invited invitation, once, before accept_by and the code's end; the
    engagement put in the same change is the invitation's (its details as staged, start no earlier and no later than
    the redemption, accept_by the approval's); the person holds no other live engagement in that organisation (N30).
    check_secrets(iid) -> error or None is the signer's HMAC check; the desk cannot make it."""
    from keyclerk import delegation as D
    from keyclerk import engagements as G
    errs = []
    for r in reds:
        rid, iid = r.get("redemption_id"), r.get("invitation")
        inv = invitation(doc, iid)
        if inv is None:
            errs.append(f"{rid}: redeems {iid}, which is not an invitation of the records")
            continue
        t = _ts(r["at"])
        if len(_of(doc, "invitation_redemptions", "invitation", iid)) > 1:
            errs.append(f"{rid}: an invitation is redeemed once")
        others = {**doc, "invitation_redemptions": [x for x in doc.get("invitation_redemptions", [])
                                                    if x.get("redemption_id") != rid]}
        st = state(others, iid, t)
        if st != "invited":
            errs.append(f"{rid}: the invitation is {st}: it is not redeemed")
            continue
        aps = approvals(doc, iid)
        if t >= _ts(aps[-1]["code_until"]):
            errs.append(f"{rid}: its code has expired: the sponsor asks for a new one")
        if r.get("engagement") != inv["engagement"]:
            errs.append(f"{rid}: the engagement is the one the invitation reserved")
            continue
        rec = next((e for e in doc.get("engagements", []) if e["engagement_id"] == inv["engagement"]), None)
        want = staged_details(store, inv)
        got = G.details(store, rec) if rec else None
        if rec is None or want is None or got is None:
            errs.append(f"{rid}: the engagement and its details come with the redemption")
            continue
        same = {k: v for k, v in got.items() if k not in ("start", "accept_by")} == \
            {k: v for k, v in want.items() if k not in ("start", "accept_by")}
        if not same or got.get("accept_by") != aps[0]["accept_by"] or \
                not _ts(want["start"]) <= _ts(got["start"]) <= max(_ts(want["start"]), t):
            errs.append(f"{rid}: the engagement's details are the invitation's, its start the later of theirs and now")
        person = rec["person"]
        live = [e for e in doc.get("engagements", []) if e["engagement_id"] != rec["engagement_id"]
                and D.same(doc, e["person"], person)]
        why = offboarded_since(doc, store, live, got.get("organisation"), _ts(inv["at"]), t)
        if why:
            errs.append(f"{rid}: {why}")
        for e in live:
            d = G.details(store, e)
            if d and d.get("organisation") == got.get("organisation") and not (d.get("end") and _ts(d["end"]) <= t):
                errs.append(f"{rid}: the person already holds an engagement in that organisation: ask for a renewal "
                            "(N30)")
                break
        if not any(a.get("engagement") == rec["engagement_id"] for a in doc.get("activations", [])):
            errs.append(f"{rid}: the engagement's acceptance comes with the redemption")
        acc = next((a for a in doc.get("activations", []) if a.get("engagement") == rec["engagement_id"]), None)
        why = issuer_error(doc, got, (acc or {}).get("idp"), inv)
        if why:
            errs.append(f"{rid}: {why}")
        if r.get("confirmed_by") and not D.same(doc, r["confirmed_by"], got.get("sponsor")):
            errs.append(f"{rid}: only the sponsor confirms a person whose sign-in carries no verified address")
        if check_secrets is not None:
            why = check_secrets(iid)
            if why:
                errs.append(f"{rid}: {why}")
    return errs


def offboarded_since(doc: dict, store, engagements: list[dict], organisation, since: datetime,
                     at: datetime) -> str | None:
    """N25: the person's earlier engagement in this organisation ended, or was ended early, after the invitation was
    proposed and by now: an invitation from before that does not bring them back; the sponsor proposes a new one."""
    from keyclerk import engagements as G
    for e in engagements:
        d = G.details(store, e)
        if not d or d.get("organisation") != organisation:
            continue
        ends = [_ts(d["end"])] if d.get("end") else []
        ends += [_ts(r["at"]) for r in doc.get("admin_revocations", []) if r["id"] == e["engagement_id"]]
        if any(since < x <= at for x in ends):
            return ("the person's earlier engagement in this organisation ended after the invitation was proposed: "
                    "the sponsor proposes a new invitation (N25)")
    return None


def secrets_error(doc: dict, iid: str, given: dict | None, key: bytes) -> str | None:
    """The signer's check of a redemption's secrets against the last approval's HMACs; None when they match."""
    aps = approvals(doc, iid)
    if not aps:
        return "the invitation is not approved"
    if not isinstance(given, dict) or not TOKEN.fullmatch(str(given.get("token"))) \
            or not CODE.fullmatch(normal_code(given.get("code"))):
        return "the link and the code come with the redemption"
    a = aps[-1]
    ok_token = hmac.compare_digest(digest(key, "token", iid, given["token"]), a["token_hmac"])
    ok_code = hmac.compare_digest(digest(key, "code", iid, normal_code(given["code"])), a["code_hmac"])
    return None if ok_token and ok_code else "the link or the code is not this invitation's"
