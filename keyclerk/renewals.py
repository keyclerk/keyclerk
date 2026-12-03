# SPDX-License-Identifier: EUPL-1.2
"""Engagement renewal, and the sponsor's deputy (decision 0043; 0038 N23 and L2).

    engagement_renewals {renewal_id, engagement, from, end, by, at, as, amr, acr?}   as: sponsor | deputy | root
    sponsor_deputies    {deputy_id, sponsor, deputy, by, at, end}                     by: the sponsor

A renewal is the reviewer's own word that the person's work goes on: the same change moves the engagement's details
`end` from `from` to `end`, the only change that moves an end later. The sponsor renews; once half the review window
passed without the sponsor's renewal, the sponsor's live deputy may, once; a sponsor without one escalates to the root.

    escalation_point(doc, store, eid) -> datetime | None
    live_deputy(doc, sponsor, at) -> dict | None
    reviewer_role(doc, store, eid, actor, at, prior) -> (role | None, why)
    renewal_errors(doc, store, renewals, at, strong_acr) / deputy_errors(doc, store, deps, at)   desk and signer alike
"""
from __future__ import annotations

from datetime import datetime, timedelta

DEPUTY_MAX_DAYS = 366


class ReadOnly:
    """A store seen without writing: judging a candidate (a change not signed yet) must not promote the staged details
    it names over the ones the log vouches for (engagements.details promotes lazily)."""

    def __init__(self, store):
        self._s = store

    def aside_get(self, kind, key):
        return self._s.aside_get(kind, key)

    def aside_put(self, *a, **k):
        return None

    def aside_delete(self, *a, **k):
        return None


def _ts(v) -> datetime:
    from keyclerk.grants import _ts as ts
    return ts(v)


def _revoked(doc: dict, rid: str, at: datetime) -> bool:
    return any(r["id"] == rid and _ts(r["at"]) <= at for r in doc.get("admin_revocations", []))


def renewals_of(doc: dict, eid: str, but: str | None = None) -> list[dict]:
    return sorted((r for r in doc.get("engagement_renewals", []) if r.get("engagement") == eid
                   and r.get("renewal_id") != but), key=lambda r: _ts(r["at"]))


def live_deputy(doc: dict, sponsor: str, at: datetime, named_by: datetime | None = None) -> dict | None:
    """The sponsor's earliest-named deputy live at `at`; with named_by, only one named by then (0043 point 3: a deputy
    named inside the review window cannot be the escalation, review finding 4)."""
    from keyclerk import delegation as D
    return next((d for d in sorted(doc.get("sponsor_deputies", []), key=lambda d: _ts(d["at"]))
                 if D.same(doc, d["sponsor"], sponsor) and _ts(d["at"]) <= at < _ts(d["end"])
                 and (named_by is None or _ts(d["at"]) <= named_by)
                 and not _revoked(doc, d["deputy_id"], at)), None)


def escalation_point(review_before_days: int, end: datetime) -> datetime | None:
    """Half the review window before the end being renewed: from then on a silent sponsor is escalated (N23)."""
    if not review_before_days:
        return None
    return end - timedelta(days=review_before_days / 2)


def reviewer_role(doc: dict, d: dict, review_before_days: int, actor: str, at: datetime,
                  prior: list[dict]) -> tuple[str | None, str]:
    """Who `actor` may renew as, for an engagement with details `d` whose current end is d["end"]: (role, "") or
    (None, why). prior: the engagement's earlier renewals, oldest first."""
    from keyclerk import delegation as D
    sponsor = d.get("sponsor")
    if not sponsor:
        return None, "an engagement without a sponsor is the root's: it is not renewed, a new one is made"
    if D.same(doc, actor, sponsor):
        return "sponsor", ""
    point = escalation_point(review_before_days, _ts(d["end"]))
    if point is None or at < point:
        return None, ("only the sponsor renews it now; their deputy, or the root, may once half the review window "
                      "has passed without the sponsor's renewal (N23)")
    if prior and prior[-1].get("as") in ("deputy", "root"):
        return None, "the escalation renewed it last time: this renewal is the sponsor's (N23, once)"
    dep = live_deputy(doc, sponsor, at, named_by=_ts(d["end"]) - timedelta(days=review_before_days))
    if dep is not None:
        if D.same(doc, actor, dep["deputy"]):
            return "deputy", ""
        return None, "the sponsor's deputy renews it after the escalation point, never someone else (N23)"
    if D.same(doc, actor, D.root_at(doc, at)):
        return "root", ""
    return None, "the sponsor names no deputy: the root renews it after the escalation point (0038 point 22)"


def renewal_errors(doc: dict, store, renewals: list[dict], at: datetime, strong_acr: str | None = None,
                   details_of=None) -> list[str]:
    """A renewal a change adds (0043 points 1 to 3), on the records with the change: of an engagement in force (not
    expired at `from`, no suspension, not ended early or disabled), not by its own person, by a reviewer the escalation
    allows, with a second factor; its end later than `from` and within every other bound of the engagement; the
    engagement's details carry exactly that end."""
    from keyclerk import delegation as D
    from keyclerk import engagements as G
    from keyclerk import lifecycle as L
    from keyclerk.access_state import suspended
    recs = {e["engagement_id"]: e for e in doc.get("engagements", [])}
    errs = []
    for r in renewals:
        rid, eid = r.get("renewal_id"), r.get("engagement")
        d = (details_of(eid) if details_of else G.details(store, recs[eid])) if eid in recs else None
        if d is None:
            errs.append(f"{rid}: renews {eid}, which is not an engagement whose details the checks can read")
            continue
        try:
            frm, end = _ts(r["from"]), _ts(r["end"])
            t = at                                 # the judge's own clock, never the desk's word (review finding 2)
            _ts(r["at"])
        except (KeyError, TypeError, ValueError):
            errs.append(f"{rid}: at, from and end are times")
            continue
        if d.get("accept_by") and not L._activated(doc, eid, t):
            errs.append(f"{rid}: an invitation not yet accepted is not renewed; its accept_by never moves (N22)")
        if not d.get("end") or _ts(d["end"]) != end:
            errs.append(f"{rid}: the engagement's end moves to the renewal's end in the same change")
        if not frm < end:
            errs.append(f"{rid}: a renewal moves the end later")
        if t >= frm:
            errs.append(f"{rid}: the engagement had ended ({r['from']}): it comes back by a new proposal (N20)")
        person = recs[eid]["person"]
        if D.same(doc, r.get("by"), person):
            errs.append(f"{rid}: nobody renews their own engagement (N24)")
        if suspended(doc, person, t) or _revoked(doc, eid, t):
            errs.append(f"{rid}: a suspended or ended engagement is not renewed (N19)")
        if suspended(doc, r.get("by") or "", t):
            errs.append(f"{rid}: a suspended reviewer renews nothing (N19)")
        if L._pools_unconfirmed(doc, person, d, t):
            errs.append(f"{rid}: the pool behind it waits for its confirmation: confirm it first")
        k = G.kinds(doc).get(d.get("kind")) or {}
        role, why = reviewer_role(doc, {**d, "end": r["from"]}, int(k.get("review_before_days") or 0), r.get("by"), t,
                                  renewals_of(doc, eid, but=rid))
        if role is None:
            errs.append(f"{rid}: {why}")
        elif r.get("as") != role:
            errs.append(f"{rid}: renewed as {r.get('as')}, but its reviewer is the {role}")
        if role in ("deputy", "root") and D.same(doc, r.get("by"), d.get("sponsor")):
            errs.append(f"{rid}: the escalation never goes back to the silent sponsor (N23)")
        before = int(k.get("review_before_days") or 0)
        if role in ("deputy", "root") and end > frm + timedelta(days=before):
            errs.append(f"{rid}: an escalated renewal runs at most {before} days past the end it renews; the sponsor "
                        "renews for longer (N23)")
        if not G.strong_sign_in(r.get("amr"), r.get("acr"), strong_acr):
            errs.append(f"{rid}: a renewal holds only with a second factor at the reviewer's sign-in (N19)")
        others = [b for b in L._engagement_bounds(doc, store, eid, t, invitation=False) if b[0] != "engagement end"]
        if any(end > b[1] for b in others):
            src, cap = min(others, key=lambda b: b[1])
            errs.append(f"{rid}: its end lies after the {src} ({cap.strftime('%Y-%m-%d')}): the shortest cap wins "
                        "(point 12)")
    return errs


def deputy_errors(doc: dict, store, deps: list[dict], at: datetime) -> list[str]:
    """A sponsor's deputy a change adds (0043 point 4): signed by the sponsor, another person who may sponsor now, one
    level, with an end within a year and no later than the sponsor's own engagement end."""
    from keyclerk import delegation as D
    from keyclerk import engagements as G
    from keyclerk import lifecycle as L
    recs = {e["engagement_id"]: e for e in doc.get("engagements", [])}

    def details_of(eid):
        return G.details(store, recs[eid]) if eid in recs else None
    errs = []
    for x in deps:
        did = x.get("deputy_id")
        try:
            t, end = _ts(x["at"]), _ts(x["end"])
        except (KeyError, TypeError, ValueError):
            errs.append(f"{did}: at and end are times")
            continue
        if not D.same(doc, x.get("by"), x.get("sponsor")):
            errs.append(f"{did}: a sponsor names their own deputy")
        if D.same(doc, x.get("deputy"), x.get("sponsor")):
            errs.append(f"{did}: a deputy is another person than the sponsor")
        if any(D.same(doc, x.get("sponsor"), o["deputy"]) for o in doc.get("sponsor_deputies", [])
               if o.get("deputy_id") != did and _ts(o["at"]) <= t < _ts(o["end"]) and not _revoked(doc, o["deputy_id"], t)):
            errs.append(f"{did}: a deputy names no deputy of their own for this role (one level)")
        if not t < end <= t + timedelta(days=DEPUTY_MAX_DAYS):
            errs.append(f"{did}: a deputy's end lies within {DEPUTY_MAX_DAYS} days")
        own = L._sponsor_end(doc, store, x.get("sponsor") or "", t)
        if own is not None and end > own:
            errs.append(f"{did}: a deputy ends no later than the sponsor's own engagement ({own.strftime('%Y-%m-%d')})")
        for who in ("sponsor", "deputy"):
            errs += [f"{did}: the {who}: {e}" for e in G.sponsor_errors(doc, details_of, x.get(who) or "", "", None,
                                                                        None, t)]
    return errs
