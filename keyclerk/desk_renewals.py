# SPDX-License-Identifier: EUPL-1.2
"""The desk's side of decision 0043: renewing an engagement, and the sponsor's deputy.

    renew_engagement      the sponsor; after the escalation point, once, their deputy or the root (N23)
    name_sponsor_deputy   a sponsor names a deputy for their engagements' reviews, with an end
    end_sponsor_deputy    the sponsor or the root ends one
"""
from __future__ import annotations

import secrets
from datetime import datetime

from keyclerk import delegation as D
from keyclerk import guard

ACTIONS = ("renew_engagement", "name_sponsor_deputy", "end_sponsor_deputy")


def _iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


class RenewalActions:
    """Mixed into Desk; uses its store, clock, Refusal, _end_note, _reason, _signin."""

    def _build_renewal(self, doc: dict, actor: str, body: dict, now: datetime) -> tuple[dict, str]:
        from keyclerk import engagements as G
        from keyclerk import lifecycle as L
        from keyclerk import renewals as RN
        from keyclerk.desk import Refusal
        action = body["action"]
        if action == "name_sponsor_deputy":
            dep = self._anchor(guard.anchor(body.get("deputy")))
            end = guard.timestamp(body.get("end")) if body.get("end") else None
            if end is None:
                raise Refusal("a deputy is named until a date: give an end")
            rec = {"deputy_id": "SD-" + secrets.token_hex(6), "sponsor": actor, "deputy": dep, "by": actor, "at": now,
                   "end": end}
            cand = {**doc, "sponsor_deputies": [*doc.get("sponsor_deputies", []), rec]}
            errs = RN.deputy_errors(cand, self.store, [rec], now)
            if errs:
                raise Refusal(errs[0].split(": ", 1)[1])
            return {"sponsor_deputies": [rec]}, f"name {self._name(doc, dep) or dep} deputy for engagement reviews"
        if action == "end_sponsor_deputy":
            did = guard.ident(body.get("deputy_id"), "deputy")
            x = next((r for r in doc.get("sponsor_deputies", []) if r["deputy_id"] == did), None)
            if x is None or not (D.same(doc, actor, x["sponsor"]) or D.same(doc, actor, D.root_at(doc, now))):
                raise Refusal("the sponsor who named the deputy, or the root, ends it")
            rec = {"id": did, "at": now, "by": actor, "mode": "retire",
                   **self._end_note(did, now, self._reason(body) if body.get("reason") else None, "no_longer_needed")}
            return {"admin_revocations": [rec]}, f"end deputy {did}"
        # renew_engagement
        eid = guard.ident(body.get("engagement"), "engagement")
        rec = next((e for e in doc.get("engagements", []) if e["engagement_id"] == eid), None)
        old = G.details(self.store, rec) if rec else None
        if old is None:
            raise Refusal(f"there is no engagement {eid} with details on record to renew")
        if not old.get("end"):
            raise Refusal(f"{eid} has no end: there is nothing to renew")
        state = L.derive(doc, self.store, eid, now)["state"]
        if state not in ("active", "recert"):
            raise Refusal(f"{eid} is {state}: only an engagement in force is renewed; an ended one comes back by a "
                          "new proposal")
        end = guard.timestamp(body.get("end")) if body.get("end") else None
        if end is None:
            raise Refusal("give the new end")
        k = G.kinds(doc).get(old["kind"]) or {}
        role, why = RN.reviewer_role(doc, old, int(k.get("review_before_days") or 0), actor, now,
                                     RN.renewals_of(doc, eid))
        if role is None:
            raise Refusal(why)
        signin = getattr(self, "_signin", None) or {}
        ren = {"renewal_id": "RN-" + secrets.token_hex(6), "engagement": eid, "from": old["end"], "end": _iso(end),
               "by": actor, "at": now, "as": role,
               "amr": [str(x)[:40] for x in (signin.get("amr") or [])][:10]}
        if signin.get("acr"):
            ren["acr"] = str(signin["acr"])[:200]
        try:
            _, dig = G.stage(self.store, old, {"end": _iso(end)}, renewal=ren)
        except ValueError as e:
            raise Refusal(str(e)) from None
        return ({"engagements": [{**rec, "digest": dig}], "engagement_renewals": [ren]},
                f"renew {self._name(doc, rec['person']) or rec['person']}'s {old['kind']} engagement until "
                f"{_iso(end)[:10]}" + ("" if role == "sponsor" else f" (as the sponsor's {role})"))
