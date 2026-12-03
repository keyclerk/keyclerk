# SPDX-License-Identifier: EUPL-1.2
"""The desk's side of decision 0042: invitations from the lobby, the proposal flow, redemption at the home.

    invite               the sponsor proposes an invitation for an accepted lobby access request
    approve_invitation   a manager of the members of the entry's group approves it (a new code: approve again)
    redeem_invitation    the signed-in person, with the link's token and the code: one change makes the engagement
    confirm_redemption   the sponsor, for a person whose broker sent no verified address, with the code
    cancel_invitation    its sponsor, a manager of the entry's group or the root ends a pending invitation

The link's token and the code are made when an approval is signed (Desk._commit), handed to the signer, which keeps
only their HMACs, then the token goes to the lobby request's status and the code waits for the sponsor, once.
"""
from __future__ import annotations

import hashlib
import secrets as _secrets
import threading
import time
from collections import deque
from datetime import datetime, timedelta

from keyclerk import delegation as D
from keyclerk import guard

ACTIONS = ("invite", "approve_invitation", "redeem_invitation", "confirm_redemption", "cancel_invitation")
CODES = "invitation_codes"             # side: {invitation, code, until} for the sponsor, shown once, then gone
TRIES = "invitation_tries"             # side: wrong codes per invitation and person (point 5), never in the log
WAITING = "invitation_waiting"         # side: a person whose broker sent no verified address, for the sponsor


def _iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


class InvitationActions:
    """Mixed into Desk; uses its store, clock, Refusal, _next_id, _reserved, lobby."""

    _redeem_lock = threading.Lock()

    def _redeem_rate(self, iid: str, person: str) -> None:
        """Point 5: a rate limit before the signer, per signed-in person and per invitation, in memory (a restart
        forgets it; the five wrong codes per person are kept). Not logged: that is what it protects."""
        from keyclerk import invitations as I
        from keyclerk.desk import Throttled
        if not hasattr(self, "_redeem_tries"):
            self._redeem_tries = {}
        now = time.monotonic()
        with self._redeem_lock:
            if len(self._redeem_tries) > 10000:
                self._redeem_tries = {k: q for k, q in self._redeem_tries.items() if q and now - q[-1] < 3600}
            for key, (most, window) in ((("p", person), I.TRIES_PER_PERSON), (("i", iid), I.TRIES_PER_INVITATION)):
                q = self._redeem_tries.setdefault(key, deque())
                while q and now - q[0] > window:
                    q.popleft()
                if len(q) >= most:
                    raise Throttled("too many tries to accept an invitation in a short time: try again later")
            for key in (("p", person), ("i", iid)):
                self._redeem_tries[key].append(now)

    def _invitations_possible(self) -> None:
        from keyclerk.desk import Refusal
        if getattr(self.store, "follower", None) is None:          # the change log, whose signer holds the key
            raise Refusal("invitations need the change log's checking signer (it keeps the codes' HMAC key); this "
                          "desk keeps signed YAML")

    def _lobby_request(self, ref: str) -> dict:
        from keyclerk.desk import Refusal
        rec = self.store.aside_get("lobby_requests", guard.ident(ref, "reference")) if self.lobby else None
        if rec is None or rec.get("kind") != "access":
            raise Refusal("there is no access request with this reference that you decide")
        return rec

    def _redeemer(self, doc: dict, who: dict) -> str:
        """Who redeems an invitation: a person of the records, or someone signed in whom the records do not know yet;
        the redemption then brings their person record (0042 point 6)."""
        a = who.get("anchor")
        if not a:
            raise PermissionError("sign in at the home to accept your invitation")
        return self._anchor(a) if self._person(doc, a) is None else self._actor(doc, who)

    def _build_invitation(self, doc: dict, actor: str, body: dict, now: datetime) -> tuple[dict, str]:
        from keyclerk import engagements as G
        from keyclerk import invitations as I
        from keyclerk.desk import Refusal
        self._invitations_possible()
        action = body["action"]
        if action == "invite":
            req = self._lobby_request(body.get("request"))
            if req.get("state") != "accepted":
                raise Refusal("accept the access request first; then its sponsor proposes the invitation")
            group = (self.lobby._current(req["route"], req["entry"], req["kind"]) or {}).get("team")
            if not group:
                raise Refusal("the request's entry names no group: its managers approve the invitation")
            kind = guard.ident(body.get("kind"), "kind")
            k = G.kinds(doc).get(kind)
            if k is None or k.get("internal"):
                raise Refusal("an invitation makes an engagement of an outside kind (contractor, partner staff, ...)")
            org = str(body.get("organisation") or "")
            start = guard.timestamp(body["start"]) if body.get("start") else now
            end = guard.timestamp(body.get("end")) if body.get("end") else None
            if end is None:
                raise Refusal("an invitation's engagement needs an end")
            iid = self._next_id(doc, "invitations", "IV", "invitation_id", self._reserved())
            eid = "E-" + _secrets.token_hex(6)
            details = {"engagement_id": eid, "salt": _secrets.token_hex(16), "kind": kind, "organisation": org,
                       "start": _iso(start), "end": _iso(end), "sponsor": actor, "by": actor, "approved_by": []}
            errs = G.detail_errors(details)
            if errs:
                raise Refusal(errs[0])
            dig = G.digest(details)
            self.store.aside_put("engagement_details", G.staged_key(eid, dig), details)
            inv = {"invitation_id": iid, "request": hashlib.sha256(f"kc-request-v1|{iid}|{req['reference']}".encode()
                                                                   ).hexdigest(),
                   "group": group, "engagement": eid, "details": dig, "by": actor, "at": now}
            if body.get("self_registration") is True:          # point 5: an individual only
                if org not in ("", "individual"):
                    raise Refusal("only an individual's invitation allows an account made at the home itself")
                inv["self_registration"] = True
            self._invite_request = (iid, req["reference"])    # linked once the signer took it (_invitation_after)
            return {"invitations": [inv]}, f"invite the requester of {req['reference']} as {kind}"
        iid = guard.ident(body.get("invitation"), "invitation")
        inv = I.invitation(doc, iid)
        if inv is None:
            raise Refusal("there is no invitation with this id that you act on")
        if action == "cancel_invitation":
            st = I.state(doc, iid, now, self.store)
            if st == "redeemed":
                raise Refusal("this invitation was accepted already: end the engagement it made instead")
            if st in ("cancelled",):
                raise Refusal("this invitation is cancelled already")
            d0 = I.staged_details(self.store, inv) or {}
            if not (D.same(doc, actor, d0.get("sponsor")) or D.same(doc, actor, inv["by"])
                    or D.same(doc, actor, D.root_at(doc, now))
                    or D.authority(doc, actor, inv["group"], "members", now) is not None):
                raise Refusal("its sponsor, a manager of the entry's group or the root cancels an invitation")
            rec = {"id": iid, "at": now, "by": actor, "mode": "retire",
                   **self._end_note(iid, now, self._reason(body) if body.get("reason") else None, "no_longer_needed")}
            return {"admin_revocations": [rec]}, f"cancel invitation {iid}"
        if action == "approve_invitation":
            st = I.state(doc, iid, now, self.store)
            if st == "void":
                raise Refusal(f"invitation {iid} is void: {I.void_reason(doc, self.store, inv, now)}")
            first = next(iter(I.approvals(doc, iid)), None)
            accept_by = guard.timestamp(first["accept_by"]) if first else now + timedelta(days=I.ACCEPT_DAYS)
            aid = self._next_id(doc, "invitation_approvals", "IA", "approval_id", self._reserved())
            rec = {"approval_id": aid, "invitation": iid, "by": actor, "at": now, "accept_by": accept_by,
                   "code_until": now + timedelta(hours=I.CODE_HOURS), "token_hmac": "0" * 64, "code_hmac": "0" * 64}
            return {"invitation_approvals": [rec]}, f"approve invitation {iid}: a new link and code"
        # redeem_invitation, confirm_redemption
        token = str(body.get("token") or "")
        code = I.normal_code(body.get("code"))
        if action == "redeem_invitation":
            person, confirmed = actor, None
            signin = getattr(self, "_signin", None) or {}
            req = next((r for _, r in self.store.aside_scan("lobby_requests") if r.get("invitation") == iid), None)
            tries = self.store.aside_get(TRIES, f"{iid}.{person}") or {"n": 0}
            if tries["n"] >= I.MAX_WRONG:
                raise Refusal("this invitation is void for you after five wrong codes: ask your sponsor for a new one")
            self._redeem_rate(iid, person)
            email = str(signin.get("email") or "").strip().lower()
            if not (signin.get("email_verified") and email):
                self.store.aside_put(WAITING, iid, {"invitation": iid, "person": person, "token": token, "at": _iso(now),
                                                    "amr": [str(x)[:40] for x in (signin.get("amr") or [])][:10],
                                                    "idp": str(signin.get("idp") or "")[:100]})
                raise Refusal("your sign-in carries no verified e-mail address: your sponsor confirms you on a call and "
                              "enters the code for you (decision 0042)")
            if req is None or email != str(req.get("address", "")).strip().lower():
                raise Refusal("this invitation was sent to another address than the one you signed in with")
        else:
            w = self.store.aside_get(WAITING, iid)
            if w is None:
                raise Refusal("nobody is waiting for your confirmation on this invitation")
            person, confirmed, token = w["person"], actor, w["token"]
            self._redeem_rate(iid, person)
            self._signin = {"amr": w.get("amr") or [], "idp": w.get("idp") or ""}   # the person's own sign-in (N19)
            d0 = I.staged_details(self.store, inv)
            if not d0 or not D.same(doc, actor, d0.get("sponsor")):
                raise Refusal("only the invitation's sponsor confirms a person")
        d = I.staged_details(self.store, inv)
        aps = I.approvals(doc, iid)
        if d is None or not aps:
            raise Refusal(f"invitation {iid} is {I.state(doc, iid, now)}: it is not redeemed")
        why = I.issuer_error(doc, d, (getattr(self, "_signin", None) or {}).get("idp") or None, inv)
        if why:
            raise Refusal(why)
        got = {**d, "start": _iso(max(guard.timestamp(d["start"]), now)), "accept_by": aps[0]["accept_by"]
               if isinstance(aps[0]["accept_by"], str) else _iso(aps[0]["accept_by"])}
        dig = G.digest(got)
        self.store.aside_put("engagement_details", G.staged_key(d["engagement_id"], dig), got)
        eng = {"engagement_id": d["engagement_id"], "person": person, "digest": dig}
        acc = {"activation_id": self._next_id(doc, "activations", "AC", "activation_id", self._reserved()),
               "engagement": d["engagement_id"], "anchor": person, "at": now,
               "amr": [str(x)[:40] for x in ((getattr(self, "_signin", None) or {}).get("amr") or [])][:10]}
        if (getattr(self, "_signin", None) or {}).get("acr"):
            acc["acr"] = str(self._signin["acr"])[:200]
        if (getattr(self, "_signin", None) or {}).get("idp"):
            acc["idp"] = str(self._signin["idp"])[:100]      # the identity provider the sign-in came through
        red = {"redemption_id": self._next_id(doc, "invitation_redemptions", "IR", "redemption_id", self._reserved()),
               "invitation": iid, "engagement": d["engagement_id"], "at": now, **({"confirmed_by": confirmed}
                                                                                   if confirmed else {})}
        self._redeem_secrets = {"redemptions": {iid: {"token": token, "code": code}}, "_try": f"{iid}.{person}"}
        add = {"engagements": [eng], "activations": [acc], "invitation_redemptions": [red]}
        if not any(D.same(doc, person, a) for p in doc.get("persons", []) for a in p["anchors"]):
            add["persons"] = [{"person": "p-" + _secrets.token_hex(6), "kind": "external", "anchors": [person],
                               **({"organisation": d["organisation"]} if d.get("organisation") not in (None, "individual")
                                  else {})}]                      # pseudonymous: the name stays with the broker
        return add, f"redeem invitation {iid}"

    # --- around the signer ---------------------------------------------------------------------------------------

    def _invitation_secrets(self, entry: dict) -> dict:
        """Before a change is proposed to the signer: an approval's new link and code; a redemption's given ones."""
        from keyclerk import invitations as I
        recs = entry.get("records") or {}
        out: dict = {"approvals": {}}
        for a in recs.get("invitation_approvals") or []:
            token, code = I.new_secrets()
            out["approvals"][a["approval_id"]] = {"token": token, "code": code, "invitation": a["invitation"],
                                                  "code_until": a.get("code_until")}
        red = getattr(self, "_redeem_secrets", None) if recs.get("invitation_redemptions") else None
        self._redeem_secrets = None
        link, self._invite_request = getattr(self, "_invite_request", None), None
        if link and any(i.get("invitation_id") == link[0] for i in recs.get("invitations") or []):
            out["invites"] = {link[0]: link[1]}
        if red:
            out["redemptions"] = red["redemptions"]
            out["_try"] = red["_try"]
        if out["approvals"] or out.get("redemptions"):
            self.store.secrets_next = {k: {i: {"token": v["token"], "code": v["code"]} for i, v in val.items()}
                                       for k, val in out.items() if k in ("approvals", "redemptions")}
        return out

    def _invitation_after(self, pre: dict, ok: bool) -> None:
        """After the signer answered: the code waits for the sponsor, the link goes to the lobby request; a wrong
        redemption counts against that person; a right one closes the request."""
        self.store.secrets_next = None
        if not ok:
            if pre.get("_try"):
                t = self.store.aside_get(TRIES, pre["_try"]) or {"n": 0}
                self.store.aside_put(TRIES, pre["_try"], {"n": t["n"] + 1})
            return
        for iid, ref in (pre.get("invites") or {}).items():   # a refused proposal never names an invitation (walk
            req = self.store.aside_get("lobby_requests", ref)  # 2026-12-03: it left the request stuck on one)
            if req is not None:
                self.store.aside_put("lobby_requests", ref, {**req, "invitation": iid})
        doc = self.store.load()
        for _aid, s in (pre.get("approvals") or {}).items():
            iid = s["invitation"]
            self.store.aside_put(CODES, iid, {"invitation": iid, "code": s["code"], "until": str(s["code_until"])})
            self._lobby_invited(iid, s["token"], doc)
        for iid in (pre.get("redemptions") or {}):
            self.store.aside_delete(WAITING, iid)
            self._lobby_redeemed(iid)


    def _lobby_invited(self, iid: str, token: str, doc: dict) -> None:
        from keyclerk import invitations as I
        if not self.lobby:
            return
        req = next((r for _, r in self.store.aside_scan("lobby_requests") if r.get("invitation") == iid), None)
        if req is None:
            return
        until = I.approvals(doc, iid)[0]["accept_by"]
        until = until if isinstance(until, str) else _iso(until)
        self.lobby.invitation_status(req["reference"], f"{self.public_base}/#/invite/{iid}.{token}", until)

    def invitation_sweep(self) -> int:
        """Point 7, run with each lobby poll: an open lobby request whose invitation expired, was cancelled or is void
        closes as refused, with a neutral reason. Returns how many closed."""
        from keyclerk import invitations as I
        if not self.lobby or getattr(self.store, "follower", None) is None:
            return 0
        doc, now, n = self.store.load(), self.clock(), 0
        for _, req in list(self.store.aside_scan("lobby_requests")):
            iid = req.get("invitation")
            if not iid or req.get("state") in ("done", "refused", "withdrawn") or I.invitation(doc, iid) is None:
                continue
            if I.state(doc, iid, now, self.store) in I.END_STATES:
                self.lobby.invitation_ended(req["reference"])
                n += 1
        return n

    def _lobby_redeemed(self, iid: str) -> None:
        if not self.lobby:
            return
        req = next((r for _, r in self.store.aside_scan("lobby_requests") if r.get("invitation") == iid), None)
        if req is not None:
            self.lobby.redeemed(req["reference"])

    def invitation_code(self, who: dict, iid: str) -> dict:
        """The code for the sponsor, once: read and gone (0042 point 3)."""
        from keyclerk import invitations as I
        from keyclerk.desk import Refusal
        doc = self.store.load()
        inv = I.invitation(doc, guard.ident(iid, "invitation"))
        d = I.staged_details(self.store, inv) if inv else None
        if not d or not who.get("anchor") or not D.same(doc, self._anchor(who["anchor"]), d.get("sponsor")):
            raise Refusal("only the invitation's sponsor sees its code")
        c = self.store.aside_get(CODES, inv["invitation_id"])
        if c is None:
            raise Refusal("the code was shown already: approve the invitation again for a new one")
        self.store.aside_delete(CODES, inv["invitation_id"])
        return {"invitation": inv["invitation_id"], "code": c["code"], "until": c["until"]}
