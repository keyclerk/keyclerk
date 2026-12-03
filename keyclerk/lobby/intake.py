# SPDX-License-Identifier: EUPL-1.2
"""The desk's intake of lobby requests (issue #21, decision 0036 points 9, 49 and 50).

    Intake(desk, cfg, client=None)        cfg is the desk configuration's `lobby` section
    Intake.poll() -> dict                 publish the manifest when the entries changed, pull, keep, acknowledge,
                                          publish the statuses waiting, minimise closed requests past their keep time
    Intake.visible(who) -> [summary]      the open requests this person decides, data-protection first, then by due date
    Intake.open(who, ref) -> record       the full request; the first look by a decider queues "being checked"
    Intake.decide(who, ref, outcome, text) refuse, accept, or mark done

A request is kept beside the records (the erasable side table `lobby_requests`, never in the change log) before the
pull's position is saved and before the lobby hears the home has it (review L1), so "received" on the requester's
status page means a person's queue holds it, and "being checked" starts only when a decider opens it. Every status is
queued on its record and published by the poll thread, again until the lobby takes it (L3); no network call is made
while the intake's lock is held (L8).

Who decides is resolved from the settings and records as they are now (L11): an access request by the people who
manage the members of its entry's group (decision 0036 point 50: the application's owner team), a data-protection
request by the data-protection group (the organisation's DPO, who owns the legal deadline), a partner report by its
organisation's contact and the entry's group. The root sees all of them; a request whose route names nothing is flagged
(L10). A viewer sees none: requests carry personal data and are need-to-know.

What a lobby request never does on its own: end, suspend or grant access. It is evidence that an address was possessed
(point 9). A partner report whose address is not at one of its organisation's domains is flagged, and even a matching
one only asks a person to check with the organisation's contact. An accepted access request stays open until a decider
marks its access set up (L6); a withdrawal from the request's own address applies until then (#27, L9). A closed
request is reduced to its reference, kind, state and dates after `keep_closed_days` (L5).
"""
from __future__ import annotations

import hashlib
import json
import random
import secrets
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from keyclerk.lobby import home as H

KIND = "lobby_requests"                    # the side table
OPEN, CLOSED = ("new", "open", "accepted"), ("refused", "done", "withdrawn")
OUTCOMES = {"refuse": "refused", "accept": "accepted", "done": "done"}
FIELDS = {"reference", "kind", "entry", "address", "fields", "lang", "checked_at", "deadline", "method",
          "received_at", "state", "route", "flags", "history", "opened_by", "opened_at", "outbox", "closed_at",
          "invitation"}                    # decision 0042: the invitation made from an accepted access request
KEEP_CLOSED_DAYS = 90
TEXT_BYTES = 300                           # the lobby's limit on a status text, in bytes (requests.go)


def _stamp(t: datetime | None) -> str | None:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if t else None


def _ts(s: str | None) -> datetime | None:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) if s else None


def record_errors(rec: dict, key: str) -> list[str]:
    """The side table's shape check (keyclerk.store.check_side)."""
    errs = []
    if not isinstance(rec, dict) or set(rec) - FIELDS or not {"reference", "kind", "state", "route"} <= set(rec):
        return ["a lobby request is an object of the known fields, with reference, kind, state and route"]
    if rec["reference"] != key:
        errs.append("filed under another reference")
    if rec["kind"] not in H.KINDS - {"withdraw", "remind"}:
        errs.append("an unknown kind")
    if rec["state"] not in OPEN + CLOSED:
        errs.append("an unknown state")
    return errs


def entry_id(entry: str) -> str:
    """The entry's own id: the attestation names it as <home key id>/<id>."""
    return entry.split("/", 1)[1] if "/" in entry else entry


def domain(address: str) -> str:
    return address.rpartition("@")[2].strip().lower()


def text_errors(text: str) -> list[str]:
    """What the lobby refuses in a status text (review L2): above 300 bytes, or not plain text."""
    if len(text.encode("utf-8")) > TEXT_BYTES:
        return [f"the text for the requester is at most {TEXT_BYTES} bytes (accented letters count double)"]
    if any(ord(c) < 32 or 0x202A <= ord(c) <= 0x202E or 0x2066 <= ord(c) <= 0x2069 for c in text):
        return ["the text for the requester is plain text, without control or direction characters"]
    return []


class Intake:
    def __init__(self, desk, cfg: dict, client=None):
        self.desk, self.cfg = desk, cfg
        self.entries = {e["id"]: e for e in cfg.get("entries", [])}
        self.lock = threading.Lock()                       # guards the side table writes; never held over the network
        self.client = client or self._client()             # used by the poll thread only
        self.keep_closed = timedelta(days=int(cfg.get("keep_closed_days", KEEP_CLOSED_DAYS)))
        from keyclerk.lobby import mail
        self.mailer = mail.from_config(cfg.get("mail"))   # the home's own mail (0036 point 49, 0042 point 3), or none
        if self.mailer is not None:                        # the lobby names sends_from in advance: the mail must match
            dom = self.mailer.sender.rsplit("@", 1)[1].lower()
            off = [e["id"] for e in self.entries.values() if (e.get("public") or {}).get("sends_from")
                   and dom != e["public"]["sends_from"] and not dom.endswith("." + e["public"]["sends_from"])]
            if off:
                raise ValueError(f"lobby.mail.from is at {dom}, but entries {', '.join(off)} name another sends_from: "
                                 "the requester was told where the mail comes from")

    def _client(self) -> H.LobbyHome:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        def hexfile(p):
            return bytes.fromhex(Path(p).read_text(encoding="utf-8").strip())
        sign = Ed25519PrivateKey.from_private_bytes(hexfile(self.cfg["sign_key_file"]))
        return H.LobbyHome(self.cfg["home"], sign, [hexfile(p) for p in self.cfg["enc_key_files"]],
                           self.cfg["lobby_key"], self.cfg["url"],
                           Path(self.cfg.get("state_file") or Path(self.desk.store.path) / "lobby-home.json"))

    # -- pulling -------------------------------------------------------------------------------------------------
    def _manifest(self) -> None:
        """Publish the entries when they differ from what this home published last (each publish raises the serial)."""
        offered = [{"id": e["id"], "public": e["public"], "routing": e["routing"]} for e in self.entries.values()]
        digest = hashlib.sha256(json.dumps(offered, sort_keys=True).encode("utf-8")).hexdigest()
        st = self.client.state
        if st.get("entries_digest") == digest and st.get("serial"):
            return
        self.client.publish(offered)
        st["entries_digest"] = digest
        self.client._save()

    def poll(self) -> dict:
        self._manifest()
        res = self.client.pull(commit=False)
        kept, withdrawn = [], []
        with self.lock:                                    # every request kept before anything says it arrived (L1)
            for r in res.requests:
                if r.kind in ("withdraw", "remind"):
                    hit = self._follow_up(r)
                    if hit:
                        withdrawn.append(hit)
                    continue
                if self._keep(r):
                    kept.append(r.reference)
        self.client.commit(res)
        if res.requests or res.failed or res.duplicates:
            self.client.acknowledge([r.digest for r in res.requests] + res.duplicates, [d for d, _ in res.failed])
        for a in res.alerts:
            self._note("lobby_alert", a)
        for d, why in res.failed:
            self._note("lobby_failed", f"a lobby request could not be opened ({d[:12]}): {why}")
        if hasattr(self.desk, "invitation_sweep"):
            self.desk.invitation_sweep()                   # decision 0042 point 7: an ended invitation closes it
        published = self._flush()
        self._sweep()
        return {"kept": kept, "withdrawn": withdrawn, "failed": len(res.failed), "alerts": res.alerts,
                "published": published}

    def _route(self, r) -> tuple[dict, list[str]]:
        e = self.entries.get(entry_id(r.entry)) or {}
        flags = []
        if r.kind == "partner_report":
            name = str(r.fields.get("organisation", "")).strip().casefold()
            org = self._org(name)
            if org is None:
                flags.append("organisation_unknown")
            elif domain(r.address) not in {d.strip().lower().lstrip("@") for d in org.get("domains") or []}:
                flags.append("sender_domain_mismatch")
            route = {"owner": "contact", "organisation": org["name"] if org else None}
        elif r.kind == "data_protection":
            route = {"owner": "dpo"}
        else:
            route = {"owner": "team"}
        if not e:
            flags.append("entry_unknown")
        cur = self._current(route, r.entry, r.kind)
        if not cur.get("group") and not cur.get("contact"):
            flags.append("route_unknown")                  # L10: only the root sees it; the deciders' queue is empty
        return route, flags

    def _org(self, name: str):
        doc = self.desk.store.load()
        return next((o for o in doc.get("connected_organisations", []) if o["name"].strip().casefold() == name), None)

    def _current(self, route: dict, entry: str, kind: str) -> dict:
        """Who decides now (L11): from the settings and the records as they are, never as they were at arrival."""
        from keyclerk import delegation as D
        doc = self.desk.store.load()
        groups = D._groups(doc)
        e = self.entries.get(entry_id(entry)) or {}
        group = self.cfg.get("data_protection_group") if kind == "data_protection" else e.get("group")
        contact = None
        if route.get("owner") == "contact" and route.get("organisation"):
            org = self._org(route["organisation"].strip().casefold())
            contact = org["contact"] if org else None
        return {"group": group if group in groups else None, "contact": contact, "team": e.get("group")}

    def _keep(self, r) -> bool:
        """Keep a request, once (L4): one delivered again leaves its record as it is, with a line in its history."""
        now = _stamp(self.desk.clock())
        old = self.desk.store.aside_get(KIND, r.reference)
        if old is not None:
            if old.get("history") is not None:
                old["history"].append({"at": now, "what": "delivered again by the lobby: kept as it was"})
                self.desk.store.aside_put(KIND, r.reference, old)
            return False
        route, flags = self._route(r)
        self.desk.store.aside_put(KIND, r.reference, {
            "reference": r.reference, "kind": r.kind, "entry": r.entry, "address": r.address, "fields": r.fields,
            "lang": r.lang, "checked_at": _stamp(r.checked_at), "deadline": _stamp(r.deadline), "method": r.method,
            "received_at": now, "state": "new", "route": route, "flags": flags,
            "history": [{"at": now, "what": "received"}], "opened_by": None, "opened_at": None,
            "outbox": [{"state": "received", "text": None, "who": "organisation"}], "closed_at": None})
        return True

    def _follow_up(self, r) -> str | None:
        """A withdrawal or a reminder names an earlier request: change it, never keep the follow-up itself. Returns the
        reference a withdrawal closed."""
        ref = str(r.fields.get("reference", ""))
        rec = self.desk.store.aside_get(KIND, ref)
        if rec is None or rec.get("history") is None:
            return None                                   # not this home's, erased or minimised: nothing to change
        now = _stamp(self.desk.clock())
        own = bool(rec.get("address")) and r.address.strip().casefold() == rec["address"].strip().casefold()
        if r.kind == "remind":
            if rec["state"] in CLOSED:
                return None                               # L13: a closed request is not reminded
            rec["history"].append({"at": now, "what": "reminded" if own else "reminded from another address"})
        elif rec["state"] in CLOSED:
            rec["history"].append({"at": now, "what": "withdrawal after the request was closed: nothing changed"})
        elif H.withdrawal_applies(r, _as_request(rec)):
            rec["state"], rec["closed_at"] = "withdrawn", now
            rec["history"].append({"at": now, "what": "withdrawn by the requester"})
            rec["outbox"] = [*rec.get("outbox", []), {"state": "withdrawn", "text": None, "who": ""}]
            self.desk.store.aside_put(KIND, ref, rec)
            return ref
        else:
            rec["history"].append({"at": now, "what": "withdrawal from another address: nothing changed"})
        self.desk.store.aside_put(KIND, ref, rec)
        return None

    def _flush(self) -> int:
        """Publish every queued status, oldest first, outside the lock; one the lobby cannot take now stays queued and
        is tried at the next poll (L3); one it refuses for good is noted and dropped."""
        sent = 0
        for _, rec in list(self.desk.store.aside_scan(KIND)):
            while rec.get("outbox"):
                s = rec["outbox"][0]
                try:
                    self.client.publish_status(rec["reference"], s["state"], s.get("text"), who=s.get("who", ""))
                except H.LobbyRefusal as e:
                    if e.code not in ("unknown_ref", "bad_fields", "stale"):
                        break
                    self._note("lobby_status_refused", f"status {s['state']} refused by the lobby ({e.code})")
                except (OSError, ValueError):
                    break
                else:
                    sent += 1
                    self._mail(rec, s)
                self._done_sending(rec["reference"], s)
                rec = self.desk.store.aside_get(KIND, rec["reference"]) or {}
        return sent

    def _mail(self, rec: dict, s: dict) -> None:
        """After a status reached the lobby: the invitation's mail always (it is the answer, and holds the link), any
        other status only for a requester who asked for mail on the form. A mail that fails is noted, never retried:
        the status page says it all."""
        from keyclerk.lobby import mail
        if self.mailer is None or not rec.get("address") or s.get("state") == "received":
            return
        if s.get("mail") == "invitation":
            subject, body = mail.invitation_mail(rec, s["link"], s["until"])
        elif (rec.get("fields") or {}).get("notify") == "yes":
            got = mail.status_mail(rec, s["state"], self.cfg["url"])
            if got is None:
                return
            subject, body = got
        else:
            return
        try:
            self.mailer.send(rec["address"], subject, body)
        except (OSError, ValueError) as e:           # smtplib's errors are OSErrors; never the address in the note
            self._note("lobby_mail_failed", f"a mail on request {rec['reference'][:6]}... could not be sent "
                       f"({type(e).__name__})")

    def _done_sending(self, ref: str, status: dict) -> None:
        with self.lock:
            rec = self.desk.store.aside_get(KIND, ref)
            if rec and rec.get("outbox") and rec["outbox"][0] == status:
                rec["outbox"] = rec["outbox"][1:]
                self.desk.store.aside_put(KIND, ref, rec)

    def _sweep(self) -> int:
        """L5: a closed request past its keep time keeps only its reference, kind, state and dates."""
        now, n = self.desk.clock(), 0
        with self.lock:
            for _, rec in list(self.desk.store.aside_scan(KIND)):
                if rec["state"] in CLOSED and rec.get("history") is not None and not rec.get("outbox") \
                        and _ts(rec.get("closed_at") or rec["received_at"]) + self.keep_closed <= now:
                    self.desk.store.aside_put(KIND, rec["reference"], {
                        "reference": rec["reference"], "kind": rec["kind"], "state": rec["state"], "route": {},
                        "received_at": rec["received_at"], "closed_at": rec.get("closed_at")})
                    n += 1
        return n

    def _note(self, action: str, summary: str) -> None:
        self.desk.store.note({"change_id": "C-" + secrets.token_hex(6), "action": action, "actor": None,
                              "outcome": "finding", "records": {}, "reasons": [], "summary": summary[:300]})

    # -- who decides -------------------------------------------------------------------------------------------------
    def _deciders_see(self, doc: dict, who: dict, rec: dict, now: datetime) -> bool:
        from keyclerk import delegation as D
        a = who.get("anchor")
        if not a or self.desk._person(doc, a) is None or rec.get("history") is None:
            return False
        if D.same(doc, a, D.root_at(doc, now)):
            return True
        cur = self._current(rec["route"], rec.get("entry", ""), rec["kind"])
        if cur.get("contact") and D.same(doc, a, cur["contact"]):
            return True
        g = cur.get("group")
        return bool(g) and D.authority(doc, a, g, "members", now)

    def visible(self, who: dict) -> list[dict]:
        doc, now = self.desk.store.load(), self.desk.clock()
        out = [summary(rec, now) for _, rec in self.desk.store.aside_scan(KIND)
               if rec["state"] in OPEN and self._deciders_see(doc, who, rec, now)]
        return sorted(out, key=lambda s: (s["kind"] != "data_protection", s["due"] or "9999", s["received_at"]))

    def _mine(self, who: dict, ref: str) -> dict:
        doc, now = self.desk.store.load(), self.desk.clock()
        rec = self.desk.store.aside_get(KIND, str(ref)[:64])
        if rec is None or not self._deciders_see(doc, who, rec, now):
            raise LookupError("there is no request with this reference that you decide")   # no existence oracle
        return rec

    def open(self, who: dict, ref: str) -> dict:
        with self.lock:
            rec = self._mine(who, ref)
            if rec["state"] == "new":
                now = _stamp(self.desk.clock())
                rec.update(state="open", opened_by=who["anchor"], opened_at=now)
                rec["history"].append({"at": now, "what": "opened", "by": who["anchor"]})
                rec["outbox"] = [*rec.get("outbox", []), {"state": "in_review", "text": None, "who": "organisation"}]
                self.desk.store.aside_put(KIND, rec["reference"], rec)
            return detail(rec, self.desk.clock(), self._current(rec["route"], rec["entry"], rec["kind"]))

    def invitation_status(self, ref: str, link: str, accept_by: str) -> None:
        """Decision 0042 point 7: an approved invitation's link, on the request's status page, for the requester."""
        with self.lock:
            rec = self.desk.store.aside_get(KIND, ref)
            if rec is None or rec["state"] in CLOSED:
                return
            lg = rec["lang"] if rec.get("lang") in _INVITED else "en"
            text = {lg: _INVITED[lg].format(until=accept_by[:10], link=link)}
            rec["history"].append({"at": _stamp(self.desk.clock()), "what": "invitation approved"})
            rec["outbox"] = [*rec.get("outbox", []), {"state": "in_review", "text": text, "who": "you",
                                                      "mail": "invitation", "link": link, "until": accept_by}]
            self.desk.store.aside_put(KIND, ref, rec)

    def invitation_ended(self, ref: str) -> None:
        """Decision 0042 point 7: the invitation expired, was cancelled or is void; the request closes as refused with
        a neutral reason (never why, never by whom)."""
        with self.lock:
            rec = self.desk.store.aside_get(KIND, ref)
            if rec is None or rec["state"] in CLOSED:
                return
            now = _stamp(self.desk.clock())
            rec["state"], rec["closed_at"] = OUTCOMES["refuse"], now
            rec["history"].append({"at": now, "what": "invitation ended before it was accepted"})
            rec["outbox"] = [*rec.get("outbox", []), {"state": "refused", "text": {
                rec["lang"]: _ENDED.get(rec["lang"], _ENDED["en"])}, "who": ""}]
            self.desk.store.aside_put(KIND, ref, rec)

    def redeemed(self, ref: str) -> None:
        """Decision 0042 point 7: the invitation redeemed; the request closes as approved, never naming by whom."""
        with self.lock:
            rec = self.desk.store.aside_get(KIND, ref)
            if rec is None or rec["state"] in CLOSED:
                return
            now = _stamp(self.desk.clock())
            rec["state"], rec["closed_at"] = OUTCOMES["done"], now
            rec["history"].append({"at": now, "what": "invitation redeemed"})
            rec["outbox"] = [*rec.get("outbox", []), {"state": "approved", "text": None, "who": ""}]
            self.desk.store.aside_put(KIND, ref, rec)

    def decide(self, who: dict, ref: str, outcome: str, text: str = "") -> dict:
        if outcome not in OUTCOMES:
            raise ValueError("an outcome is refuse, accept or done")
        text = " ".join(str(text or "").split())
        errs = text_errors(text)
        if errs:
            raise ValueError(errs[0])
        with self.lock:
            rec = self._mine(who, ref)
            kind, state = rec["kind"], rec["state"]
            if state in CLOSED:
                raise ValueError(f"this request is already {state}")
            if outcome == "accept" and (kind != "access" or state == "accepted"):
                raise ValueError("only an access request is accepted, once; mark it done when its access is set up"
                                 if kind == "access" else "only an access request is accepted; mark a data-protection "
                                 "request or a partner report done once it is handled")
            if outcome == "done" and kind == "access" and state != "accepted":
                raise ValueError("accept an access request first; mark it done once its access is set up")
            if outcome == "refuse" and not text:
                raise ValueError("say why, in a sentence the requester reads on their status page")
            if outcome == "done" and kind == "data_protection" and not text:
                raise ValueError("say what was done, in a sentence the requester reads (the answer itself goes by mail)")
            now = _stamp(self.desk.clock())
            words = {rec["lang"]: text} if text else None
            if outcome == "refuse":
                status = {"state": "refused", "text": words, "who": ""}
            elif outcome == "accept":                      # L6: not final until the access exists
                status = {"state": "in_review", "text": words or {rec["lang"]: _ACCEPTED.get(rec["lang"], _ACCEPTED["en"])},
                          "who": "organisation"}
            elif kind == "access":
                status = {"state": "approved", "text": words, "who": ""}
            else:                                          # L15: a neutral answer, never "approved"
                status = {"state": "answered", "text": words, "who": ""}
            rec["state"] = OUTCOMES[outcome]
            if rec["state"] in CLOSED:
                rec["closed_at"] = now
            rec["opened_by"], rec["opened_at"] = rec["opened_by"] or who["anchor"], rec["opened_at"] or now
            rec["history"].append({"at": now, "what": OUTCOMES[outcome] if outcome != "done" or kind != "access"
                                   else "access set up", "by": who["anchor"]})
            rec["outbox"] = [*rec.get("outbox", []), status]
            self.desk.store.aside_put(KIND, rec["reference"], rec)
            return detail(rec, self.desk.clock(), self._current(rec["route"], rec["entry"], rec["kind"]))


_INVITED = {"en": "Accept your invitation by {until}: {link} - your sponsor gives you a code.",
            "nl": "Aanvaard uw uitnodiging vóór {until}: {link} - uw sponsor geeft u een code.",
            "fr": "Acceptez votre invitation avant le {until} : {link} - votre parrain vous donne un code."}

_ENDED = {"en": "The invitation is no longer valid. Send a new request if you still need access.",
          "nl": "De uitnodiging is niet meer geldig. Dien een nieuwe aanvraag in als u nog toegang nodig hebt.",
          "fr": "L'invitation n'est plus valable. Envoyez une nouvelle demande si vous avez encore besoin d'un accès."}

_ACCEPTED = {"en": "Accepted. The organisation is setting up your access.",
             "nl": "Aanvaard. De organisatie zet uw toegang op.",
             "fr": "Acceptée. L'organisation met votre accès en place."}


def _as_request(rec: dict) -> H.Request:
    return H.Request(rec["reference"], rec["kind"], rec["entry"], rec["address"], rec["fields"],
                     _ts(rec["checked_at"]), _ts(rec["deadline"]), rec["method"], 0, "", rec["lang"])


def summary(rec: dict, now: datetime) -> dict:
    f = rec.get("fields") or {}
    about = (f.get("name") or (f"{f.get('right')} of personal data" if rec["kind"] == "data_protection" else None)
             or (f"from {f.get('organisation')}" if rec["kind"] == "partner_report" else None) or "")
    due = rec.get("deadline")
    return {"reference": rec["reference"], "kind": rec["kind"], "entry": entry_id(rec.get("entry", "")),
            "about": str(about)[:120], "state": rec["state"], "received_at": rec["received_at"], "due": due,
            "late": bool(due) and _ts(due) < now, "flags": rec.get("flags", []),
            "owner": rec["route"].get("owner", "team"),
            "reminded": any(h["what"] == "reminded" for h in rec.get("history", []))}


def detail(rec: dict, now: datetime, current: dict | None = None) -> dict:
    cur = current or {}
    return {**summary(rec, now), "address": rec.get("address", ""), "fields": rec.get("fields", {}),
            "lang": rec.get("lang", "en"), "checked_at": rec.get("checked_at"), "method": rec.get("method", "code"),
            "route": {"owner": rec["route"].get("owner", "team"), "group": cur.get("group"),
                      "contact": cur.get("contact"), "team": cur.get("team"),
                      "organisation": rec["route"].get("organisation")},
            "history": rec.get("history", []), "opened_by": rec.get("opened_by"), "opened_at": rec.get("opened_at"),
            "invitation": rec.get("invitation")}                   # decision 0042


def run(intake: Intake, every: int, stop: threading.Event | None = None) -> None:
    """The desk's poll loop (decision 0036 point 18: every 30 seconds with jitter); a failure is noted and retried."""
    from keyclerk import guard
    stop = stop or threading.Event()
    while not stop.wait(every * (0.8 + 0.4 * random.random())):
        try:
            intake.poll()
        except Exception as e:  # noqa: BLE001 - a failed pull is logged and retried; it never stops the desk
            print(f"lobby: {guard.safe_for_log(e, 300)}", flush=True)
