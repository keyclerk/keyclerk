# SPDX-License-Identifier: EUPL-1.2
"""The desk: the core behind every KeyClerk front end (decision 0005).

People act on group administration here: a deputy adds and removes members, nests groups, creates subgroups and
delegates (part of) what they hold; the root trust owner does the same at the top. Every action is turned into the
record it would add, and the candidate records go through every engine check (the same checks the reconciler runs).
The answer is one of three:
  applied   the checks pass: a new records revision is written, signed and logged; the reconciler applies it next run
  pending   the only thing missing is a key someone else must add (a second key from outside the chain, the security
            officer): the change waits for that approval, and nothing else may complete it
  refused   the checks fail, with every reason in words
Nothing is decided here that the engine does not decide: the desk only finds the delegation an actor acts under and
builds records. Reads are views over the same records (who holds what and why, who manages what and through which
chain), filtered by who asks.

The store is a folder: records.yaml (the current revision) and records.yaml.sig (its detached Ed25519 signature, the
form the reconciler verifies), revisions/ (every revision kept), log.jsonl (one line per change, each carrying the
hash of the line before), pending.json (changes waiting for a key). One process writes it at a time. The log is
appended from a remembered head, read from its tail and verified as it grows, so its length costs nothing per call;
every person's writes are rate-limited (refused attempts included), so nobody can grow it to stop the desk.

Every front end, the bundled one included, reaches this through the HTTP API (keyclerk.api) and its contract
(schema/api.openapi.json); nothing here knows about HTTP.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import secrets
import sys
import threading
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from keyclerk import delegation as D, guard, records, remedies, seats as S
from keyclerk import qr as qr_mod

ACTIONS = ("add_member", "include_group", "end_membership", "create_group", "delegate", "end_delegation",
           "appoint_approver", "end_approver", "review_membership", "exclude_edges",                       # 0.29
           "create_pool", "assign_seat", "unassign_seat", "name_deputy", "remove_deputy", "confirm_pool",  # 0035 D3
           "end_pool",
           "migrate_engagements", "confirm_engagement", "end_engagement",                                  # 0038 point 26
           "accept_invitation",                                                                 # 0038 slice 1b
           "invite", "approve_invitation", "redeem_invitation", "confirm_redemption", "cancel_invitation",   # 0042
           "renew_engagement", "name_sponsor_deputy", "end_sponsor_deputy",                                # 0043
           "register_visit", "record_entry", "acknowledge_arrival", "confirm_guest", "record_departure",  # decision 0009
           "issue_qr", "issue_badge", "return_badge", "add_attendee", "register_on_site",
           "enrol_edge", "enrol_person_key", "grant_visit_lease", "end_edge_record", "rotate_edge",
           "end_edge_node")                                                          # decision 0014; 0041
EDGE_ACTIONS = ACTIONS[ACTIONS.index("enrol_edge"):]
VISIT_ACTIONS = ACTIONS[ACTIONS.index("register_visit"):ACTIONS.index("enrol_edge")]
SEAT_ACTIONS = ("create_pool", "assign_seat", "unassign_seat", "name_deputy", "remove_deputy", "confirm_pool",
                "end_pool")
KEY_ERRORS = ("second key", "security officer's key", "manager's key")
WHAT_KINDS = {"memberships", "delegations", "groups", "approvers", "admin_revocations"}   # Desk._what's own words
WHAT_MAX = 250                                  # an enrolment's 200 targets each on a line (U-19)
_NOT_COUNTING = re.compile(r"; [^;]*? does not count: .*$")


def _bare(reasons) -> set[str]:
    """Reasons without their "; X does not count: why" tail: a key that does not count only adds that tail to the
    same reason, which is no progress."""
    return {_NOT_COUNTING.sub("", r) for r in reasons}


APPROVERS_SHOWN = 3                  # names in "who can do it"; each is confirmed by a full evaluation (until 0022)
GROUP_ID = re.compile(r"[a-z0-9][a-z0-9-]{1,62}")
PENDING_DAYS = 7
MAX_PENDING = 500                     # changes waiting at once, across everyone
LOG_PAGE = 200
LOG_TAIL_BYTES = 4 * 1024 * 1024      # how much of the log's end a page reads
LOG_LINE_BYTES = 256 * 1024
VISIT_KINDS = (("visits", "visit_id"), ("visit_events", "event_id"), ("badges", "badge_id"))
WRITES_PER_WINDOW, WRITE_WINDOW = 30, 600   # per person: ample for real work, too few to flood the log
FULL_VERIFY_SECONDS = 600


SIGN_OWN = ("your own signature: this change needs it (it is high risk, or it is your own word, such as a confirmation),"
            " so you sign it at the broker before it applies")   # decision 0015

class Refusal(Exception):
    """An action refused before the checks, with a reason meant for the person who asked, and the next steps that
    would complete what they set out to do (keyclerk.remedies)."""

    def __init__(self, message: str = "", next_steps: list | None = None):
        super().__init__(message)
        self.next = next_steps or []


class Throttled(Refusal):
    """Too many writes from one person in the window; not logged (that is what it protects)."""


class _Dumper(yaml.SafeDumper):
    def ignore_aliases(self, data):      # the records loader refuses aliases, so none are ever written
        return True


def who_name(desk, doc: dict, p: dict) -> str:
    return desk._party_name(doc, p)


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _iso(t) -> str | None:
    if t is None:
        return None
    return (t if isinstance(t, datetime) else guard.timestamp(t)).astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _jsonable(x):
    return json.loads(json.dumps(x, default=lambda o: _iso(o) if isinstance(o, datetime) else str(o)))


# --- the store ----------------------------------------------------------------------------------------------------

def _count_entry(entry: dict) -> None:
    """Decision 0018 H2: every logged change by outcome, every refusal reason by who can resolve it."""
    from keyclerk import metrics
    outcome = str(entry.get("outcome") or "other")
    if outcome == "preview":
        return
    metrics.inc("keyclerk_changes_total", outcome=outcome)
    if outcome in ("refused", "pending"):
        for r in (entry.get("reasons") or [])[:20]:
            kind = remedies.match(str(r))[2]
            metrics.inc("keyclerk_refusals_total", reason_class=kind if kind in ("approvers", "managers", "root") else "other")


class StoreFault(RuntimeError):
    """The store is in a state the desk will not repair on its own: restore it from a backup."""


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _atomic(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + ".tmp")
    with tmp.open("wb") as h:
        h.write(data)
        h.flush()
        os.fsync(h.fileno())
    os.replace(tmp, path)


class DeskFiles:
    """What a desk store keeps in its directory whatever holds the records (decision 0022 S5): the lock of its one
    writer, the activity log (log.jsonl, each line chained to the one before and signed by the records key or the
    checking signer), the pending changes and the view log. A store sets path, _signer, _key, _pub, _wlock, _head,
    _verified and _commit_sig, and gives revision()."""
    VIEW_LOG_MAX = 5_000_000      # bytes; beyond it the log rotates to a kept archive
    VIEW_LOG_KEEP_DAYS = 400      # default retention of the archives (about 13 months, decision 0009 D6)

    # --- notes: why something happened, kept outside the signed records (keyclerk.notes, decision 0038 H2) ---------

    ASIDE_KINDS = ("notes", "engagement_details", "lobby_requests")   # outside the signed records, erasable (0038, #21)

    def _aside_path(self, kind: str, key: str) -> Path:
        """A side record's file, named by the sha256 of its key: a key may hold ':' or '/', which no file name may."""
        if kind not in self.ASIDE_KINDS:
            raise StoreFault(f"{kind}: not a kind kept beside the records")
        return self.path / kind / f"{_sha(guard.ident(key, 'record').encode('utf-8'))[:40]}.json"

    def aside_put(self, kind: str, key: str, rec: dict) -> None:
        (self.path / kind).mkdir(exist_ok=True)
        _atomic(self._aside_path(kind, key), json.dumps(rec, sort_keys=True).encode("utf-8"))

    def aside_get(self, kind: str, key: str) -> dict | None:
        p = self._aside_path(kind, key)
        try:
            return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None
        except (OSError, ValueError):
            return None

    def aside_delete(self, kind: str, key: str) -> None:
        self._aside_path(kind, key).unlink(missing_ok=True)

    def aside_scan(self, kind: str):
        """Every side record of a kind, as (file stem, record); one that cannot be read is skipped."""
        if kind not in self.ASIDE_KINDS:
            raise StoreFault(f"{kind}: not a kind kept beside the records")
        for p in sorted((self.path / kind).glob("*.json")) if (self.path / kind).is_dir() else []:
            try:
                yield p.stem, json.loads(p.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue

    def note_put(self, key: str, rec: dict) -> None:
        self.aside_put("notes", key, rec)

    def note_get(self, key: str) -> dict | None:
        return self.aside_get("notes", key)

    def note_delete(self, key: str) -> None:
        self.aside_delete("notes", key)

    def log_view(self, entry: dict) -> None:
        """Append who looked at whose graph (decision 0009: every look is logged); never the content. A full log
        rotates to views-<UTC time>.log, so reads cannot push earlier looks out of the record; archives are deleted
        after store.view_log_keep_days."""
        p = self.path / "views.log"
        line = json.dumps(entry, default=str, sort_keys=True) + "\n"
        try:
            if p.exists() and p.stat().st_size > self.VIEW_LOG_MAX:
                self._rotate_views(p)
            with open(p, "a", encoding="utf-8") as f:
                f.write(line)
        except OSError:
            pass

    def _rotate_views(self, p: Path) -> None:
        from keyclerk import clock, config
        now = clock.now()
        stamp = now.strftime("%Y%m%dT%H%M%SZ")
        archive, n = self.path / f"views-{stamp}.log", 1
        while archive.exists():
            n += 1
            archive = self.path / f"views-{stamp}-{n}.log"
        os.replace(p, archive)
        keep = int(((config.current() or {}).get("store") or {}).get("view_log_keep_days", self.VIEW_LOG_KEEP_DAYS))
        cutoff = (now - timedelta(days=keep)).strftime("%Y%m%dT%H%M%SZ")
        for old in self.path.glob("views-*.log"):
            if old.name[6:22] < cutoff:                # the time it was closed: every look in it is older
                old.unlink(missing_ok=True)

    def _hold(self) -> None:
        self._lockf = open(self.path / "desk.lock", "a+b")   # noqa: SIM115 - held for the life of the store
        try:
            if os.name == "nt":
                import msvcrt
                self._lockf.seek(0)
                msvcrt.locking(self._lockf.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self._lockf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self._lockf.close()
            raise StoreFault("another desk process holds this store: one writer at a time") from None

    def close(self) -> None:
        if not self._lockf.closed:
            self._lockf.close()                               # the operating system drops the lock with the file

    def _line_keys(self) -> list:
        """The keys that signed this desk's lines, oldest first: after a records-key rotation (#41) the keys of the
        history this desk's own store verified against the pins (review N4: never what the signer offers); otherwise
        the one key."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        st = getattr(getattr(self, "follower", None), "store", None)
        h = getattr(st, "pinned", None)
        if h is None or isinstance(h, str):
            return [self._pub]
        return [Ed25519PublicKey.from_public_bytes(bytes.fromhex(w["key"])) for w in h.doc["keys"]]

    def _key_floor_file(self):
        return self.path / "log-key-floor"

    def _signed(self, e: dict, floor: int | None = None) -> int | None:
        """The index of the key that signed this line (the newest key is the last); None when none did. With floor,
        only that key or a later one counts: once a newer key signs, an older one never signs again (#41)."""
        keys = getattr(self, "_keys_cache", None)
        if not keys:
            keys = self._keys_cache = self._line_keys()
        for i, k in enumerate(keys):
            if floor is not None and i < floor:
                continue
            try:
                k.verify(bytes.fromhex(e["signature"]), e["sha256"].encode())
                return i
            except Exception:   # noqa: BLE001 - absent, malformed or wrong: not signed by this key
                continue
        return None

    def _lines(self, start: int = 0):
        """(end offset, line bytes) of every complete line from start on, streamed."""
        f = self.path / "log.jsonl"
        if not f.exists():
            return
        with f.open("rb") as h:
            h.seek(start)
            pos = start
            while True:
                line = h.readline(LOG_LINE_BYTES + 1)
                if not line.endswith(b"\n"):
                    return                                  # the end, or a line too long: the walk stops here
                pos += len(line)
                yield pos, line

    def _append(self, entry: dict, commit_raw: bytes | None = None) -> dict:
        with self._wlock:
            if self._head is None:
                self._head = (0, "0" * 64)
                for _, line in self._lines():
                    try:
                        e = json.loads(line)
                        self._head = (int(e["seq"]), str(e["sha256"]))
                    except (ValueError, KeyError, TypeError):
                        self._head = (self._head[0] + 1, "broken")   # verify_log names it; the chain stays visibly broken
            seq, prev = self._head
            _count_entry(entry)
            body = {"seq": seq + 1, "at": _iso(_now()), "revision": self.revision(), **_without_visitors(entry), "prev": prev}
            body["sha256"] = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
            if self._signer is not None:                    # the signer checks a commit before it signs its line
                if commit_raw is not None:
                    out = self._signer.commit(commit_raw.decode("utf-8"), body)
                    body["signature"], self._commit_sig = out["line_signature"], out["records_signature"].encode()
                else:
                    body["signature"] = self._signer.sign_line(body)
            else:
                body["signature"] = self._key.sign(body["sha256"].encode()).hex()
            line = json.dumps(body, sort_keys=True) + "\n"
            if len(line.encode()) > LOG_LINE_BYTES:
                raise Refusal("this change is too large to keep on record")
            with (self.path / "log.jsonl").open("a", encoding="utf-8") as h:
                h.write(line)
                h.flush()
                os.fsync(h.fileno())
            self._head = (seq + 1, body["sha256"])
            return body

    def note(self, entry: dict) -> dict:
        """An activity line the desk signs (decision 0022's DeskStore protocol): refused, pending, an edge event."""
        return self._append(entry)

    def log(self, limit: int = LOG_PAGE) -> list[dict]:
        """The last entries, read from the end of the log, whatever its length."""
        f = self.path / "log.jsonl"
        if not f.exists():
            return []
        size = f.stat().st_size
        with f.open("rb") as h:
            h.seek(max(0, size - LOG_TAIL_BYTES))
            tail = h.read(LOG_TAIL_BYTES)
        lines = tail.split(b"\n")
        if size > LOG_TAIL_BYTES:
            lines = lines[1:]                                   # the first one is cut
        out = []
        for x in lines[-limit - 1:]:
            try:
                e = json.loads(x) if x.strip() else None
            except ValueError:
                e = {"outcome": "unreadable", "reasons": ["a log line does not read"]}
            if isinstance(e, dict):
                e.pop("signature", None)
                out.append(e)
        return out[-limit:]

    def verify_log(self) -> list[str]:
        """Every break in the hash chain of the change log and every line not signed by this desk: the new part each
        call, the whole of it now and then."""
        start, prev, errs, n, full_at = self._verified
        f = self.path / "log.jsonl"
        size = f.stat().st_size if f.exists() else 0
        if size < start or time.monotonic() - full_at > FULL_VERIFY_SECONDS:
            start, prev, errs, n, full_at = 0, "0" * 64, [], 0, time.monotonic()
        errs = list(errs)
        self._keys_cache = self._line_keys()
        full = start == 0                          # a full verify, from the first line
        floor = 0 if full else getattr(self, "_key_floor", 0)
        for end, line in self._lines(start):
            n += 1
            try:
                e = json.loads(line)
                got = self._signed(e, floor)
                signed = got is not None
                floor = got if signed else floor
                e.pop("signature", None)
                sha = e.pop("sha256")
                ok = signed and e["prev"] == prev and hashlib.sha256(json.dumps(e, sort_keys=True).encode()).hexdigest() == sha
            except (ValueError, KeyError, TypeError, AttributeError):
                ok, sha = False, "broken"
            if not ok:
                errs.append(f"log line {n} does not chain or is not signed by this desk")
            prev, start = sha, end
        held = 0                                   # the newest key a line was ever seen signed by (review N4)
        try:
            held = int(self._key_floor_file().read_text(encoding="utf-8").strip() or 0)
        except (OSError, ValueError):
            held = 0
        if full and floor < held:
            errs.append(f"the activity log no longer holds a line signed by records key {held + 1} of the history: it was "
                        "rewritten with an older key; restore the desk's state from a backup")
        elif floor > held:
            tmp = self._key_floor_file().with_suffix(".tmp")
            with open(tmp, "w", encoding="utf-8", newline="\n") as h:
                h.write(str(floor))
                h.flush()
                os.fsync(h.fileno())
            os.replace(tmp, self._key_floor_file())
        self._verified = (start, prev, errs[:100], n, full_at)
        self._key_floor = floor
        return errs[:100]

    def pending(self) -> dict:
        f = self.path / "pending.json"
        if not f.exists():
            return {}
        try:
            p = json.loads(f.read_text(encoding="utf-8"))
            if isinstance(p, dict):
                return p
        except (ValueError, UnicodeDecodeError):
            pass
        with self._wlock:                                     # changed outside the desk: set aside, on record
            stamp = _now().strftime("%Y%m%dT%H%M%SZ")
            if f.exists():
                os.replace(f, self.path / f"pending.json.corrupt-{stamp}")
            self._append({"action": "recover", "actor": None, "outcome": "recovered",
                          "reasons": ["an unreadable pending file was set aside: the changes it held must be proposed again"]})
        return {}

    def save_pending(self, p: dict) -> None:
        with self._wlock:
            _atomic(self.path / "pending.json", json.dumps(p, sort_keys=True).encode("utf-8"))


REPORT_FIELDS = {"applied_serial", "attestation", "drift", "records_head", "removals", "bastion", "activation",
                 "unlocks",                                   # unlocks: edge protocol 1.7
                 "standby"}                                   # 1.9 (0041): a node the bundle does not name active
ACTIVATION_BY = ("witness", "local_witness", "break_glass")     # edge protocol 1.5, decision 0031 point 2
EVIDENCE_FIELDS = {"seq", "prev", "sha256", "size", "session", "at"}
# What a bastion enforces by itself, so it still holds while the edge's agent is down (edge protocol 1.4, decision 0030
# point 7); what every adapter does through the bastion's API is the conformance profile, never a token.
BASTION_CAPABILITIES = ("expires_grants", "time_windows", "ends_sessions_on_revoke", "caps_session_hours",
                        "records_sessions", "injects_credentials", "matches_subject", "second_key")
ADAPTER_ABILITIES = ("reads_hardening", "names_person",          # what the edge's adapter does beyond the profile
                     "extends_grants")              # 1.8: moves a grant's expiry without ending its sessions (#53)
MAX_REMOVALS = 500


def _zoned(v, what: str) -> datetime:
    try:
        at = datetime.fromisoformat(v.replace("Z", "+00:00")) if isinstance(v, str) else None
    except ValueError:
        at = None
    if at is None or at.tzinfo is None:
        raise guard.InputRejected(f"{what}: a time with its zone, such as 2026-11-04T09:30:00Z")
    return at.astimezone(timezone.utc)


def _activation(body: dict, now: datetime) -> dict | None:
    """A report's activation (edge protocol 1.5): how this node became the active one. {by, at, statement?}: by a
    majority with the core's witness, with the site's own witness device, or by break-glass, which carries the site
    key's promotion statement whole. Its signature is checked by the desk against the edge's site key."""
    if "activation" not in body:
        return None
    a = body["activation"]
    if not isinstance(a, dict) or not {"by", "at"} <= set(a) <= {"by", "at", "statement"} or a.get("by") not in ACTIVATION_BY:
        raise guard.InputRejected(f"activation: {{by: {' | '.join(ACTIVATION_BY)}, at, statement?}}")
    at = _zoned(a["at"], "activation.at")
    if at > now + timedelta(minutes=5):
        raise guard.InputRejected("activation.at is in the future")
    if (a["by"] == "break_glass") != ("statement" in a):
        raise guard.InputRejected("a break-glass activation carries the site key's promotion statement, and only it does")
    return {"by": a["by"], "at": _iso(at), **({"statement": a["statement"]} if "statement" in a else {})}


UNLOCK_GRANT_FIELDS = {"node", "nonce", "person", "target", "fingerprint", "minutes", "receipt", "granted_at", "ended_at"}
RECEIPT = re.compile(r"[A-Z2-7]{6}")


def _unlocks(body: dict, now: datetime) -> list[dict]:
    """A report's unlocks (edge protocol 1.7): each grant the edge made from a phoned unlock code, {node, nonce, person,
    target, fingerprint, minutes, receipt, granted_at, ended_at | null}; at most 50 a report."""
    if "unlocks" not in body:
        return []
    got = body["unlocks"]
    if not isinstance(got, list) or len(got) > 50:
        raise guard.InputRejected("unlocks: a list of at most 50 grants")
    out = []
    for u in got:
        if not isinstance(u, dict) or set(u) != UNLOCK_GRANT_FIELDS:
            raise guard.InputRejected(f"each unlock is {{{', '.join(sorted(UNLOCK_GRANT_FIELDS))}}}")
        m = u["minutes"]
        if not isinstance(m, int) or isinstance(m, bool) or not 1 <= m <= 1440:
            raise guard.InputRejected("unlocks[].minutes: 1 to 1440")
        if not isinstance(u["receipt"], str) or not RECEIPT.fullmatch(u["receipt"]):
            raise guard.InputRejected("unlocks[].receipt: 6 base32 characters, upper case")
        granted = _zoned(u["granted_at"], "unlocks[].granted_at")
        if granted > now + timedelta(minutes=5):
            raise guard.InputRejected("unlocks[].granted_at is in the future")
        ended = _iso(_zoned(u["ended_at"], "unlocks[].ended_at")) if u["ended_at"] is not None else None
        out.append({"node": guard.text(u["node"], "node", 64), "nonce": guard.text(u["nonce"], "nonce", 64),
                    "person": guard.text(u["person"], "person", 256), "target": guard.ident(u["target"], "target"),
                    "fingerprint": guard.text(u["fingerprint"], "fingerprint", 120), "minutes": m,
                    "receipt": u["receipt"], "granted_at": _iso(granted), "ended_at": ended})
    return out


def _subjects(recs: dict) -> list[str]:
    """The people a change's records are about (U-21): a member, a delegate, a named approver, a key's owner, a visit
    lease's holder. None of them adds a key to it."""
    out = []
    for m in recs.get("memberships", []):
        out.append((m.get("member") or {}).get("anchor"))
    out += [d.get("delegate") for d in recs.get("delegations", [])]
    out += [a.get("anchor") for a in recs.get("approvers", [])]
    out += [k.get("anchor") for k in recs.get("person_keys", [])]
    out += [v.get("person") for v in recs.get("edge_visit_leases", [])]
    return [x for x in out if x]


def end_note_key(rid, at) -> str:
    """The key of an end's note (decision 0038 H2): the record ended and the moment, so a record ended twice keeps two."""
    ts = at if isinstance(at, datetime) else guard.timestamp(at)
    return f"end-{rid}-{ts.astimezone(timezone.utc).strftime('%Y%m%dT%H%M%S%f')}"


def _report_14(body: dict, now: datetime) -> tuple[dict | None, list[dict], dict | None]:
    """The report members of edge protocol 1.4, each checked: the records head the edge applied, the removals its
    adapter confirmed, and its bastion's declared capabilities (tokens this desk does not know are kept apart and
    ignored, so a newer agent never breaks an older desk). Absent members are None or empty: a missing declaration
    means unknown, never a bastion without capabilities."""
    from keyclerk import edge as E
    head = None
    if "records_head" in body:
        errs = E.records_head_errors(body["records_head"])
        if errs:
            raise guard.InputRejected(errs[0])
        head = dict(body["records_head"])
    removals = []
    if "removals" in body:
        r = body["removals"]
        if not isinstance(r, list) or len(r) > MAX_REMOVALS:
            raise guard.InputRejected(f"removals: a list of at most {MAX_REMOVALS} {{lease_id, system, at}}")
        for x in r:
            if not isinstance(x, dict) or set(x) != {"lease_id", "system", "at"}:
                raise guard.InputRejected("a removal is {lease_id, system, at}: the lease, the bastion and when its "
                                          "assignment was removed")
            at = _zoned(x["at"], "removals.at")
            if at > now + timedelta(minutes=5):
                raise guard.InputRejected("removals.at is in the future")
            removals.append({"lease_id": guard.ident(x["lease_id"], "lease_id"),
                             "system": guard.text(x["system"], "system", 80), "at": _iso(at)})
    bastion = None
    if "bastion" in body:
        b = body["bastion"]
        if (not isinstance(b, dict) or not {"product", "version", "capabilities"} <= set(b)
                <= {"product", "version", "capabilities", "adapter"}
                or not isinstance(b["capabilities"], list) or not isinstance(b.get("adapter", []), list)
                or len(b["capabilities"]) > 32 or len(b.get("adapter", [])) > 16
                or not all(isinstance(t, str) and len(t) <= 64 for t in b["capabilities"] + b.get("adapter", []))):
            raise guard.InputRejected("bastion: {product, version, capabilities [token], adapter? [token]}")
        tokens = set(b["capabilities"]) | set(b.get("adapter", []))
        bastion = {"product": guard.text(b["product"], "product", 64), "version": guard.text(b["version"], "version", 64),
                   "capabilities": sorted(set(b["capabilities"]) & set(BASTION_CAPABILITIES)),
                   "adapter": sorted(set(b.get("adapter", [])) & set(ADAPTER_ABILITIES)),
                   "unknown": sorted(tokens - set(BASTION_CAPABILITIES) - set(ADAPTER_ABILITIES))}
    return head, removals, bastion


class YamlStore(DeskFiles):
    """One desk process per store (a lock file held while it lives). A commit is written ahead: first the revision
    file, then a log line the desk signs (it names the revision and its hash), then the published records and their
    signature. At start, and whenever the published records differ from what the desk last wrote, the store repairs
    what a crash or a stray write can leave, but only towards a revision a signed log line vouches for: a log line cut
    by a crash is set aside, an unreadable pending file is set aside, revision files no log line vouches for are set
    aside, and the vouched revision is published again. Anything else is a StoreFault: the desk does not start."""

    def __init__(self, path: Path, signing_key: Path | None, seed: Path | None = None, signer=None):
        """signing_key: the records key in this process; or signer: the checking signer (decision 0015), which holds
        it in its own process and signs a revision only after its own checks."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
        self.path = Path(path)
        self.key_path = Path(signing_key) if signing_key else None
        (self.path / "revisions").mkdir(parents=True, exist_ok=True)
        self._signer = signer
        if signer is not None:
            self._key = None
            self._pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(signer.public_key()))
        else:
            self._key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(guard.read_bounded(self.key_path, 200).strip()))
            self._pub = self._key.public_key()
        self._commit_sig: bytes | None = None
        self._wlock = threading.RLock()
        self._hold()
        self._rev, self._sha, self._sig = 0, None, None
        self._parsed: tuple[str, dict] | None = None        # (sha256 of the records, their parse): parse once per change
        self._merged: tuple[str, dict] | None = None        # (records and visits key, the merged document)
        self._visits: dict[str, str] = {}                     # visit id -> sha256 of the file the log vouches for
        self._vparsed: dict[str, dict] = {}                   # sha256 -> the parsed visit file
        (self.path / "visits").mkdir(exist_ok=True)
        self._head: tuple[int, str] | None = None             # (last seq, last sha256) of the log
        self._verified = (0, "0" * 64, [], 0, 0.0)             # (bytes, prev sha, errors, lines, when fully checked)
        self.recovered: list[str] = []
        fresh = not any((self.path / n).exists() for n in ("records.yaml", "log.jsonl")) \
            and not any((self.path / "revisions").glob("*.yaml"))
        if fresh:
            if seed is None:
                raise FileNotFoundError("an empty desk store needs --seed records")
            doc = records.loads(guard.read_bounded(Path(seed)))
            if signer is None:                    # the signer judges a first revision itself; in process, the store does
                from keyclerk.reconcile import check_records
                errors = check_records(doc)
                if errors:
                    raise StoreFault(f"the seed records are refused, nothing was signed: {'; '.join(errors[:3])}")
            self.commit(doc, {"action": "seed", "actor": None, "outcome": "applied"})
        else:
            self._recover()

    # --- signatures -------------------------------------------------------------------------------------------------

    def public_key_hex(self) -> str:
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        return self._pub.public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

    # --- records ----------------------------------------------------------------------------------------------------

    def raw(self) -> bytes:
        raw = guard.read_bounded(self.path / "records.yaml").encode("utf-8")
        if self._sha is not None and (_sha(raw) != self._sha or self._sig_bytes() != self._sig):
            with self._wlock:                                 # changed outside the desk, or a commit is publishing
                raw = guard.read_bounded(self.path / "records.yaml").encode("utf-8")
                if _sha(raw) != self._sha or self._sig_bytes() != self._sig:
                    raw = self._republish("the published records or their signature changed outside the desk")
        return raw

    def _sig_bytes(self) -> bytes | None:
        f = self.path / "records.yaml.sig"
        return f.read_bytes() if f.exists() else None

    def _records(self) -> dict:
        """The signed records alone, parsed once per revision (a parse grows with the records)."""
        raw = self.raw()
        key = _sha(raw)
        cached = self._parsed
        if cached is None or cached[0] != key:
            cached = (key, records.loads(raw.decode("utf-8")))
            self._parsed = cached
        return cached[1]

    def state_key(self) -> str:
        """Changes whenever the records or any visit change."""
        return _sha(self.raw()) + ":" + _sha(json.dumps(sorted(self._visits.items())).encode())

    def legacy_visits(self) -> bool:
        """A store written before 0.16 keeps its visits inside the records; it goes on doing so until it is seeded again."""
        return any(self._records().get(k) for k, _ in VISIT_KINDS)

    def load(self) -> dict:
        """The records with the visits merged in, built once per change and handed out as a copy, so no request can
        change what the next one reads. Visits live in their own files: personal data of visitors is not
        copied into every revision, and a visit is erased after its retention."""
        key = self.state_key()
        cached = self._merged
        if cached is None or cached[0] != key:
            doc = copy.deepcopy(self._records())
            for vid in sorted(self._visits):
                b = self._visit_file(vid)
                doc.setdefault("visits", []).append(b["visit"])
                doc.setdefault("visit_events", []).extend(b.get("visit_events", []))
                doc.setdefault("badges", []).extend(b.get("badges", []))
            cached = (key, doc)
            self._merged = cached
        return copy.deepcopy(cached[1])

    # --- visits -----------------------------------------------------------------------------------------------------

    def _vpath(self, vid: str, sha: str) -> Path:
        return self.path / "visits" / f"{guard.ident(vid, 'visit')}.{sha[:16]}.yaml"

    def _visit_file(self, vid: str) -> dict:
        sha = self._visits[vid]
        if sha not in self._vparsed:
            raw = guard.read_bounded(self._vpath(vid, sha)).encode("utf-8")
            if _sha(raw) != sha:
                raise StoreFault(f"the file of visit {vid}, vouched for by the log, changed: restore from a backup")
            self._vparsed[sha] = records.loads_part(raw.decode("utf-8"))
        return self._vparsed[sha]

    @staticmethod
    def _bundles(doc: dict) -> dict[str, dict]:
        out: dict[str, dict] = {}
        for v in doc.get("visits", []):
            out[v["visit_id"]] = {"visit": v, "visit_events": [], "badges": []}
        for kind in ("visit_events", "badges"):
            for r in doc.get(kind, []):
                if r.get("visit_id") in out:
                    out[r["visit_id"]][kind].append(r)
        return out

    def _write_visits(self, doc: dict) -> dict[str, str | None]:
        """Write the visit files that changed, ahead of the log line that vouches for them: {visit id: new sha256}."""
        changed: dict[str, str | None] = {}
        for vid, b in self._bundles(doc).items():
            if vid in self._visits and b == self._visit_file(vid):
                continue                                      # unchanged: no dump, no write
            raw = yaml.dump(_jsonable_records(b), Dumper=_Dumper, sort_keys=False, allow_unicode=False).encode("utf-8")
            sha = _sha(raw)
            if self._visits.get(vid) != sha:
                records.loads_part(raw.decode("utf-8"))      # what is written must read back through the guard
                _atomic(self._vpath(vid, sha), raw)
                changed[vid] = sha
        return changed

    def _settle_visits(self, changed: dict[str, str | None]) -> None:
        """After the log vouches for the changes: the index follows, and superseded or erased files go."""
        for vid, sha in changed.items():
            old = self._visits.get(vid)
            if sha is None:
                self._visits.pop(vid, None)
            else:
                self._visits[vid] = sha
            if old and old != sha:
                self._vpath(vid, old).unlink(missing_ok=True)
                self._vparsed.pop(old, None)

    def visit_ids(self) -> list[str]:
        return sorted(self._visits)

    scoped_judging = False                    # the desk judges a change on the whole document (decision 0022 S5 T9)

    def judge(self, ops: list[dict]) -> None:
        """Not on this store: every change is judged in full."""
        return None

    def inward(self, value: str) -> str:
        """The records name people by the identity provider's id here: a name is what it says (decision 0028 is the
        change log's)."""
        return value

    def erase_visits(self, vids: list[str], entry: dict) -> dict | None:
        """Erase visits past their retention: their files go, the log keeps one line with the visit ids only."""
        with self._wlock:
            vids = [v for v in vids if v in self._visits]
            if not vids:
                return None
            changed: dict[str, str | None] = {v: None for v in vids}
            body = self._append({**entry, "visits": changed})
            self._settle_visits(changed)
            return body

    def revision(self) -> int:
        return self._rev

    def records_head(self) -> dict:
        """The revision and the signed records' sha256: what an edge echoes (edge protocol 1.4)."""
        return {"revision": self._rev, "head": self._sha or "0" * 64}

    def head_at(self, size: int) -> str | None:
        """Not on this store: it keeps no change log."""
        return None

    def _publish(self, raw: bytes, sig: bytes | None = None) -> None:
        if sig is None:
            if self._key is None:
                raise StoreFault("the records' signature is missing and only the signer can sign: restore from a backup")
            sig = self._key.sign(raw).hex().encode()
        _atomic(self.path / "records.yaml", raw)              # the records first, then their signature: a reader in
        _atomic(self.path / "records.yaml.sig", sig)          # between sees a mismatch and refuses, never unsigned data
        self._sha, self._sig = _sha(raw), sig

    def _republish(self, why: str) -> bytes:
        f = self.path / "revisions" / f"{self._rev:06d}.yaml"
        raw = f.read_bytes() if f.exists() else b""
        if _sha(raw) != self._sha:
            raise StoreFault(f"revision {self._rev}, vouched for by the log, is missing or changed: restore from a backup")
        sf = f.with_name(f.name + ".sig")                   # kept at commit: publishing again needs no new signature
        self._publish(raw, sf.read_bytes() if sf.exists() else None)
        self._append({"action": "recover", "actor": None, "outcome": "recovered",
                      "reasons": [f"{why}: revision {self._rev} published again"]})
        return raw

    def resume_above(self, mark: int, entry: dict) -> dict:
        """After a restore (decision 0019 point 5): the records again, signed as revision mark + 1, so no number a lost
        revision had is ever signed again. Only keyclerk.restore calls it, with the mark confirmed."""
        with self._wlock:
            before, self._resuming = self._rev, True
            self._rev = mark
            try:
                return self.commit(self.load(), entry)
            except Exception:
                self._rev = before
                raise
            finally:
                self._resuming = False

    def commit(self, doc: dict, entry: dict, ops: list | None = None, tokens: list | None = None) -> dict:
        """Write a change ahead (a new revision when the records change, the visit files that change), then the log
        line that vouches for all of it, then publish. A store that still keeps visits in its records goes on doing so."""
        from keyclerk import restore
        if restore.marker(self.path) is not None and not getattr(self, "_resuming", False):
            raise restore.RestoreMode("the desk is being restored: nothing is written until it resumes")
        with self._wlock:
            changed: dict[str, str | None] = {}
            if self._rev and self.legacy_visits():
                rec = doc
            else:
                rec = {k: v for k, v in doc.items() if k not in dict(VISIT_KINDS)}
                changed = self._write_visits(doc)
            if self._rev:
                same = yaml.dump(_jsonable_records({**rec, "revision": self._rev}), Dumper=_Dumper, sort_keys=False,
                                 allow_unicode=False).encode("utf-8")
                if same == self.raw():                        # only visits changed: no new revision
                    body = self._append({**entry, "visits": changed})
                    self._settle_visits(changed)
                    return body
            n = self._rev + 1
            rec = {**rec, "revision": n}                      # the serial is signed with the records; it only grows
            raw = yaml.dump(_jsonable_records(rec), Dumper=_Dumper, sort_keys=False, allow_unicode=False).encode("utf-8")
            parsed = records.loads(raw.decode("utf-8"))       # what is written must read back through the guard
            rf = self.path / "revisions" / f"{n:06d}.yaml"
            _atomic(rf, raw)
            self._rev = n
            try:
                body = self._append({**entry, "records_sha256": _sha(raw), **({"visits": changed} if changed else {})},
                                    commit_raw=raw if self._signer is not None else None)
            except Exception:
                self._rev = n - 1                             # the signer refused: nothing was committed
                rf.unlink(missing_ok=True)
                raise
            sig = self._commit_sig if self._signer is not None else self._key.sign(raw).hex().encode()
            self._commit_sig = None
            _atomic(rf.with_name(rf.name + ".sig"), sig)
            self._publish(raw, sig)
            self._parsed = (_sha(raw), parsed)               # the next load needs no parse
            self._settle_visits(changed)
            return body

    # --- recovery ---------------------------------------------------------------------------------------------------

    def _recover(self) -> None:
        notes = []
        log = self.path / "log.jsonl"
        if log.exists() and log.stat().st_size:
            with log.open("rb") as h:
                h.seek(-1, os.SEEK_END)
                cut = h.read(1) != b"\n"
            if cut:                                           # a crash in the middle of an append
                data = log.read_bytes()
                keep = data.rfind(b"\n") + 1
                stamp = _now().strftime("%Y%m%dT%H%M%SZ")
                (self.path / f"log.jsonl.partial-{stamp}").write_bytes(data[keep:])
                with log.open("r+b") as h:
                    h.truncate(keep)
                notes.append(f"a log line cut by a crash ({len(data) - keep} bytes) was set aside")
        pend = self.path / "pending.json"
        if pend.exists():
            try:
                p = json.loads(pend.read_text(encoding="utf-8"))
                if not isinstance(p, dict):
                    raise ValueError("not an object")
            except (ValueError, UnicodeDecodeError):
                stamp = _now().strftime("%Y%m%dT%H%M%SZ")
                os.replace(pend, self.path / f"pending.json.corrupt-{stamp}")
                notes.append("an unreadable pending file was set aside: the changes it held must be proposed again")
        last = None
        for _, line in self._lines():
            try:
                e = json.loads(line)
                self._head = (int(e["seq"]), str(e["sha256"]))
            except (ValueError, KeyError, TypeError):
                self._head = ((self._head or (0, ""))[0] + 1, "broken")
                continue
            if e.get("records_sha256") and isinstance(e.get("revision"), int) and self._signed(e) is not None:
                last = e
            if isinstance(e.get("visits"), dict) and e["visits"] and self._signed(e) is not None:
                for vid, sha in e["visits"].items():
                    if sha is None:
                        self._visits.pop(vid, None)
                    else:
                        self._visits[vid] = sha
        if last is None:
            raise StoreFault("no commit in the log carries this desk's signature: restore the store from a backup")
        n = last["revision"]
        for f in sorted((self.path / "revisions").glob("*.yaml")):
            if f.stem.isdigit() and int(f.stem) > n:          # written ahead, never vouched for: a crash before the log
                (self.path / "revisions" / "aborted").mkdir(exist_ok=True)
                os.replace(f, self.path / "revisions" / "aborted" / f.name)
                notes.append(f"revision file {f.name} was never committed and was set aside")
        self._rev, self._sha = n, last["records_sha256"]
        keep = {self._vpath(v, s).name for v, s in self._visits.items()}
        for f in sorted((self.path / "visits").glob("*.yaml")):
            if f.name not in keep:                            # written ahead and never vouched for, or left by an erasure
                (self.path / "visits" / "aborted").mkdir(exist_ok=True)
                os.replace(f, self.path / "visits" / "aborted" / f.name)
                notes.append(f"visit file {f.name} was never committed and was set aside")
        for v, s in self._visits.items():
            if not self._vpath(v, s).exists():
                raise StoreFault(f"the file of visit {v}, vouched for by the log, is missing: restore from a backup")
        rf = self.path / "records.yaml"
        cur = rf.read_bytes() if rf.exists() else None
        sig_ok = False
        if cur is not None and _sha(cur) == self._sha and self._sig_bytes():
            try:
                self._pub.verify(bytes.fromhex(self._sig_bytes().decode("ascii").strip()), cur)
                sig_ok = True
            except Exception:   # noqa: BLE001
                sig_ok = False
        if sig_ok:
            self._sig = self._sig_bytes()
        else:
            self._republish("the published records or their signature were incomplete or changed")
        if notes:
            self._append({"action": "recover", "actor": None, "outcome": "recovered", "reasons": notes})
        self.recovered = notes


Store = YamlStore                     # the name before the desk had two stores (decision 0022, S5)


def _inward_who(fn):
    """Decision 0028: the person a request is from, as the records name them. Sign-in already resolves a token to the
    internal anchor (oidc resolve); this covers the callers that name themselves by the identity provider's id."""
    import functools

    @functools.wraps(fn)
    def run(self, who, *args, **kwargs):
        a = who.get("anchor") if isinstance(who, dict) else None
        if isinstance(a, str) and a:
            got = self.store.inward(a)
            if got and got != a:
                who = {**who, "anchor": got}
        return fn(self, who, *args, **kwargs)
    return run


REPUT = {"engagements": "engagement_id"}               # kinds a change may put again by key (an early end, R16)


def _merged(old: list, kind: str, recs: list) -> list:
    """A kind's records with a change's added: appended, or, for a kind put again by key, in its old record's place."""
    key = REPUT.get(kind)
    if key is None:
        return list(old) + list(recs)
    new = {r.get(key): r for r in recs}
    return [new.pop(r.get(key), r) for r in old] + list(new.values())


def _without_visitors(entry: dict) -> dict:
    """A log line names visits by id only: no names, organisations, purposes or plates, which the log keeps for good
    while a visit is erased after its retention."""
    recs = entry.get("records")
    if not isinstance(recs, dict) or not any(k in recs for k, _ in VISIT_KINDS):
        return entry
    recs = dict(recs)
    vids = set()
    for kind, idf in VISIT_KINDS:
        if kind in recs:
            recs[kind] = [{idf: r.get(idf), "visit_id": r.get("visit_id")} for r in recs[kind] if isinstance(r, dict)]
            vids |= {r["visit_id"] for r in recs[kind] if r.get("visit_id")}
    return {**entry, "records": recs, "summary": f"{entry.get('action')} on {', '.join(sorted(vids)) or 'a visit'}"}


def _jsonable_records(doc: dict) -> dict:
    """Records as written: times as zoned ISO strings (the loader and the schema accept both)."""
    def walk(x):
        if isinstance(x, dict):
            return {k: walk(v) for k, v in x.items()}
        if isinstance(x, list):
            return [walk(v) for v in x]
        if isinstance(x, datetime):
            return _iso(x)
        return x
    return walk(doc)


# --- the desk -----------------------------------------------------------------------------------------------------

from keyclerk.desk_invitations import InvitationActions  # noqa: E402  (decision 0042)
from keyclerk.desk_renewals import RenewalActions  # noqa: E402  (decision 0043)


class Desk(InvitationActions, RenewalActions):
    def __init__(self, store: Store, broker_state: Path | None = None, clock=_now, proofs=None,
                 link_key: bytes | None = None, public_base: str | None = None):
        self.store, self.broker_state, self.clock = store, broker_state, clock
        self.link_key, self.public_base = link_key or self._link_key(), (public_base or "").rstrip("/")
        self.proofs = proofs                                  # verifies approval proofs (keyclerk.approvals)
        self.lock = threading.Lock()
        self._bundle_wake = threading.Condition()            # 0026: a commit wakes the edges waiting for a bundle
        self._bundle_gen = 0
        self._long_polls: dict[str, list[dict]] = {}
        self._email_asks: dict[str, deque] = {}           # lease id -> when its address was asked (edge_email)
        self._email_lock = threading.Lock()
        self._base: tuple[str, set] | None = None
        self._writes: dict[str, deque] = {}
        self._waiting_cache: dict = {}
        self._counts_cache: dict = {}
        self._approvers_cache: dict = {}
        self.lobby = None                                     # keyclerk.lobby.intake.Intake when a lobby is configured

    def _counts_cached(self, doc: dict, approver: str, cid: str, p: dict) -> bool:
        """_counts, remembered for this revision, change, keys given and approver (a view asks it on every load)."""
        key = (self.store.revision(), cid, tuple(p.get("approvals", [])), approver)
        if key not in self._counts_cache:
            if len(self._counts_cache) > 20000:
                self._counts_cache.clear()
            self._counts_cache[key] = self._counts(doc, approver, p)
        return self._counts_cache[key]

    def _link_key(self) -> bytes:
        """The key phone links are signed with: kept in the store, so links outlive a restart (one desk per store)."""
        f = self.store.path / "link.key"
        if not f.exists():
            f.write_text(os.urandom(32).hex(), encoding="utf-8")
            try:
                f.chmod(0o600)
            except OSError:
                pass
        return bytes.fromhex(f.read_text(encoding="utf-8").strip())

    @staticmethod
    def _public(add: dict) -> dict:
        """Records as shown in the log and in answers: approval proofs by their hash, never the tokens (#2)."""
        out = dict(add)
        for kind in ("approval_proofs", "proposal_proofs"):
            if out.get(kind):
                out[kind] = [{"records": p["records"], "by": p["by"],
                              "sha256": hashlib.sha256(str(p.get("token", "")).encode()).hexdigest()} for p in out[kind]]
        return out

    # --- next steps: why it did not happen, and who can make it happen ---------------------------------------------

    def _what(self, doc: dict, recs: dict) -> list[dict]:
        """What a change does, one line per record, in the words an approver checks before signing: the kind, the group
        and its class, the member or delegate, from and until, and the chain it is made under."""
        from keyclerk import edge_records as E_R
        out = []

        def line(kind, group=None, member=None, start=None, end=None, detail=None, under=None):
            risk = D.effective_risk(doc, group) if group and group in D._groups(doc) else None
            chain = None
            if under == "root":
                chain = "root"
            elif under:
                chain = " < ".join([under] + [x["parent"] for x in D.chain(doc, under)][:-1] + ["root"])
            out.append({"kind": kind, "group": group, "risk": risk, "member": member,
                        "member_name": self._name(doc, member) if member else None,
                        "start": _iso(start) if start else None, "end": _iso(end) if end else None,
                        "detail": (detail[:297] + "...") if isinstance(detail, str) and len(detail) > 300 else detail,
                        "under": chain})                  # 0.30 review B7: the contract's 300 characters
        for m in recs.get("memberships", []):
            mem = m["member"]
            line("membership", m["group"], mem.get("anchor"), m.get("start"), m.get("end"),
                 "the group " + mem["group"] if "group" in mem else "people matched by a rule" if "rule" in mem else None,
                 m.get("under"))
        for d in recs.get("delegations", []):
            line("delegation", d["group"], d["delegate"], d.get("start"), d.get("end"),
                 "powers " + ", ".join(d.get("powers", [])) + ", up to " + str(d.get("max_risk")), d.get("parent"))
        for g in recs.get("groups", []):
            line("new group", g["group_id"], detail="under " + str(g.get("parent")) + ", class " + str(g.get("max_risk")))
        for a in recs.get("approvers", []):
            line("named approver", member=a["anchor"], start=a.get("from"), end=a.get("to"), detail=a.get("reason"))
        for r in recs.get("admin_revocations", []):
            why = __import__("keyclerk.notes", fromlist=["read"]).read(self.store, end_note_key(r.get("id"), r.get("at")), r)
            line("end", detail=f"{r.get('mode')} {r.get('id')}"
                 + (f" ({r['reason_code']})" if r.get("reason_code") else "") + (f": {why}" if why else ""), start=r.get("at"))
        for e in recs.get("edges", []):                   # U-19: a second key that approves blind is no second key
            self._edge_lines(line, e, "enrol edge " + e["edge_id"] + ", profile " + str(e.get("profile")))
            if e.get("name"):                             # 0.30 review B6: the proposer's text in a line of its own
                line("edge name", detail=e["name"])
        for e in recs.get("edge_rotations", []):
            was = next((x for x in doc.get("edges", []) if x["edge_id"] == e.get("edge")), None)
            was = E_R.current(doc, was, self.clock()) if was else {}
            self._edge_lines(line, e, "rotate the keys of edge " + str(e.get("edge")), was)
        for r in recs.get("edge_node_ends", []):
            line("end one node", detail=f"edge {r.get('edge')}, node {r.get('node_key')}: it stops and wipes")
        for k in recs.get("person_keys", []):
            line("hardware key", member=k.get("anchor"), detail=" ".join(
                x for x in ("key " + k["key_id"], "SSH " + str(E_R.ssh_fingerprint(k["ssh_key"])) if k.get("ssh_key") else "") if x))
        for v in recs.get("edge_visit_leases", []):
            line("visit lease", member=v.get("person"), start=v.get("from"), end=v.get("until"),
                 detail="on edge " + str(v.get("edge")) + ", targets " + ", ".join(v.get("targets", [])))
        for x in recs.get("edge_exclusions", []):
            line("edge exclusion", member=x.get("anchor") or x.get("person"),
                 detail=", ".join(f"{k} {v}" for k, v in x.items() if k not in ("by", "approved_by", "at", "anchor", "person"))[:300])
        for p in recs.get("seat_pools", []):              # decision 0035 D3: a partner's seat pool
            line("seat pool", p.get("group"), member=p.get("manager"), start=p.get("start"), end=p.get("end"),
                 detail=f"{p.get('size')} seats for {p.get('organisation')}, each at most {p.get('max_seat_days')} days"
                 + (f" ({p['title']})" if p.get("title") else ""), under=p.get("under"))
        for d in recs.get("pool_deputies", []):
            line("pool deputy", member=d.get("anchor"), start=d.get("start"), detail="deputy for pool " + str(d.get("pool")))
        for e in recs.get("engagements", []):             # decision 0038: the details stay beside the log
            from keyclerk import engagements as G
            d = G.details(self.store, e) or {}
            line("engagement", member=e["person"], start=d.get("start"), end=d.get("end"),
                 detail=" ".join(x for x in (d.get("kind", "engagement"), "in " + str(d.get("organisation")),
                                             "(migrated, unconfirmed)" if d.get("migrated") else "") if x))
        for c in recs.get("engagement_confirmations", []):
            person = next((x["person"] for x in doc.get("engagements", []) if x["engagement_id"] == c["engagement"]), None)
            line("engagement confirmed", member=person, start=c.get("at"), detail=f"the migrated engagement {c['engagement']}")
        for i in recs.get("invitations", []):           # decision 0042
            line("invitation", member=i.get("by"), start=i.get("at"),
                 detail=f"for a lobby request, approved by a manager of {i.get('group')}")
        for a in recs.get("invitation_approvals", []):
            line("invitation approved", member=a.get("by"), start=a.get("at"), end=a.get("accept_by"),
                 detail=f"invitation {a.get('invitation')}: a new link and code")
        for r in recs.get("invitation_redemptions", []):
            line("invitation redeemed", member=r.get("confirmed_by"), start=r.get("at"),
                 detail=f"invitation {r.get('invitation')} made engagement {r.get('engagement')}")
        for a in recs.get("activations", []):           # 0038 slice 1b: an invitation accepted by its person
            line("invitation accepted", member=a.get("anchor"), start=a.get("at"),
                 detail=f"engagement {a.get('engagement')}, signed in with {', '.join(a.get('amr') or []) or 'no amr'}")
        for r in recs.get("engagement_renewals", []):   # decision 0043
            line("engagement renewed", member=r.get("by"), start=r.get("from"), end=r.get("end"),
                 detail=f"engagement {r.get('engagement')}, by the {r.get('as')}, signed in with "
                        f"{', '.join(r.get('amr') or []) or 'no amr'}")
        for x in recs.get("sponsor_deputies", []):
            line("sponsor's deputy", member=x.get("deputy"), start=x.get("at"), end=x.get("end"),
                 detail="reviews the sponsor's engagements once the sponsor stays silent")
        for c in recs.get("pool_confirmations", []):
            line("pool list confirmed", member=c.get("by"), start=c.get("at"), detail="the seats of pool " + str(c.get("pool")))
        described = WHAT_KINDS | {"edges", "edge_rotations", "edge_node_ends", "person_keys", "edge_visit_leases",
                                  "edge_exclusions",
                                  "seat_pools", "pool_deputies", "pool_confirmations",
                                  "engagements", "engagement_confirmations", "activations", "invitations",
                                  "invitation_approvals", "invitation_redemptions", "engagement_renewals",
                                  "sponsor_deputies"}
        for kind, rs in recs.items():                     # never a blank page: a kind without words still shows its fields
            if kind not in described:
                for r in rs if isinstance(rs, list) else []:
                    line(kind.rstrip("s").replace("_", " "),
                         detail=", ".join(f"{k} {v}" for k, v in r.items() if k not in ("by", "approved_by") and not isinstance(v, (dict, list)))[:300])
        return out[:WHAT_MAX]

    @staticmethod
    def _edge_lines(line, e: dict, headline: str, was: dict | None = None) -> None:
        """An enrolment or a rotation, record by record: the edge, the officer and the officer's key, each node's
        enrolment key and unlock key by the ids edge_cli prints, the custodians, the unlock approvers, the TPM pins and
        every target. Keys in full. For a rotation (was: the edge as it stands), what it removes or keeps too (0.30 review
        B6): a second node it drops, and whether the site key stays or is replaced."""
        from keyclerk import edge as E
        line("edge", member=e.get("officer"), detail=headline + "; officer key " + E.key_id(e["officer_key"]) + " (" + e["officer_key"] + ")"
             if e.get("officer_key") else headline)
        if e.get("enrolment_key"):
            line("node key", detail="node " + E.key_id(e["enrolment_key"]) + ", enrolment key " + e["enrolment_key"])
        if e.get("unlock_key"):
            line("unlock key", detail="unlock key " + E.unlock_key_id(e["unlock_key"]))
        n2 = e.get("node2") or {}
        if n2.get("enrolment_key"):                     # #18: the second node of a high-availability edge
            line("second node", detail="node " + E.key_id(n2["enrolment_key"]) + ", enrolment key " + n2["enrolment_key"]
                 + (", unlock key " + E.unlock_key_id(n2["unlock_key"]) if n2.get("unlock_key") else ""))
            if n2.get("tpm"):
                line("second node TPM", detail="endorsement key SHA-256 " + str(n2["tpm"].get("ek_sha256")) + ", PCRs "
                     + ", ".join(sorted(map(str, (n2["tpm"].get("pcr_baseline") or {}).keys()))))
        elif was is not None and (was.get("node2") or {}).get("enrolment_key"):
            line("second node removed", detail="node " + E.key_id(was["node2"]["enrolment_key"]) + " is no longer a node")
        if e.get("site_key"):
            line("site key", detail="site key " + E.key_id(e["site_key"]) + " (" + e["site_key"] + ")"
                 + (" replaces " + E.key_id(was["site_key"]) if was and
                 was.get("site_key") and was["site_key"] != e["site_key"] else "") + " (signs a break-glass promotion)")
        elif was is not None and was.get("site_key"):
            line("site key unchanged", detail="site key " + E.key_id(was["site_key"]) + " stays")
        for c in e.get("custodians", []):
            line("custodian", member=c)
        for c in e.get("unlock_approvers", []):
            line("unlock approver", member=c)
        if e.get("tpm"):
            line("TPM", detail="endorsement key SHA-256 " + str(e["tpm"].get("ek_sha256")) + ", PCRs "
                 + ", ".join(sorted(map(str, (e["tpm"].get("pcr_baseline") or {}).keys()))))
        for t in e.get("targets", []):
            line("target", detail=f"{t['target']} as {t['role']}, entitlement {t['entitlement']}"
                 + (f", sessions up to {t['max_session_hours']} h" if t.get("max_session_hours") else ""))

    def _who(self, doc: dict, anchors) -> list[dict]:
        out, seen = [], set()
        for a in anchors:
            if a and a not in seen:
                seen.add(a)
                out.append({"anchor": a, "name": self._name(doc, a)})
        return out[:50]

    def _approvers(self, doc: dict, recs: dict, given: list, actor: str | None) -> list[str]:
        """Up to APPROVERS_SHOWN people whose approval would complete the change or add a key it still needs (asked of
        the engine), in record order. A cheap pass first (decision 0017): an added approval changes only the change's
        own records, so only they are checked per candidate; the full evaluation (_counts) then confirms each name
        shown. The list is for showing who can do it; whether someone may approve is always their own evaluation."""
        key = (self.store.revision(), json.dumps(recs, sort_keys=True, default=str), tuple(given), actor)
        if key in self._approvers_cache:
            return list(self._approvers_cache[key])
        if len(self._approvers_cache) > 1000:
            self._approvers_cache.clear()
        out = self._approvers_uncached(doc, recs, given, actor)
        self._approvers_cache[key] = list(out)
        return out

    def _waiting_for(self, doc: dict, p: dict) -> list[str]:
        """U-21: who can add the next key to a waiting change. Nobody else when all that is missing is the proposer's
        own signature (the page names that step instead); never a person the change is about."""
        if list(p.get("reasons") or []) == [SIGN_OWN]:
            return []
        if SIGN_OWN in (p.get("reasons") or []) and p.get("actor"):     # the proposer's signature may complete it alone
            done, _, _ = self._evaluate(doc, self._with_approvals(p["records"], [*p.get("approvals", []), p["actor"]]))
            if done == "applied":
                return []
        about = _subjects(p["records"])
        return [a for a in self._approvers(doc, p["records"], p.get("approvals", []), p["actor"])
                if not any(D.same(doc, a, s) for s in about)]

    def _approvers_uncached(self, doc: dict, recs: dict, given: list, actor: str | None) -> list[str]:
        p = {"records": recs, "approvals": list(given)}
        candidates = []
        with D.memo():
            for person in (doc.get("persons") or [])[:5000]:
                for a in person["anchors"][:1]:
                    if not ((actor and D.same(doc, a, actor)) or any(D.same(doc, a, g) for g in given)):
                        candidates.append(a)
        before = self._own_key_errors(doc, self._with_approvals(recs, list(given)))
        out = []
        for a in candidates:                   # cheap pass, then the full evaluation, per candidate: stop at the cap
            if before is not None:
                after = self._own_key_errors(doc, self._with_approvals(recs, [*given, a]))
                if not (after is None or not after or before - after):
                    continue
            if self._counts(doc, a, p):
                out.append(a)
                if len(out) >= APPROVERS_SHOWN:
                    break
        return out

    def _own_key_errors(self, doc: dict, add: dict) -> set[str] | None:
        """The key errors of the added records themselves (second key, officer's key, manager's key), with the reason
        tail about keys that do not count removed; None when a kind has no per-record check here (then every candidate
        goes to the full evaluation)."""
        from keyclerk import edge_records, policy_wasm
        per_kind = {"memberships", "delegations", "approvers", "edges", "person_keys", "edge_visit_leases", "edge_rotations",
                    "edge_node_ends", "review_decisions"}
        if any(add.get(k) for k in add if k not in per_kind):
            return None
        cand = {**doc}
        for kind, recs in add.items():
            cand[kind] = _merged(doc.get(kind, []), kind, recs)
        now = self.clock()
        errs: list[str] = []
        with D.memo():
            for m in add.get("memberships", []):
                errs += D.membership_errors(cand, m) + D.membership_errors(cand, m, at=now)
            for d in add.get("delegations", []):
                errs += D.attenuation_errors(cand, d)
            for x in add.get("approvers", []):
                errs += D.approver_errors(cand, x)
            for e in add.get("edges", []):
                errs += edge_records.edge_errors(cand, e)
            for k in add.get("person_keys", []):
                errs += edge_records.person_key_errors(cand, k)
            if add.get("edge_visit_leases"):
                hours = int(policy_wasm.edge("settings", {})["visit_max_hours"])
                for v in add["edge_visit_leases"]:
                    errs += edge_records.visit_lease_errors(cand, v, hours)
            for r in add.get("edge_rotations", []):
                errs += edge_records.rotation_errors(cand, r)
            for r in add.get("edge_node_ends", []):
                errs += edge_records.node_end_errors(cand, r)
            if add.get("review_decisions"):
                ids = {r["decision_id"] for r in add["review_decisions"]}
                errs += [e for e in D.review_errors(cand) if e.split(":", 1)[0] in ids]
        return _bare(e for e in errs if any(k in e for k in KEY_ERRORS))

    def _managers(self, doc: dict, gid: str | None, power: str, actor: str | None) -> list[str]:
        if not gid or gid not in D._groups(doc):
            return []
        now = self.clock()
        return [a for person in (doc.get("persons") or [])[:500] for a in person["anchors"][:1]
                if not (actor and D.same(doc, a, actor)) and D.authority(doc, a, gid, power, now)]

    def _next(self, doc: dict, actor: str | None, reasons, recs: dict | None = None, given=(), gid: str | None = None,
              sc: dict | None = None, viewer: str | None = None) -> list[dict]:
        """For each reason: why, what completes the intent, and who can do it."""
        import re as _re
        from keyclerk import remedies
        steps, seen = [], set()
        root = D.root_at(doc, self.clock())
        first = next((r.get("group") for kind in ("memberships", "delegations") for r in (recs or {}).get(kind, [])), None)
        for reason in list(reasons)[:10]:
            why, do, kind = remedies.match(str(reason))
            if (why, do) in seen:
                continue
            seen.add((why, do))
            m = _re.search(r"power '(\w+)' over (\S+)", str(reason))
            g = m.group(2) if m else (gid or first)
            power = m.group(1) if m else ("includes" if "includ" in str(reason) else "members")
            if kind == "approvers" and recs is not None:
                who = self._approvers(doc, recs, list(given), actor) or []
                groups = {r.get("group") for k in ("memberships", "delegations") for r in recs.get(k, [])}
                if viewer is not None and who and not (                   # the same need to know as changes()
                        (sc or {}).get("all") or D.same(doc, viewer, actor) or any(D.same(doc, viewer, x) for x in who)
                        or groups & (sc or {}).get("manage", set())):
                    who = [root]
                elif not who:
                    do += (" Nobody in the records can add that key now: the root can appoint a named approver with the"
                           " security officer's key.")
                    who = [root]
            elif kind == "managers":                   # names only for a group the person may see (need to know)
                visible = sc is None or sc.get("all") or g in sc.get("tree", set())
                who = (self._managers(doc, g, power, actor) if visible else []) or [root]
            elif kind == "root":
                who = [root]
            else:
                who = []
            steps.append({"why": why, "do": do, "who": self._who(doc, who)})
        return steps

    def _throttle(self, who: dict) -> None:
        """Called under the lock, before anything is logged."""
        key = str(who.get("sub") or who.get("anchor"))
        now = time.monotonic()
        if len(self._writes) > 10000:
            self._writes = {k: q for k, q in self._writes.items() if q and now - q[-1] < WRITE_WINDOW}
        q = self._writes.setdefault(key, deque())
        while q and now - q[0] > WRITE_WINDOW:
            q.popleft()
        if len(q) >= WRITES_PER_WINDOW:
            raise Throttled(f"too many changes in a short time: at most {WRITES_PER_WINDOW} in {WRITE_WINDOW // 60} minutes")
        q.append(now)

    def _reserved(self) -> dict:
        """The records of changes waiting for a key: their ids are taken, so two of them never share one."""
        out: dict = {}
        for p in self.store.pending().values():
            for kind, recs in (p.get("records") or {}).items():
                out.setdefault(kind, []).extend(recs)
        return out

    def _live_pending(self, now: datetime) -> dict:
        """Pending changes without the expired ones (those are on record as pending in the log already)."""
        pend = self.store.pending()
        live = {k: v for k, v in pend.items() if guard.timestamp(v["at"]) >= now - timedelta(days=PENDING_DAYS)}
        if len(live) != len(pend):
            self.store.save_pending(live)
        return live

    # --- who asks -------------------------------------------------------------------------------------------------

    def _person(self, doc: dict, anchor: str | None) -> dict | None:
        return next((p for p in doc.get("persons", []) if anchor in p["anchors"]), None) if anchor else None

    def _actor(self, doc: dict, who: dict) -> str:
        anchor = who.get("anchor")
        p = self._person(doc, anchor)
        if p is None:
            raise PermissionError("you are signed in, but not as a person these records know")
        return anchor

    def _anchor(self, value, what: str = "anchor") -> str:
        """A person named in a request: checked, then as the records name them (decision 0028: on the change log the
        internal anchor, through the mapping; an account it does not map yet stays as given, and the store gives it an
        anchor of its own when a change names it)."""
        value = guard.anchor(value, what)
        return self.store.inward(value) or value

    def _viewer(self, who: dict) -> bool:
        return "keyclerk-viewer" in (who.get("roles") or [])

    def _may_read(self, doc: dict, who: dict) -> None:
        if not self._viewer(who) and self._person(doc, who.get("anchor")) is None:
            raise PermissionError("you are not a person of this realm and not a viewer")

    def _scope(self, doc: dict, who: dict, now: datetime) -> dict:
        """What this person may look into (need to know). A viewer and the root see everything. Anyone else sees the
        groups they manage or belong to (and the names of the groups above them), the delegations in their own chain
        and below it, and the changes they made, approved, or that touch a group they manage or themselves."""
        a = who.get("anchor")
        if self._viewer(who) or (self._person(doc, a) is not None and D.same(doc, a, D.root_at(doc, now))):
            return {"all": True}
        groups = D._groups(doc)
        manage = {g for g in groups if self._powers(doc, a, g, now)}
        member = {g for g in groups if a and a in D.effective_members(doc, g, now)}
        tree = set(manage | member)
        for g in manage | member:
            tree |= set(D.ancestors(doc, g))
        mine = {d["delegation_id"] for d in doc.get("delegations", []) if D.same(doc, d["delegate"], a)}
        dels = set()
        for d in doc.get("delegations", []):
            ids = {x["delegation_id"] for x in D.chain(doc, d["delegation_id"])}
            if d["delegation_id"] in mine or ids & mine:                    # mine, or below one of mine
                dels.add(d["delegation_id"])
            if d["delegation_id"] in mine:
                dels |= ids                                               # the chain above mine
        return {"all": False, "anchor": a, "manage": manage, "open": manage | member, "tree": tree, "delegations": dels}

    def _sees_entry(self, doc: dict, sc: dict, e: dict) -> bool:
        if sc["all"]:
            return True
        a = sc["anchor"]
        if a and (D.same(doc, a, e.get("actor")) or D.same(doc, a, e.get("approved_by"))):
            return True
        recs = e.get("records") or {}
        ids = {x.get("id") for x in recs.get("admin_revocations", [])}
        touched = {m.get("group") for m in recs.get("memberships", [])} | {d.get("group") for d in recs.get("delegations", [])} \
            | {g.get("parent") for g in recs.get("groups", [])} \
            | {m["group"] for m in doc.get("memberships", []) if m["membership_id"] in ids} \
            | {d["group"] for d in doc.get("delegations", []) if d["delegation_id"] in ids}
        about_me = any(D.same(doc, a, (m.get("member") or {}).get("anchor")) for m in recs.get("memberships", []))
        return bool(touched & sc["manage"]) or about_me

    def _name(self, doc: dict, anchor: str | None) -> str | None:
        p = self._person(doc, anchor)
        return p["person"] if p else None

    # --- checks ---------------------------------------------------------------------------------------------------

    def _errors(self, doc: dict) -> set[str]:
        from keyclerk import metrics
        from keyclerk.reconcile import check_records
        with metrics.timed("keyclerk_check_seconds"):
            return set(check_records(doc))

    def _base_errors(self, doc: dict) -> set[str]:
        h = self.store.state_key()
        if not self._base or self._base[0] != h:
            self._base = (h, self._errors(doc))
        return self._base[1]

    def _commit(self, cand: dict, entry: dict) -> dict:
        """Commit a checked candidate; its errors become the base for the next change, so a write checks the records
        once, not twice."""
        judged = getattr(self, "_judged_ops", None)
        self._judged_ops = None
        pre = self._invitation_secrets(entry)                  # decision 0042: a link and a code, made at signing
        try:
            if judged is not None and judged[0] is cand:          # the ops the desk judged are the ones proposed
                body = self.store.commit(cand, entry, ops=judged[1], tokens=judged[2])
            else:
                body = self.store.commit(cand, entry)
        except Exception:
            self._invitation_after(pre, False)
            raise
        self._invitation_after(pre, True)
        checked = getattr(self, "_checked", None)
        if checked is not None and checked[0] is cand:
            self._base = (self.store.state_key(), checked[1])
        self._checked = None
        self._bundles_may_change()
        return body

    def _bundles_may_change(self) -> None:
        """Wake every long-poll (decision 0026): each rebuilds its edge's bundle and answers if what it says changed."""
        with self._bundle_wake:
            self._bundle_gen += 1
            self._bundle_wake.notify_all()

    def _evaluate(self, doc: dict, add: dict) -> tuple[str, list[str], dict]:
        """(outcome, reasons, candidate records) for adding records to doc: applied, pending or refused."""
        cand = copy.deepcopy(doc)
        for kind, recs in add.items():
            cand[kind] = _merged(cand.get(kind, []), kind, copy.deepcopy(recs))
        # decision 0038 N60, point 7 and N61, on both paths: the scoped one (the change log's desk) skipped them
        engagement = set(self._n60(cand, add)) | set(self._engagement_holds(cand, add)) | set(self._n61(doc, cand, add))
        new = self._scoped(doc, cand, add) if getattr(self.store, "scoped_judging", False) else None
        if new is not None:                           # judged on what the change reaches (decision 0022 S5 T9)
            self._checked = None
            return self._outcome(sorted(set(new) | engagement), cand)
        errs = self._errors(cand)
        self._checked = (cand, errs)                          # if this candidate is committed, it is the next base
        new_errs = {e.removesuffix(" (now)") for e in errs - self._base_errors(doc)} | engagement
        return self._outcome(sorted(new_errs), cand)

    def _n61(self, doc: dict, cand: dict, add: dict) -> list[str]:
        """Decision 0038 N61 (keyclerk.lifecycle.n61_errors, the signer's own check too)."""
        from keyclerk import lifecycle
        return lifecycle.n61_errors(doc, cand, self.clock()) if lifecycle.n61_reaches(add) else []

    N60_KINDS = ("memberships", "grants", "leases", "delegations", "seat_pools", "pool_deputies")

    def _n60(self, cand: dict, add: dict) -> list[str]:
        """Decision 0038 N60 (keyclerk.lifecycle.n60_errors, the signer's own check too)."""
        from keyclerk import lifecycle
        return lifecycle.n60_errors(cand, self.store, add, self.clock())

    def _engagement_holds(self, cand: dict, add: dict) -> list[str]:
        """Decision 0038 point 7, as the checking signer judges it with the details handed over: the records a change
        adds that name an engagement, on that engagement's vouched details (kind, holds, active at the start)."""
        from keyclerk import engagements as G
        added = [(k, r) for k in G.IDS for r in add.get(k, []) if isinstance(r, dict) and r.get("engagement")]
        known = {e["engagement_id"] for e in self.store.load().get("engagements", [])}   # as the signer: put again is
        new_eids = [e["engagement_id"] for e in add.get("engagements", []) if e["engagement_id"] not in known]   # no new one
        confirms = add.get("engagement_confirmations", [])
        acts = add.get("activations", [])
        from keyclerk import invitations as I
        inv_errs = (I.proposal_errors(cand, add.get("invitations", []), self.store, self.clock())
                    + I.approval_errors(cand, add.get("invitation_approvals", []), self.clock())
                    + I.redemption_errors(cand, add.get("invitation_redemptions", []), self.store, self.clock()))
        from keyclerk import config as _cfg
        from keyclerk import renewals as RN
        ro = RN.ReadOnly(self.store)                     # a candidate never promotes its staged details
        inv_errs += (RN.renewal_errors(cand, ro, add.get("engagement_renewals", []), self.clock(), _cfg.approval_acr())
                     + RN.deputy_errors(cand, ro, add.get("sponsor_deputies", []), self.clock()))
        if not (added or new_eids or confirms or acts):
            return inv_errs
        recs = {e["engagement_id"]: e for e in cand.get("engagements", [])}
        from keyclerk.renewals import ReadOnly
        ro = ReadOnly(self.store)                          # a candidate never promotes its staged details (0043 finding)

        def details_of(eid):
            return G.details(ro, recs[eid]) if eid in recs else None
        from keyclerk import config
        errs = (G.held_errors(cand, added, details_of) + G.new_engagement_errors(cand, new_eids, details_of, self.clock())
                + G.confirm_errors(cand, confirms, details_of, self.clock())
                + G.activation_errors(cand, acts, details_of, self.store, self.clock(), config.approval_acr())
                + inv_errs)
        return errs + G.kinds_change_errors(self.store.load(), cand)      # review R3, as the signer judges it

    @staticmethod
    def _outcome(new: list[str], cand: dict) -> tuple[str, list[str], dict]:
        if not new:
            return "applied", [], cand
        if all(any(k in e for k in KEY_ERRORS) for e in new):
            return "pending", new, cand
        return "refused", new, cand

    def _scoped(self, doc: dict, cand: dict, add: dict) -> set[str] | None:
        """The engine errors a change adds, judged on the subjects it reaches (decision 0022 S5 T9): on the change log's
        replica with the change tried and rolled back, exactly as the checking signer judges it. Visits never reach the
        signer, so a change of visits alone is judged here by the visit checks; a change of visits and records together
        is judged in full. None when the change reaches everyone or is too wide: the full check then judges, as before.
        The signer judges every change again before it signs, so a desk that misjudged gets a refusal, never a link."""
        from keyclerk import metrics, records as R, scope
        from keyclerk.store import link as L
        visit_kinds = {"visits", "visit_events", "badges"}
        ops, visit_ops, tokens = [], [], []
        for kind, recs in add.items():
            field = L.LOG_KINDS.get(kind) or R.KINDS.get(kind)
            for rec in recs:
                if kind in L.PROOF_KINDS:                    # a proof enters the log by its token's digest
                    p = L.proof_record(rec)
                    ops.append({"op": "put", "kind": kind, "key": p["sha256"], "record": p})
                    tokens.append([p["sha256"], str(rec.get("token", ""))])
                    continue
                key = rec.get(field) if field else None
                if not isinstance(key, str):
                    metrics.inc("keyclerk_check_fallback_total", reason="unknown")
                    return None
                (visit_ops if kind in visit_kinds else ops).append({"op": "put", "kind": kind, "key": key, "record": rec})
        with metrics.timed("keyclerk_check_seconds"):
            if visit_ops and ops:
                metrics.inc("keyclerk_check_fallback_total", reason="unknown")
                return None
            if visit_ops:
                from keyclerk import visits

                def norm(errs):
                    return {e.removesuffix(" (now)") for e in errs}
                return norm(visits.check(cand) + scope.touched_schema_errors(cand, visit_ops)) - norm(visits.check(doc))
            from keyclerk.store import migrate as M
            ops = M._json(sorted(ops, key=lambda o: (o["kind"], o["key"])))   # as a link holds them: times as text
            got = self.store.judge(ops)
        if got is not None:
            self._judged_ops = (cand, ops, tokens)            # committed as judged (LogStore.commit)
        return got

    # --- building records -----------------------------------------------------------------------------------------

    def _next_id(self, doc: dict, kind: str, prefix: str, field: str, extra: dict) -> str:
        realm = guard.name(doc["realm"], "realm")
        pat = re.compile(rf"{prefix}-{re.escape(realm)}-(\d+)")
        used = [int(m.group(1)) for x in doc.get(kind, []) + extra.get(kind, [])
                if (m := pat.fullmatch(str(x.get(field, ""))))]
        return f"{prefix}-{realm}-{max(used, default=0) + 1:04d}"

    def _sees_all(self, doc: dict, actor: str, now: datetime) -> bool:
        """The root and the security officer see every record, so "there is no such id" tells them nothing new; to
        anyone else a write about something missing gets the same refusal as one about something not theirs."""
        return D.same(doc, actor, D.root_at(doc, now)) or D.same(doc, actor, (doc.get("root") or {}).get("officer"))

    def _under(self, doc: dict, actor: str, gid: str, power: str, now: datetime) -> str:
        if gid not in D._groups(doc):
            if self._sees_all(doc, actor, now):
                raise Refusal(f"there is no group {gid}")
            raise Refusal(f"you hold no delegation that gives the power '{power}' over {gid} now")   # missing = not yours
        under = D.authority(doc, actor, gid, power, now)
        if under is None:
            raise Refusal(f"you hold no delegation that gives the power '{power}' over {gid} now")
        return under

    def _limits(self, doc: dict, under: str) -> dict:
        if under == "root":
            return {"max_risk": "privileged", "max_membership_days": D.R["root_max_membership_days"],
                    "end": None, "depth_left": None, "powers": sorted(D.POWERS), "place": None}
        d = D._delegations(doc)[under]
        return {"max_risk": d["max_risk"], "max_membership_days": d["max_membership_days"], "end": d["end"],
                "depth_left": d["depth_left"], "powers": d["powers"], "place": d.get("place")}

    def _days(self, body: dict, default: int, cap: int = 3650) -> int:
        days = body.get("days", default)
        if not isinstance(days, int) or isinstance(days, bool) or not 1 <= days <= cap:
            raise Refusal(f"days must be a whole number from 1 to {cap}")
        return days

    def _reason(self, body: dict) -> str:
        r = guard.text(body.get("reason", ""), "reason", 300).strip()
        if len(r) < 3:
            raise Refusal("give a reason (at least 3 characters): it is kept in the records")
        return r

    # --- edges (decision 0014) ---------------------------------------------------------------------------------------

    @property
    def edge_store(self):
        from keyclerk.edge_store import EdgeStore
        if getattr(self, "_edge_store", None) is None:
            self._edge_store = EdgeStore(self.store.path)
        return self._edge_store

    def _edge_signer(self):
        """The checking signer: it holds the bundle key and builds every object an edge verifies under it (decision
        0021), so a desk serves no edge without one, and keeps no bundle key of its own."""
        signer = getattr(self.store, "_signer", None)
        if signer is None:
            raise Refusal("edges need the checking signer (--signer): it holds the bundle key and builds every bundle "
                          "(0.29.0)")
        for name in ("bundle.key", "unlock-v2.key"):
            old = self.store.path / name
            if old.exists():
                raise Refusal(f"a {name} still lies beside the desk's store ({old}): move it into the signer once "
                              "(python -m keyclerk.signer import-bundle-key --state DIR --from bundle.key "
                              "--unlock-from unlock-v2.key), then delete it here; enrolled edges keep their pins")
        return signer

    def _identity_map(self):
        """The reconciler's sealed identity map (0021 point 2), as it wrote it: read whole within a size bound (its
        signed bytes are one long string, beyond the guard's limit for strings); the signer checks it, the desk never."""
        f = (self.broker_state / "identity-map.json") if self.broker_state else None
        if not f or not f.exists():
            return None
        try:
            raw = guard.read_bounded(f, 32 * 1024 * 1024)
            v = json.loads(raw)
        except (OSError, ValueError):
            return None                                  # the signer then refuses, when it pins a reconciler key
        return v if isinstance(v, dict) else None

    def _push_identity(self) -> None:
        """Pass the reconciler's identity map on to the signer when it changed (a 26,000-person map is megabytes: never
        with every pull). A map the signer refuses is an incident once, and the signer keeps the one it holds."""
        from keyclerk.signer import SignerRefused
        sealed = self._identity_map()
        if sealed is None:
            return
        sha = hashlib.sha256(json.dumps(sealed, sort_keys=True).encode()).hexdigest()
        if getattr(self, "_identity_sha", None) == sha:
            return
        try:
            out = self._edge_signer().identity_map({"sealed": sealed})
            refused = out.get("refused") if isinstance(out, dict) and len(out) == 1 else None
        except SignerRefused as e:
            refused = str(e)
        if refused:
            self.store.note({"change_id": "C-" + secrets.token_hex(6), "action": "identity_map_refused", "actor": "desk",
                             "summary": f"the checking signer refused the reconciler's identity map: {refused}"[:300],
                             "records": {}, "outcome": "refused", "reasons": [refused[:300]]})
        self._identity_sha = sha

    NO_MAP = "the signer holds no identity map yet"

    def _with_identity(self, call):
        """A signer call that needs the reconciler's identity map. The desk passes the map only when it changed, so after
        an HA failover (0.29.0-rc.1 lab run) the newly active node, a standby that never received it, refuses every
        bundle until the reconciler next writes the map: no new lease and no revocation would reach an edge. A refusal
        saying the signer holds no map passes the map again, once, and repeats the call."""
        from keyclerk.signer import SignerRefused
        self._push_identity()
        for again in (True, False):
            try:
                out = call()
            except SignerRefused as e:
                if again and self.NO_MAP in str(e):
                    self._identity_sha = None
                    self._push_identity()
                    continue
                raise
            if again and isinstance(out, dict) and len(out) == 1 and self.NO_MAP in str(out.get("refused", "")):
                self._identity_sha = None
                self._push_identity()
                continue
            return out

    def _seal(self, kind: str, edge_id: str, **fields) -> dict:
        from keyclerk.signer import SignerRefused
        req = {"kind": kind, "edge_id": edge_id, "fields": fields}
        try:
            if kind in ("email", "carried"):
                out = self._with_identity(lambda: self._edge_signer().seal_edge(req))
            else:
                out = self._edge_signer().seal_edge(req)
        except SignerRefused as e:
            raise Refusal(f"the checking signer refused: {e}") from None
        if isinstance(out, dict) and "refused" in out and len(out) == 1:
            raise Refusal(f"the checking signer refused: {out['refused']}")
        return out

    def edge_key(self, edge_id: str | None = None) -> dict:
        """The public half of the bundle key, which an edge pins at enrolment (public); with edge_id, that edge's own
        rollover (kc-edge-key-rollover-v2, signed by the old key and the edge's officer, #41 F6), never a list."""
        from keyclerk import edge as E
        signer = self._edge_signer()
        keys = signer.bundle_public(guard.ident(edge_id, "edge")) if edge_id else signer.bundle_public()
        pub, unlock = keys["key"], keys["unlock_key"]
        return {"key": pub, "key_id": E.key_id(pub), "format": E.BUNDLE_FORMAT, "unlock_key": unlock,
                "unlock_format": E.UNLOCK_CONTEXT, "rollover": keys.get("rollover"),
                "note": "pin this key on the edge only after comparing its key_id with the one the desk's operator reads out"}

    def _edge(self, doc: dict, edge_id: str, now: datetime) -> dict:
        from keyclerk import edge_records
        e = next((x for x in doc.get("edges", []) if x["edge_id"] == edge_id), None)
        if e is None or D._revs(doc, edge_id, now):
            raise LookupError("no enrolled edge by that id")
        return edge_records.current(doc, e, now)

    def edge_keys_of(self, edge_id: str) -> list[str]:
        """The enrolment keys an edge's nodes sign with now (decision 0031: one, or two); empty if unknown."""
        from keyclerk import edge_records
        doc, now = self.store.load(), self.clock()
        e = next((x for x in doc.get("edges", []) if x["edge_id"] == edge_id), None)
        return edge_records.node_keys(edge_records.current(doc, e, now)) if e else []

    def _node_seen(self, edge_id: str, node: str | None, **what) -> None:
        """What one node of an edge did last (decision 0031): kept apart per node, under the edge."""
        if not node:
            return
        nodes = dict(self.edge_store.state(edge_id).get("nodes") or {})
        nodes[node] = {**(nodes.get(node) or {}), **what}
        self.edge_store.update_state(edge_id, nodes=nodes)

    NODE_SILENT_SECONDS = 900          # 0041: a node not pulling this long may be replaced on another node's word

    def _node_gone(self, edge_id: str, node: str, st: dict) -> bool:
        """Whether an edge's recorded active node is silent or ended, so another node's election may replace it."""
        if node in self._ended_nodes(edge_id):
            return True
        last = ((st.get("nodes") or {}).get(node) or {}).get("last_pull")
        try:
            return not last or (self.clock() - D._ts(last)).total_seconds() > self.NODE_SILENT_SECONDS
        except (TypeError, ValueError):
            return True

    def _active_named(self, edge_id: str, st: dict) -> dict | None:
        """What a two-node edge's bundle names as its active node (0041 point 1), or None (nothing is fenced)."""
        node = st.get("active_node")
        if not node or node in self._ended_nodes(edge_id):
            return None
        from keyclerk import edge_records
        doc = self.store.load()
        e = next((x for x in doc.get("edges", []) if x["edge_id"] == edge_id), None)
        since = (((st.get("nodes") or {}).get(node) or {}).get("activation") or {}).get("at")
        if not e or not edge_records.current(doc, e, self.clock()).get("node2") or not since:   # a rotation adds one
            return None
        return {"node_key": node, "since": since}

    def _ended_nodes(self, edge_id: str) -> set[str]:
        """The enrolment key ids of an edge's nodes ended alone (end_edge_node, 0041 point 3)."""
        doc, now = self.store.load(), self.clock()
        return {r["node_key"] for r in doc.get("edge_node_ends", []) if r.get("edge") == edge_id and D._ts(r["at"]) <= now}

    def edge_public_of(self, edge_id: str) -> str | None:
        """The enrolment key an edge signs with now (an ended edge too, so it can learn it was ended); None if unknown."""
        from keyclerk import edge_records
        doc, now = self.store.load(), self.clock()
        e = next((x for x in doc.get("edges", []) if x["edge_id"] == edge_id), None)
        return edge_records.current(doc, e, now)["enrolment_key"] if e else None

    def edge_ended(self, edge_id: str, node: str | None = None) -> dict | None:
        """A sealed notice for an ended edge, so its agent tells revocation from an outage (decision 0014c)."""
        doc, now = self.store.load(), self.clock()
        r = next((r for r in doc.get("admin_revocations", []) if r["id"] == edge_id and D._ts(r["at"]) <= now), None)
        if r is None:
            if node and node in self._ended_nodes(edge_id):     # 0041 point 3: this node alone, named alone
                return self._seal("ended", edge_id, node_key=node)
            return None
        return self._seal("ended", edge_id)             # bound to every node's key, from the signer's records

    def _emails(self) -> dict:
        """Anchor -> verified e-mail, as the reconciler read it from the broker, so an edge can match a single sign-on login by it."""
        return self._usernames("emails.json")

    def _usernames(self, name: str = "usernames.json") -> dict:
        f = (self.broker_state / name) if self.broker_state else None
        if not f or not f.exists():
            return {}
        try:
            v = guard.load_json_bytes(f.read_bytes(), name, guard.MAX_FILE_BYTES)
            return {str(k): str(x) for k, x in v.items()} if isinstance(v, dict) else {}
        except (guard.InputRejected, ValueError, TypeError, OSError):
            return {}

    def _edge_leases(self, doc: dict, e: dict, now: datetime, horizons: dict, first_seen: dict | None = None) -> list[dict]:
        """Leases for an edge's targets (keyclerk.edge_grants, which the signer derives from too)."""
        from keyclerk import edge_grants
        return edge_grants.leases(doc, e, now, horizons, first_seen)

    ATTEST_CHALLENGE_MINUTES = 10

    def _ek_trust(self) -> tuple[list[bytes], list[bytes]]:
        """Manufacturer roots and intermediates for EK certificates: configuration, never the edge's word (0016)."""
        from keyclerk import config
        c = config.current().get("edges") or {}
        return [str(x).encode() for x in c.get("ek_roots") or []], [str(x).encode() for x in c.get("ek_intermediates") or []]

    def _tpm(self, e: dict):
        import base64
        from cryptography.hazmat.primitives import serialization
        from keyclerk import attest as A
        t = e.get("tpm")
        if not t:
            return None, None, None
        ek = serialization.load_der_public_key(base64.b64decode(t["ek_public"]))
        return t, ek, A.parse_public(base64.b64decode(t["ak_public"]))

    def edge_attest_challenge(self, edge_id: str) -> dict:
        """Credential activation, step one (decision 0016), made by the checking signer (0.29 D3): the EK checked, a
        challenge encrypted to it and bound to the AK's name; the desk only passes it on."""
        doc, now = self.store.load(), self.clock()
        self._edge(doc, edge_id, now)
        try:
            out = self._seal("attest_challenge", edge_id)
        except Refusal as e:
            if "endorsement key" in str(e):
                self.edge_store.incident(edge_id, {"kind": "attestation_failed", "detail": str(e)[:900]}, core=True)
            raise
        out = {k: v for k, v in out.items() if k != "minutes"}
        return {**out, "expires_at": _iso(now + timedelta(minutes=self.ATTEST_CHALLENGE_MINUTES))}

    def edge_attest_activate(self, edge_id: str, body: dict) -> dict:
        """Credential activation, step two, judged by the checking signer: only the TPM holding the pinned EK and this
        AK recovers the challenge (0.29 D3)."""
        if not isinstance(body, dict) or set(body) != {"secret"} or not isinstance(body["secret"], str) or len(body["secret"]) > 200:
            raise guard.InputRejected("an activation is {secret}: the recovered challenge, base64")
        try:
            out = self._seal("attest_activate", edge_id, secret=body["secret"])
        except Refusal as e:
            if "wrong answer" in str(e):
                self.edge_store.incident(edge_id, {"kind": "attestation_failed", "detail": "a wrong answer to the "
                                                   "activation challenge: the attestation key is not in the TPM the "
                                                   "officer pinned"}, core=True)
            raise
        doc, now = self.store.load(), self.clock()
        _, _, ak = self._tpm(self._edge(doc, edge_id, now))
        self.edge_store.update_state(edge_id, attest_activated={"ak_name": ak.name.hex(), "at": _iso(now)})
        return out

    def _attested(self, e: dict, edge_id: str, quote: str | None, request: tuple | None) -> tuple[str, list[str]]:
        """The profile an edge has proved on this pull: assured only with an activated AK, a quote bound to this signed
        request, and the PCRs the policy names at the baseline the officer signed. Anything less is basic (fails closed)."""
        from keyclerk import attest as A
        from keyclerk import edge as E
        from keyclerk import policy_wasm
        t, _, ak = self._tpm(e)
        st = self.edge_store.state(edge_id)
        if t is None:
            return "basic", ["enrolled without a TPM"]
        act = st.get("attest_activated") or {}
        if act.get("ak_name") != ak.name.hex():
            return "basic", ["the attestation key is not activated (GET /edge/attest/challenge)"]
        if not quote or not request:
            return "basic", ["no quote with this pull (KeyClerk-Quote)"]
        try:
            msg, sig, values = E.parse_quote_header(quote)
            facts = A.verify_quote_values(ak, msg, sig, values, A.quote_nonce(edge_id, int(request[0]), str(request[1])))
        except (A.AttestError, ValueError) as x:
            why = [f"the quote does not hold: {x}"]
        else:
            d = policy_wasm.edge("attestation", {"quote": facts, "baseline": t["pcr_baseline"],
                                                 "ek_certified": bool((st.get("ek_facts") or {}).get("ek_certified"))})
            why = sorted(d["refusals"])
            self.edge_store.update_state(edge_id, last_quote={**facts, "at": _iso(self.clock())})
        if why and why != st.get("attest_refusals"):          # once per new reason, not on every pull
            self.edge_store.incident(edge_id, {"kind": "attestation_failed", "detail": "; ".join(why)[:900]}, core=True)
        self.edge_store.update_state(edge_id, attest_refusals=why, attested="basic" if why else "assured")
        return ("basic", why) if why else ("assured", [])

    LONG_POLL_MAX_WAIT = 55                    # seconds: under common proxy idle timeouts (decision 0026)

    def edge_bundle(self, edge_id: str, serial: str | None = None, quote: str | None = None,
                    request: tuple | None = None, after: str | None = None, wait: str | None = None,
                    node: str | None = None) -> dict:
        from keyclerk import metrics, restore
        self._node_seen(edge_id, node, last_pull=_iso(self.clock()))
        if restore.marker(self.store.path) is not None:
            raise restore.RestoreMode("the desk is being restored: keep the current bundle and pull again later")
        try:
            if wait is not None:
                out = self._long_poll(edge_id, after, wait, quote, request, serial)
            else:
                out = self._edge_bundle(edge_id, serial, quote, request)
        except Exception:
            metrics.inc("keyclerk_edge_pulls_total", result="refused")
            raise
        metrics.inc("keyclerk_edge_pulls_total", result="served")
        # what the edge got, not what it asked: a refused pull renews nothing (#53)
        self.edge_store.update_state(edge_id, last_served=_iso(self.clock()), renewal_overdue=False)
        return out

    def _long_poll(self, edge_id: str, after: str | None, wait: str, quote, request, serial) -> dict:
        """A pull that waits (decision 0026): answered once this edge's bundle says something other than the bundle
        with serial `after` said, or when the wait ends; either way with a fresh bundle, so a timed-out wait renews the
        edge's offline horizon as a pull does. Answered at once when `after` is not a serial this desk knows, when the
        desk holds its cap of open waits, or when the edge opens more waits than it has nodes (the oldest is answered).
        Time alone wakes nothing: an edge ends a lease by its own `until`."""
        from keyclerk import config
        from keyclerk import edge as E
        if serial is not None:
            raise Refusal("serial asks for a lost bundle again and wait for a new one: send one of them")
        if not (isinstance(wait, str) and wait.isdigit() and int(wait) >= 1):
            raise Refusal("wait: whole seconds from 1")
        seconds = min(int(wait), self.LONG_POLL_MAX_WAIT)
        held = (self.edge_store.state(edge_id).get("digests") or {}).get(str(after)) if after else None
        first = self._edge_bundle(edge_id, None, quote, request)
        if held is None or E.bundle_digest(first) != held:    # unknown serial, or already different: no reason to wait
            return first
        nodes = max(1, len(self._edge(self.store.load(), edge_id, self.clock()).get("nodes") or []))
        cap = int(((config.current() or {}).get("edge") or {}).get("long_poll_max", 256))
        me = {"stop": False}
        with self._bundle_wake:
            if sum(len(v) for v in self._long_polls.values()) >= cap:
                return first                                 # over the cap: a plain pull
            mine = self._long_polls.setdefault(edge_id, [])
            while len(mine) >= nodes:                        # one open wait per node: a reconnect answers the old one
                mine.pop(0)["stop"] = True
            mine.append(me)
            gen = self._bundle_gen
            self._bundle_wake.notify_all()
        deadline = time.monotonic() + seconds
        try:
            while True:
                with self._bundle_wake:
                    while not me["stop"] and self._bundle_gen == gen and time.monotonic() < deadline:
                        self._bundle_wake.wait(deadline - time.monotonic())
                    gen, stop = self._bundle_gen, me["stop"]
                out = self._edge_bundle(edge_id, None, quote, request)
                if stop or time.monotonic() >= deadline or E.bundle_digest(out) != held:
                    return out
        finally:
            with self._bundle_wake:
                waits = self._long_polls.get(edge_id, [])
                if me in waits:
                    waits.remove(me)
                if not waits:
                    self._long_polls.pop(edge_id, None)

    def _edge_bundle(self, edge_id: str, serial: str | None = None, quote: str | None = None,
                     request: tuple | None = None) -> dict:
        """The sealed bundle for one edge (decision 0014 point 3, amendment 0014a): leases inside its ceiling, visit leases,
        revoked visit leases, horizons, the officer-signed ceiling itself and the edge policy with its release manifest.
        The newest bundle is complete: what an edge holds that is not in it has ended. Without a signed ceiling, or with
        an officer who is no longer independent of the core, an edge gets no leases: it fails closed."""
        import json as _json
        from keyclerk import edge as E
        from keyclerk import edge_records
        signer = self._edge_signer()
        if serial is not None:                      # a retry after a lost answer: the same bundle, no serial burnt
            last = self.edge_store.state(edge_id).get("last_bundle")
            if last and str(self.edge_store.state(edge_id).get("serial")) == str(serial):
                self._edge(self.store.load(), edge_id, self.clock())
                return last
            raise LookupError("no bundle by that serial: pull without one")
        with self.edge_store.lock:                   # the records head is the signer's: it cuts from its own records
            doc, now = self.store.load(), self.clock()
            e = self._edge(doc, edge_id, now)
            ceiling, sealed_ceiling = self._current_ceiling(doc, e, edge_id, now)
            state = self.edge_store.state(edge_id)
            attested, _ = self._attested(e, edge_id, quote, request)   # proved on this pull, never claimed (0016)
            not_independent = edge_records.officer_errors(doc, e, now)
            if not_independent:
                if not state.get("officer_frozen"):
                    self.edge_store.incident(edge_id, {"kind": "officer_not_independent", "detail": not_independent[0][:900]})
                    self.edge_store.update_state(edge_id, officer_frozen=True)
                ceiling, sealed_ceiling = None, None
            elif state.get("officer_frozen"):
                self.edge_store.update_state(edge_id, officer_frozen=False)
            seen = dict(state.get("lease_first_seen") or {})              # a derived lease keeps its first issue time
            mods = self._edge_modules()                # by hash only: an agent fetches what it lacks (GET /edge/module)
            release = None
            rf = self.store.path / "policy-release.json"
            if rf.exists():
                release = _json.loads(rf.read_text(encoding="utf-8"))
            policy = {"modules": E.module_refs(mods), "release": release,
                      "entrypoints": ["keyclerk/edge/settings", "keyclerk/edge/admit", "keyclerk/edge/visit_window",
                                    "keyclerk/edge/attestation", "keyclerk/ceiling/decision"]}
            want = self.edge_store.next_serial(edge_id)
            if state.get("silent"):
                self.edge_store.update_state(edge_id, silent=False)
            from keyclerk.signer import SignerRefused
            try:                                         # the signer derives every entry from its own records (0021)
                got = self._with_identity(lambda: signer.seal_bundle({
                    "edge_id": edge_id, "serial": want, "ceiling": sealed_ceiling, "policy": policy, "attested": attested,
                    "first_seen": seen, "quote": quote, "request": list(request) if request else None,
                    **({"active": named} if (named := self._active_named(edge_id, state)) else {})}))
            except SignerRefused as x:
                raise Refusal(f"the checking signer refused the bundle: {x}") from None
            if "refused" in got and len(got) == 1:
                raise Refusal(f"the checking signer refused the bundle: {got['refused']}")
            out, serial = got["bundle"], got["serial"]
            old_names = bool(self.broker_state) and (self.broker_state / "usernames.json").exists()
            if old_names and self._identity_map() is None and not state.get("identity_map_missing"):
                # an upgrade from 0.28: said once per edge, until the map is set
                self.edge_store.incident(edge_id, {"kind": "identity_map_missing", "detail": (
                    "the reconciler's usernames are here but no sealed identity map: leases name no bastion account. "
                    "Run the reconciler with --mark-key (it writes identity-map.json), then start the signer with "
                    "--identity-key (python -m keyclerk.init identity-key)")}, core=True)
                self.edge_store.update_state(edge_id, identity_map_missing=True)
            leases, visits, dropped = got["leases"], got["visits"], got["dropped"]
            for why in got.get("why") or []:
                dropped.append({"lease_id": None, "why": [why]})
            update = {"serial": serial}
            if ceiling:
                ids = {x["lease_id"] for x in leases} | {x["lease_id"] for x in dropped}
                update["lease_first_seen"] = {k: v for k, v in got["first_seen"].items() if k in ids}
            self.edge_store.update_state(edge_id, **update)
            holders = sorted({x["person"] for x in leases + visits})
            digests = dict(list((state.get("digests") or {}).items())[-15:])   # 0026: what recent serials said
            digests[str(serial)] = E.bundle_digest(out)
            self.edge_store.update_state(edge_id, last_dropped=dropped[:100], last_dropped_at=E.opened(out)["issued"],
                                         last_bundle=out, holders=holders, digests=digests,
                                         lease_ids=sorted({x["lease_id"]: x["until"] for x in leases + visits}.items()),
                                         lease_holders={x["lease_id"]: x["person"] for x in leases + visits})
            return out

    EDGE_MODULES = ("edge", "ceiling")

    def _edge_modules(self) -> dict[str, bytes]:
        from keyclerk import policy_wasm
        base = Path(policy_wasm.__file__).resolve().parent / "policy"
        return {name: (base / f"{name}.wasm").read_bytes() for name in self.EDGE_MODULES}

    def edge_module(self, edge_id: str, sha: str) -> dict:
        """A policy module the calling edge's bundle names, by its sha256: fetched once per change, kept by hash
        (inlined, the modules made every pull about 520 KB)."""
        import base64
        from keyclerk import edge as E
        self._edge(self.store.load(), edge_id, self.clock())
        if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise guard.InputRejected("a module is named by its sha256, 64 lower-case hex characters")
        for name, raw in self._edge_modules().items():
            if E.sha256(raw) == sha:
                return {"name": name, "sha256": sha, "wasm": base64.b64encode(raw).decode("ascii")}
        raise LookupError("no module by that hash on this desk: pull a bundle for the current hashes")

    def _officer_only(self, doc: dict, who: dict, e: dict) -> None:
        if not (who.get("anchor") and D.same(doc, who["anchor"], e["officer"])):
            raise PermissionError("only the edge's officer sets its ceiling")

    def set_ceiling(self, who: dict, edge_id: str, body: dict) -> dict:
        """A ceiling the edge's officer signed with their hardware key (decision 0014 point 4)."""
        from keyclerk import edge as E
        doc, now = self.store.load(), self.clock()
        from keyclerk import edge_records
        e = self._edge(doc, guard.ident(edge_id, "edge"), now)
        self._officer_only(doc, who, e)
        independent = edge_records.officer_errors(doc, e, now)
        if independent:
            raise Refusal(independent[0])
        if not isinstance(body, dict) or set(body) != {"ceiling"} or not isinstance(body["ceiling"], dict):
            raise guard.InputRejected("send {ceiling}: the ceiling sealed with your key (python -m keyclerk.edge_cli seal, "
                                      "kc-edge-ceiling-v2)")
        old, _ = self.edge_store.ceiling(edge_id)
        floor = max(int((old or {}).get("serial", 0)), int(self.edge_store.state(edge_id).get("ceiling_floor", 0))) + 1
        errs, c = E.check_ceiling(edge_id, e["officer_key"], body["ceiling"], floor)
        if errs:
            raise Refusal("; ".join(errs))
        self.edge_store.set_ceiling(edge_id, body["ceiling"])
        self.edge_store.update_state(edge_id, ceiling_stale=False)        # signed by the officer as they stand now
        self.edge_store.update_state(edge_id, ceiling_floor=c["serial"])
        self._bundles_may_change()
        self.store.note({"change_id": "C-" + secrets.token_hex(6), "action": "set_ceiling", "actor": who.get("anchor"),
                            "summary": f"ceiling {c['serial']} for edge {edge_id}", "records": {},
                            "outcome": "applied", "reasons": []})
        import base64
        return {"edge": edge_id, "serial": c["serial"], "sha256": E.sha256(base64.b64decode(body["ceiling"]["bytes"]))}

    def edge_report(self, edge_id: str, body: dict, node: str | None = None) -> dict:
        """What the edge applied, its attestation (the hardware profile as policy input) and any drift it saw."""
        if not isinstance(body, dict) or not set(body) <= REPORT_FIELDS:
            raise guard.InputRejected("a report is {applied_serial, attestation, drift} and, from edge protocol 1.4, "
                                      "records_head, removals and bastion")
        from keyclerk import restore
        if restore.marker(self.store.path) is not None:      # the serial it applied sets its floor on resume
            n = body.get("applied_serial") or 0
            if not isinstance(n, int) or isinstance(n, bool) or not 0 <= n < 2 ** 53:
                raise guard.InputRejected("applied_serial: a whole number")
            head = _report_14(body, self.clock())[0]      # 1.4: the head it applied, a source of the mark
            restore.observe(self.store.path, edge_id, n, head)
            raise restore.RestoreMode("the desk is being restored: keep the current bundle and report again later")
        att = body.get("attestation") or {}
        if not isinstance(att, dict) or att.get("profile") not in (None, "assured", "basic"):
            raise guard.InputRejected("attestation.profile: assured or basic")
        drift = [guard.text(x, "drift", 300) for x in (body.get("drift") or [])][:50]
        if "standby" in body and not isinstance(body["standby"], bool):
            raise guard.InputRejected("standby: true or false")
        head, removals, bastion = _report_14(body, self.clock())
        unlocks = _unlocks(body, self.clock())
        activation = _activation(body, self.clock())
        if activation is not None:
            self._activation(edge_id, node, activation)
        report = {"applied_serial": int(body.get("applied_serial") or 0), "attestation": {k: guard.text(v, k, 200) for k, v in att.items()},
                  "drift": drift, "at": _iso(self.clock()), "attestation_verified": False}   # claimed until quotes are verified
        if "standby" in body:
            report["standby"] = body["standby"]
        last = self.edge_store.state(edge_id).get("report") or {}
        before = (last.get("attestation") or {}).get("profile")
        if before and before != att.get("profile"):
            self._report_incident(edge_id, {"kind": "attestation_changed",
                                            "detail": f"claimed profile {before} became {att.get('profile')}"})
        if head is not None:
            report["records_head"] = head
            self._echoed_head(edge_id, head)
        if bastion is not None:
            report["bastion"] = bastion
            was = (self.edge_store.state(edge_id).get("report") or {}).get("bastion")
            if was and was != bastion:
                self._report_incident(edge_id, {"kind": "bastion_changed", "detail": (
                    f"declared {was['product']} {was['version']} {sorted(was['capabilities'])} became "
                    f"{bastion['product']} {bastion['version']} {sorted(bastion['capabilities'])}")[:900]})
        if removals:                 # per lease and window (#53): a rolled lease may end, return and end again
            windows = dict(self.edge_store.state(edge_id).get("lease_ids") or [])
            self.edge_store.removals_add(edge_id, [{**r, "window": windows.get(r["lease_id"])} for r in removals],
                                         report["at"])
        if bastion is not None:
            self._rolling_adapter(edge_id, bastion)
        if unlocks:
            self._match_unlocks(edge_id, unlocks, node)
        self.edge_store.update_state(edge_id, report=report, last_report=report["at"])
        self._node_seen(edge_id, node, report=report, last_report=report["at"])
        if drift and sorted(drift) != sorted(last.get("drift") or []):   # a drift that changed, not every report of it
            self._report_incident(edge_id, {"kind": "drift", "detail": "; ".join(drift)[:900]})
        return {"ok": True}

    def _rolling_adapter(self, edge_id: str, bastion: dict) -> None:
        """A rolling ceiling needs an adapter that moves a grant's expiry without ending its sessions (#53).
        The signer rolls by the signed ceiling alone, so the desk can only say so: once, until it does."""
        c, _ = self.edge_store.ceiling(edge_id)
        lacks = bool(c and c.get("rolling")) and "extends_grants" not in bastion.get("adapter", [])
        st = self.edge_store.state(edge_id)
        if lacks and not st.get("rolling_without_extends"):
            self._report_incident(edge_id, {"kind": "rolling_without_extends", "detail": (
                "the ceiling rolls leases, but the edge's adapter does not report extends_grants: each renewal may "
                "end and restart the bastion's grant and its sessions. Upgrade the agent to edge protocol 1.8, or "
                "sign a ceiling without rolling")})
        if lacks != bool(st.get("rolling_without_extends")):
            self.edge_store.update_state(edge_id, rolling_without_extends=lacks)

    def _receipt_check(self, edge_id: str, read: dict, receipt: str) -> dict:
        """Asks the checking signer whether a receipt is the code's (0.30 review 1): it recomputes it from the read code's
        fields and counts the attempts; the desk keeps nothing it could reverse."""
        from keyclerk.signer import SignerRefused
        try:
            return self._edge_signer().unlock_receipt({"edge_id": edge_id, "fields": {
                "node": read["node"], "person": read["person"], "key_fingerprint": read["fingerprint"],
                "target": read["target"], "nonce": read["nonce"], "minutes": read["minutes"], "receipt": receipt}})
        except SignerRefused as x:
            raise Refusal(f"the checking signer refused the receipt check: {x}") from None

    def _match_unlocks(self, edge_id: str, unlocks: list[dict], node: str | None = None) -> None:
        """Edge protocol 1.7: each grant the edge reports from a phoned unlock code is matched to the code the desk had
        read (its phoned_unlock incident, by node and nonce): its use and end are noted there, and its receipt is checked
        by the signer, once per reported receipt. A node reports only its own grants (0.30 review 4). A grant no code was
        read for, or one whose fields or receipt do not match, is an incident; a grant counts as seen only once its
        incident is stored (0.30 review 3), and a later report that differs in a new way is an incident again."""
        if node is not None and any(u["node"] != node for u in unlocks):
            raise guard.InputRejected("unlocks: a node reports only the grants it made itself")
        seen = dict(self.edge_store.state(edge_id).get("unlock_grants") or {})
        reads = {(x.get("node"), x.get("nonce")): x for x in self.edge_store.incidents(edge_id, limit=self.edge_store.INCIDENTS_KEPT)
                 if x.get("kind") == "phoned_unlock"}
        for u in unlocks:
            key = f"{u['node']}|{u['nonce']}"
            was = seen.get(key) or {}
            read = reads.get((u["node"], u["nonce"]))
            if read is None:
                if not was.get("raised") and self._report_incident(edge_id, {"kind": "unlock_unmatched", "detail": (
                        f"the edge granted {u['person']} on {u['target']} from a code no approver read here "
                        f"(node {u['node']}, nonce {u['nonce']})")[:900], "nonce": u["nonce"], "node": u["node"]}):
                    was = {**was, "raised": True}
                seen.pop(key, None)
                seen[key] = was                           # newest last: the trim below keeps active grants
                continue
            differs = sorted(k for k in ("person", "target", "fingerprint", "minutes") if k in read and read[k] != u[k])
            if was.get("receipt") == u["receipt"] and "receipt_ok" in was:
                receipt_ok = was["receipt_ok"]            # this receipt was checked once already
            elif "person" in read and "minutes" in read:
                receipt_ok = bool(self._receipt_check(edge_id, read, u["receipt"]).get("matched"))
            else:
                receipt_ok = None                         # a code read before 1.7: nothing to check it against
            self.edge_store.annotate_incident(edge_id, read["incident_id"], {
                "used_at": u["granted_at"], "ended_at": u["ended_at"],
                "receipt_reported": {True: "matched", False: "wrong", None: "unchecked"}[receipt_ok]})
            problem = (["the receipt the edge showed is not the code's"] if receipt_ok is False else []) + \
                [f"its {k} differs from the code read" for k in differs]
            sig = "; ".join(problem)
            if problem and sig != was.get("raised_for"):
                if self._report_incident(edge_id, {"kind": "unlock_mismatch", "detail": (
                        f"the edge's grant for nonce {u['nonce']} on node {u['node']}: " + sig)[:900],
                        "nonce": u["nonce"], "node": u["node"]}):
                    was = {**was, "raised_for": sig}
            seen.pop(key, None)
            seen[key] = {**was, "ended_at": u["ended_at"], "receipt": u["receipt"],
                         **({"receipt_ok": receipt_ok} if receipt_ok is not None else {})}
        if len(seen) > 2000:                              # the newest grants matter; old keys fall off
            seen = dict(list(seen.items())[-2000:])
        self.edge_store.update_state(edge_id, unlock_grants=seen)

    def unlock_receipt(self, who: dict, edge_id: str, body: dict) -> dict:
        """Edge protocol 1.7: the unlock approver who read a code notes the receipt the person reads back from the node.
        The checking signer says whether it is the code's, at most three times per code (0.30 review 2); every attempt is
        kept on the incident, and the first wrong one and a lock are incidents."""
        doc, now = self.store.load(), self.clock()
        e = self._edge(doc, guard.ident(edge_id, "edge"), now)
        a = who.get("anchor")
        if not a or not any(D.same(doc, a, x) for x in e.get("unlock_approvers", [])):
            raise PermissionError("only an unlock approver of this edge notes a receipt")
        if not isinstance(body, dict) or not {"nonce", "receipt"} <= set(body) <= {"nonce", "receipt", "node"}:
            raise guard.InputRejected("send {nonce, receipt, node?}")
        nonce = guard.text(body["nonce"], "nonce", 64)
        receipt = guard.text(body["receipt"], "receipt", 12).strip().upper()
        if not RECEIPT.fullmatch(receipt):
            raise Refusal("a receipt is the 6 characters the node shows, letters A to Z and digits 2 to 7")
        reads = [x for x in self.edge_store.incidents(edge_id, limit=self.edge_store.INCIDENTS_KEPT)
                 if x.get("kind") == "phoned_unlock" and x.get("nonce") == nonce and "person" in x
                 and (body.get("node") is None or x.get("node") == body["node"])]
        if not reads:
            raise Refusal(f"no unlock code read here for nonce {nonce} on {edge_id}")
        read = reads[-1]
        if read.get("approver") and not D.same(doc, a, read["approver"]):
            raise PermissionError("the approver who read the code notes its receipt")
        got = self._receipt_check(edge_id, read, receipt)
        ok = bool(got.get("matched"))
        was_locked = any(c.get("locked") for c in read.get("receipt_checks") or [])
        checks = list(read.get("receipt_checks") or []) + [{"by": a, "at": _iso(now), "matched": ok,
                                                            **({"locked": True} if got.get("locked") else {})}]
        self.edge_store.annotate_incident(edge_id, read["incident_id"], {"receipt_checks": checks[-10:],
                                                                          "receipt_read_back": "matched" if ok else "wrong"})
        if not ok and (len([c for c in checks if not c["matched"]]) == 1 or (got.get("locked") and not was_locked)):
            self.edge_store.incident(edge_id, {"kind": "unlock_receipt_wrong", "detail": (
                f"{a} noted a receipt for nonce {nonce} that is not the code's"
                + (" (no more attempts: the code's receipt is locked)" if got.get("locked") else "")
                + ": the code may not have reached the node it was bound to; check with the person and the edge's officer")[:900],
                "nonce": nonce}, core=True)
        return {"matched": ok, **({"locked": True} if got.get("locked") else {})}

    def _report_incident(self, edge_id: str, rec: dict) -> bool:
        """An incident a report raises. The edge's cap on incidents (60 an hour) drops the incident, never the report:
        the report is stored already, and a refusal made the edge send it again and again. Dropped ones are counted."""
        from keyclerk import metrics
        try:
            self.edge_store.incident(edge_id, rec)
            return True
        except ValueError:
            metrics.inc("keyclerk_edge_incidents_dropped_total", kind=str(rec.get("kind") or "other"))
            return False

    def _activation(self, edge_id: str, node: str | None, a: dict) -> None:
        """How a node of a high-availability edge became active (decision 0031 point 2). A break-glass promotion must
        carry a promotion statement for this edge and this node, signed by the edge's pinned site key and the node: an
        incident either way. The desk records which node is active and raises an incident when that changes."""
        from keyclerk import edge as E
        from keyclerk import edge_records, edge_relay
        doc, now = self.store.load(), self.clock()
        e = next((x for x in doc.get("edges", []) if x["edge_id"] == edge_id), None)
        if e:
            e = edge_records.current(doc, e, now)        # #18: a rotation's spare and site key are in force
        keys = {E.key_id(k): k for k in edge_records.node_keys(e)} if e else {}
        if node is None or node not in keys:
            raise guard.InputRejected("activation: only a node of this edge reports how it became active")
        if a["by"] == "break_glass":
            if not e.get("site_key"):
                raise Refusal("a break-glass promotion needs the edge's site key on record (edges[].site_key): the "
                              "promotion cannot be verified, so it is not accepted")
            try:
                st = edge_relay.verify_site(a["statement"], e["site_key"], edge_id, "promotion", now)
            except ValueError as x:
                raise guard.InputRejected(f"activation.statement: {x}") from None
            if st["node_key"] != keys[node]:
                raise guard.InputRejected("activation.statement promotes another node")
            try:
                at = E._ts(a["at"])
            except (ValueError, TypeError):
                raise guard.InputRejected("activation.at: a time such as 2026-11-04T09:30:00Z") from None
            if not E._ts(st["at"]) <= at <= E._ts(st["not_after"]):   # S10: the activation inside its statement
                raise guard.InputRejected("activation.at lies outside its promotion statement (from its at to its "
                                          "not_after): a promotion is activated within the window it was signed for")
            last = ((self.edge_store.state(edge_id).get("nodes") or {}).get(node) or {}).get("activation") or {}
            seen = last.get("statement_at") or last.get("at")
            if seen and last.get("at") != a["at"] and E._ts(st["at"]) <= E._ts(seen):
                raise guard.InputRejected("activation.statement is not newer than the one this node's last activation "
                                          "used: a promotion needs a fresh statement each time (edge protocol 1.6)")
            a = {**a, "statement_at": st["at"], "reason": st["reason"]}
        st_ = self.edge_store.state(edge_id)
        was = st_.get("active_node")
        if was and was != node and a["by"] != "break_glass" and not self._node_gone(edge_id, was, st_):
            # 0041 point 2: a node's word alone does not fence the node the desk knows is active and pulling
            self._node_seen(edge_id, node, activation={k: v for k, v in a.items() if k != "statement"})
            said = st_.get("activation_conflict")
            if said != f"{node}@{a['at']}":
                self._report_incident(edge_id, {"kind": "activation_conflict", "detail": (
                    f"node {node} says it became active ({a['by']}) at {a['at']}, but node {was} is still pulling: "
                    f"{was} stays active. If {node} is right, end node {was} (end_edge_node); bundles then name "
                    f"{node}")[:900]})
                self.edge_store.update_state(edge_id, activation_conflict=f"{node}@{a['at']}")
            return
        if was != node or (st_.get("nodes") or {}).get(node, {}).get("activation", {}).get("at") != a["at"]:
            if a["by"] == "break_glass":
                self.edge_store.incident(edge_id, {"kind": "break_glass_promotion", "detail": (
                    f"node {node} was promoted by the site key at {a['at']}: {a.get('reason', '')}")[:900]}, core=True)
            elif was and was != node:
                self._report_incident(edge_id, {"kind": "node_promoted", "detail": (
                    f"node {node} became active ({a['by']}) at {a['at']}, after node {was}")[:900]})
        self._node_seen(edge_id, node, activation={k: v for k, v in a.items() if k != "statement"})
        self.edge_store.update_state(edge_id, active_node=node)

    def _echoed_head(self, edge_id: str, head: dict) -> None:
        """An edge echoes the records head of the bundle it applied: a weak witness of the records (edge protocol
        1.4). Ahead of this desk's own, the desk was rolled back; at a size this log holds but another hash, the edge
        applied another history. Each is an incident once per echoed head; neither changes what the desk serves."""
        own = self.store.records_head()
        st = self.edge_store.state(edge_id)
        if st.get("head_reported") == head:
            return
        why = None
        if head["revision"] > own["revision"]:
            why = ("records_head_ahead", f"the edge applied records at revision {head['revision']}, but this desk holds "
                   f"{own['revision']}: a desk restored from an older backup, or another desk signing for this edge")
        elif "size" in head and "size" in own and head["size"] <= own["size"]:
            at = self.store.head_at(head["size"])
            if at is not None and at != head["head"]:
                why = ("records_head_unknown", f"the edge applied a change log of {head['size']} links whose head this "
                       "desk's log does not hold: another history")
        elif head["revision"] == own["revision"] and "size" not in head and head["head"] != own["head"]:
            why = ("records_head_unknown", f"the edge applied revision {head['revision']} with another records hash")
        if why:
            self.edge_store.incident(edge_id, {"kind": why[0], "detail": why[1][:900]}, core=True)
            self.edge_store.update_state(edge_id, head_reported=head)

    def _person_key(self, doc: dict, key_id: str, now: datetime) -> dict:
        k = next((x for x in doc.get("person_keys", []) if x["key_id"] == key_id), None)
        if k is None or D._revs(doc, key_id, now):
            raise Refusal(f"no registered person key {key_id}: without one, nothing can be relayed (no fallback)")
        return k

    def edge_relay(self, edge_id: str, body: dict) -> dict:
        """A ciphertext for one person key, relayed once (decision 0014 point 8). The desk checks the form only."""
        from keyclerk import relay
        doc, now = self.store.load(), self.clock()
        if not isinstance(body, dict) or set(body) != {"key_id", "envelope", "purpose"}:
            raise guard.InputRejected("a relay is {key_id, envelope, purpose}")
        k = self._person_key(doc, guard.ident(body["key_id"], "key"), now)
        try:
            relay.check(body["envelope"])
        except ValueError as e:
            raise guard.InputRejected(f"envelope: {e}") from None
        purpose = guard.text(body["purpose"], "purpose", 120)
        st = self.edge_store.state(edge_id)
        held = {lid: until for lid, until in st.get("lease_ids", [])}
        lid = purpose[len("lease:"):] if purpose.startswith("lease:") else None
        holder = (st.get("lease_holders") or {}).get(lid)    # the holder of that lease, never any holder in the bundle
        if not lid or lid not in held or holder is None or not D.same(doc, k["anchor"], holder):
            raise Refusal("an edge relays a lease credential only to a holder of that lease in its last bundle (purpose lease:<id>)")
        if body["envelope"]["context"] != purpose:
            raise Refusal("the envelope's context is its purpose: they must match")
        try:
            rid = self.edge_store.relay_put(edge_id, k["anchor"], k["key_id"], body["envelope"], purpose, expires=D._ts(held[lid]))
        except ValueError as e:
            raise Refusal(str(e)) from None
        return {"relay_id": rid}

    def edge_escrow(self, edge_id: str, body: dict) -> dict:
        """A new break-glass value as two ciphertexts, one per custodian; relayed to each, acknowledged signed."""
        from keyclerk import edge as E
        from keyclerk import relay
        doc, now = self.store.load(), self.clock()
        if not isinstance(body, dict) or set(body) != {"system", "item_id", "envelopes"}:
            raise guard.InputRejected("an escrow is {system, item_id, envelopes}")
        envs = body["envelopes"]
        if not isinstance(envs, list) or len(envs) != 2:
            raise guard.InputRejected("exactly two envelopes, one per custodian")
        keys = [self._person_key(doc, guard.ident(x.get("key_id"), "key"), now) for x in envs]
        if D.same(doc, keys[0]["anchor"], keys[1]["anchor"]):
            raise Refusal("two custodians: two different people")
        named = self._edge(doc, edge_id, now).get("custodians") or []
        if not all(any(D.same(doc, k["anchor"], c) for c in named) for k in keys):
            raise Refusal("escrow goes only to the edge's designated custodians (set at enrolment)")
        item_id, system = guard.ident(body["item_id"], "item"), guard.ident(body["system"], "system")
        for x in envs:
            relay.check(x.get("envelope"))
            if x["envelope"]["context"] != f"escrow:{system}:{item_id}":
                raise Refusal(f"each envelope's context is escrow:{system}:{item_id}")
        if not self.edge_store.relay_room(edge_id, [k["anchor"] for k in keys]):
            raise Refusal("a custodian's inbox from this edge is full: nothing was stored")
        ack = self._seal("escrow", edge_id, system=system, item_id=item_id,     # S2: the signer records it first
                         envelopes=[{"key_id": x["key_id"], "envelope": x["envelope"]} for x in envs])
        with self.edge_store.lock:
            if not self.edge_store.relay_room(edge_id, [k["anchor"] for k in keys]):
                raise Refusal("a custodian's inbox from this edge is full: nothing was stored")   # both halves or none
            rids = [self.edge_store.relay_put(edge_id, k["anchor"], k["key_id"], x["envelope"], f"escrow:{system}:{item_id}", keep=True)
                    for x, k in zip(envs, keys, strict=True)]
        digest = E.sha256(E.canonical(envs))
        self.edge_store.escrow_put(edge_id, {"item_id": item_id, "system": system, "sha256": digest, "relay_ids": rids,
                                             "custodians": [k["anchor"] for k in keys], "received": _iso(now)})
        return ack

    def edge_incident(self, edge_id: str, body: dict) -> dict:
        from keyclerk.edge_store import INCIDENT_KINDS
        if not isinstance(body, dict) or not set(body) <= {"kind", "system", "at", "detail", "log_sha256", "lease_id"} or body.get("kind") not in INCIDENT_KINDS:
            raise guard.InputRejected(f"an incident is {{kind, system, at, detail, log_sha256, lease_id}}; kind one of {', '.join(INCIDENT_KINDS)}")
        if ("lease_id" in body) != (body["kind"] == "lease_ended_early"):
            raise guard.InputRejected("lease_id names the lease of a lease_ended_early incident, and only of one")
        rec = {k: guard.text(v, k, 900) for k, v in body.items()}
        if rec["kind"] == "lease_ended_early":
            rec.update(self._ended_early(edge_id, rec))
        try:
            out = self.edge_store.incident(edge_id, rec)
        except ValueError as e:
            raise Refusal(str(e)) from None
        self.store.note({"change_id": "C-" + secrets.token_hex(6), "action": "edge_incident", "actor": None,
                            "summary": f"{rec['kind']} on edge {edge_id}" + (f" ({rec['system']})" if rec.get("system") else ""),
                            "records": {}, "outcome": "applied", "reasons": []})
        return {"incident_id": out["incident_id"]}

    def _ended_early(self, edge_id: str, rec: dict) -> dict:
        """A bastion took away a lease's assignment before the lease expired (decision 0029 point 8). Only a lease of the
        edge's last bundle, ended before its expiry: a lease the desk no longer lists was ended by the desk."""
        if not rec.get("system") or not rec.get("at"):
            raise guard.InputRejected("a lease_ended_early incident names the bastion (system) and when the assignment ended (at)")
        try:
            at = datetime.fromisoformat(rec["at"].replace("Z", "+00:00"))
        except ValueError:
            raise guard.InputRejected("at: a time such as 2026-11-04T09:30:00Z") from None
        if at.tzinfo is None:
            raise guard.InputRejected("at: a time with its zone, such as 2026-11-04T09:30:00Z")
        until = dict(self.edge_store.state(edge_id).get("lease_ids", [])).get(rec["lease_id"])
        if until is None:
            raise Refusal(f"lease {rec['lease_id']} is not in this edge's last bundle: the desk ended it, so its end is no "
                          "incident. Pull the bundle and report only leases it still carries")
        if at >= datetime.fromisoformat(until.replace("Z", "+00:00")):
            raise Refusal(f"lease {rec['lease_id']} expired at {until}: an assignment that ends then ended on time")
        return {"until": until}

    def edge_evidence(self, edge_id: str, body: dict) -> dict:
        """Recordings as a hash chain; acknowledged signed up to a sequence (decision 0014 point 10)."""
        from keyclerk.edge_store import EVIDENCE_BATCH
        if not isinstance(body, dict) or set(body) != {"entries"} or not isinstance(body["entries"], list):
            raise guard.InputRejected("evidence is {entries: [...]}")
        entries = body["entries"][:EVIDENCE_BATCH]
        for x in entries:
            if not isinstance(x, dict) or not EVIDENCE_FIELDS <= set(x) <= EVIDENCE_FIELDS | {"lease_id"}:
                raise guard.InputRejected("an entry is {seq, prev, sha256, size, session, at} and, from edge protocol "
                                          "1.4, the lease_id the session ran under")
            if "lease_id" in x:
                guard.ident(x["lease_id"], "lease_id")
        try:
            seq, head = self.edge_store.evidence_add(edge_id, entries)
        except ValueError as e:
            head = self.edge_store.state(edge_id).get("evidence_head") or "0" * 64
            if self.edge_store.state(edge_id).get("fork_reported") != head:   # once per head: a fork is an incident
                self.edge_store.incident(edge_id, {"kind": "evidence_fork", "detail": str(e)[:300]}, core=True)
                self.edge_store.update_state(edge_id, fork_reported=head)
            raise Refusal(str(e)) from None
        return self._evidence_ack(edge_id, seq, entries)

    def _evidence_ack(self, edge_id: str, upto: int, entries: list | None = None) -> dict:
        """The signer's acknowledgement (0.29 review S2): it continues the chain it holds with these entries or, when
        it holds less, with the desk's own lines from where it stands (an upgrade, a new or failed-over signer), in
        batches. The edge forgets only what this acknowledges."""
        from keyclerk import edge as E
        from keyclerk.edge_sealer import EVIDENCE_BATCH
        if entries:
            try:
                return self._seal("evidence", edge_id, entries=entries)
            except Refusal:
                pass                                       # the signer holds less: catch it up below
        ack = self._seal("evidence", edge_id, entries=[])
        for _ in range(8):                                 # bounded per request; the next upload continues
            held = int(E.opened(ack)["up_to_seq"])
            if held >= upto:
                break
            ack = self._seal("evidence", edge_id,
                             entries=self.edge_store.evidence_lines(edge_id, held + 1, min(upto, held + EVIDENCE_BATCH)))
        return ack

    def carried_statement(self, who: dict, lease_id: str) -> dict:
        """What a person's fresh sign-in signs to carry one visit lease (0.29 review S1): the nonce for it."""
        from keyclerk.approvals import carried_statement
        doc, now = self.store.load(), self.clock()
        a = who.get("anchor")
        v = next((x for x in doc.get("edge_visit_leases", []) if x["lease_id"] == guard.ident(lease_id, "lease")), None)
        if v is None or not a or not D.same(doc, a, v["person"]) or D._revs(doc, v["lease_id"], now):
            raise LookupError("no visit lease of yours by that id")
        return {"lease_id": v["lease_id"], "by": v["person"],
                "nonce": carried_statement(doc["realm"], v["edge"], v["lease_id"], v["person"])}

    def carried_lease(self, who: dict, lease_id: str, proof: str | None = None) -> dict:
        """A visit lease the person carries to the edge: sealed for that edge, at most carried_max_hours
        and inside the visit lease's window, with a per-person serial (a newer one replaces an older one). Where
        approval proofs are required, the person's own fresh sign-in signs it (carried_statement), checked by the
        signer (0.29 review S1)."""
        import time as _time
        a = who.get("anchor")
        if not isinstance(who.get("auth_time"), (int, float)) or _time.time() - who["auth_time"] > self.RELAY_FRESH_SECONDS:
            raise PermissionError("sign in again first: a carried lease is issued within 10 minutes of a fresh sign-in")
        if self.proofs_required() and not proof:
            raise Refusal("a carried lease is your own signature: sign in again for it (POST "
                          "/me/visit-leases/{lease_id}/carry-sign-in starts the sign-in that signs it)")
        doc, now = self.store.load(), self.clock()
        v = next((x for x in doc.get("edge_visit_leases", []) if x["lease_id"] == guard.ident(lease_id, "lease")), None)
        if v is None or not a or not D.same(doc, a, v["person"]) or D._revs(doc, v["lease_id"], now):
            raise LookupError("no visit lease of yours by that id")
        if D._ts(v["until"]) <= now:
            raise Refusal("that visit lease has ended")
        self._edge(doc, v["edge"], now)                      # an ended edge carries nothing
        with self.edge_store.lock:
            st = self.edge_store.state(v["edge"])
            carried = dict(st.get("carried") or {})
            carried[v["person"]] = int(carried.get(v["person"], 0)) + 1
            self.edge_store.update_state(v["edge"], carried=carried)
        self.edge_store.incident(v["edge"], {"kind": "carried_lease", "detail": f"{v['lease_id']} carried by {a}"}, core=True)
        return self._seal("carried", v["edge"], lease_id=v["lease_id"], carried_serial=carried[v["person"]],
                          **({"proof": proof} if proof else {}))

    def _unlock_request(self, who: dict, edge_id: str, body: dict) -> dict:
        """One phoned unlock, checked: the desk's own refusals, said clearly; the signer checks again (0021)."""
        from keyclerk import edge as E
        from keyclerk import policy_wasm
        doc, now = self.store.load(), self.clock()
        e = self._edge(doc, guard.ident(edge_id, "edge"), now)
        a = who.get("anchor")
        base = {"person", "target", "key_fingerprint", "nonce", "minutes"}
        if not isinstance(body, dict) or not base <= set(body) <= base | {"node", "reason"}:
            raise guard.InputRejected("send {person, target, key_fingerprint, nonce, minutes, node?, reason?}")
        person = self._anchor(body["person"], "person")
        if not a or not any(D.same(doc, a, x) for x in e.get("unlock_approvers", [])):
            raise PermissionError("only an unlock approver of this edge reads an unlock code")
        if D.same(doc, a, person):
            raise Refusal("an unlock approver never unlocks themselves: a second person reads the code")
        nodes = {E.key_id(e["enrolment_key"]): e.get("unlock_key")}          # kc-unlock-v2 binds the node
        if e.get("node2"):
            nodes[E.key_id(e["node2"]["enrolment_key"])] = e["node2"].get("unlock_key")
        node_id = body.get("node")
        if node_id is None:
            if len(nodes) > 1:
                raise Refusal("this edge has two nodes: name the node (its id, which the node shows) the code is for")
            node_id = next(iter(nodes))
        elif not isinstance(node_id, str) or node_id not in nodes:
            raise Refusal(f"{str(node_id)[:20]} is not a node of {edge_id}")
        if not nodes[node_id]:
            raise Refusal("this node has no unlock key: enrol one first")
        target = guard.ident(body["target"], "target")
        if target not in {t["target"] for t in e["targets"]}:
            raise Refusal(f"{target} is not a target of {edge_id}")
        settings = policy_wasm.edge("settings", {})
        minutes = body["minutes"]
        if not isinstance(minutes, int) or isinstance(minutes, bool) or not 1 <= minutes <= int(settings["unlock_max_minutes"]):
            raise Refusal(f"minutes: 1 to {settings['unlock_max_minutes']} (edge.rego)")
        fp, nonce = guard.text(body["key_fingerprint"], "key_fingerprint", 120), guard.text(body["nonce"], "nonce", 64)
        if any(x.get("kind") == "phoned_unlock" and x.get("nonce") == nonce        # 0.30 review A8: one code per nonce
               for x in self.edge_store.incidents(edge_id, limit=self.edge_store.INCIDENTS_KEPT)):
            raise Refusal(f"a code was read for nonce {nonce} on {edge_id} already: the node shows a new nonce for a new code")
        from keyclerk import edge_records
        errs = edge_records.unlock_binding_errors(doc, e, person, target, fp, now, settings["horizons"])
        if errs:                                         # the binding (0.29.1): only the person's own key, for what they may use
            raise Refusal(errs[0])
        ceiling, _ = self._current_ceiling(doc, e, edge_id, now)
        errs = edge_records.unlock_ceiling_errors(doc, e, ceiling, person, target, minutes,
                                                  self.edge_store.state(edge_id).get("attested"), now, settings["horizons"])
        if errs:                                         # edge protocol 1.7: the officer's ceiling allows it, or nothing
            raise Refusal(errs[0])
        reason = guard.text(body["reason"], "reason", 300) if body.get("reason") else None
        return {"doc": doc, "now": now, "e": e, "a": a, "person": person, "node": node_id, "target": target,
                "minutes": minutes, "fp": fp, "nonce": nonce, "settings": settings, "reason": reason}

    def unlock_statement(self, who: dict, edge_id: str, body: dict) -> dict:
        """What an unlock approver signs with a fresh sign-in (0021, step 4b): the nonce for exactly this code."""
        from keyclerk.approvals import unlock_statement
        r = self._unlock_request(who, edge_id, body)
        return {"edge": edge_id, "by": r["a"], "nonce": unlock_statement(
            r["doc"]["realm"], edge_id, r["node"], r["a"], r["person"], r["target"], r["fp"], r["nonce"], r["minutes"])}

    def phoned_unlock(self, who: dict, edge_id: str, body: dict, proof: str | None = None) -> dict:
        """A code a second person reads to someone on site: only an unlock approver of that edge, never
        the person; within edge.rego's limits; bound to edge, person, key fingerprint, target, nonce and minutes.
        Where approval proofs are required, the approver's fresh sign-in signs this one unlock (unlock_statement)."""
        if not self.proofs_required():
            raise Refusal("phoned unlock needs approval proofs (approvals.proofs: required, decision 0006): the "
                          "approver's own fresh sign-in signs each code (0.29 review S3)")
        r = self._unlock_request(who, edge_id, body)       # who may unlock, before anyone is asked to sign in
        if not proof:
            raise Refusal("an unlock is the approver's own signature: sign in again for it (POST "
                          "/edges/{edge_id}/unlock-sign-in starts the sign-in that signs it)")
        doc, now, a, person, node_id = r["doc"], r["now"], r["a"], r["person"], r["node"]
        target, minutes, fp, nonce, settings = r["target"], r["minutes"], r["fp"], r["nonce"], r["settings"]
        with self.edge_store.lock:
            st = self.edge_store.state(edge_id)
            recent = [x for x in st.get("unlocks", []) if x > _iso(now - timedelta(hours=1))]
            if len(recent) >= int(settings["unlock_per_hour"]):
                raise Refusal(f"at most {settings['unlock_per_hour']} unlocks an hour for this edge (edge.rego)")
        from keyclerk.signer import SignerRefused
        try:                                             # computed in the signer, after its own records allow it (0021)
            got = self._edge_signer().unlock({"edge_id": edge_id, "fields": {
                "approver": a, "person": person, "target": target, "key_fingerprint": fp, "nonce": nonce,
                "minutes": minutes, "node": node_id, **({"proof": proof} if proof else {}),
                **({"reason": r["reason"]} if r["reason"] else {})}})
        except SignerRefused as x:
            raise Refusal(f"the checking signer refused the unlock: {x}") from None
        if "refused" in got and len(got) == 1:
            raise Refusal(f"the checking signer refused the unlock: {got['refused']}")
        code = got["code"]
        with self.edge_store.lock:                       # counted once computed: a refused request uses up nothing
            st = self.edge_store.state(edge_id)
            recent = [x for x in st.get("unlocks", []) if x > _iso(now - timedelta(hours=1))]
            self.edge_store.update_state(edge_id, unlocks=recent + [_iso(now)])
        self.edge_store.incident(edge_id, {"kind": "phoned_unlock", "detail": f"{a} read an unlock for {person} on {target}, "
                                           f"{minutes} min, key {fp}, nonce {nonce}"
                                           + (f", reason: {r['reason']}" if r["reason"] else ""),
                                           "nonce": nonce, "fingerprint": fp, "node": node_id, "person": person,
                                           "target": target, "minutes": minutes, "approver": a},
                                     core=True)          # 0030 (b), 1.7: matched to the edge's grant and its receipt
        self.store.note({"change_id": "C-" + secrets.token_hex(6), "action": "phoned_unlock", "actor": a,
                            "summary": f"unlock for {self._name(doc, person) or person} on {edge_id}/{target}", "records": {},
                            "outcome": "applied", "reasons": []})
        return {"code": code, "minutes": minutes, "expires": _iso(now + timedelta(minutes=minutes)), "node": node_id}

    def close_incident(self, who: dict, edge_id: str, incident_id: str, body: dict | None) -> dict:
        doc, now = self.store.load(), self.clock()
        e = self._edge(doc, guard.ident(edge_id, "edge"), now)
        a = who.get("anchor")
        officer = (doc.get("root") or {}).get("officer")
        if not a or not (D.same(doc, a, e["officer"]) or D.same(doc, a, officer)):
            raise PermissionError("the edge's officer or the security officer closes its incidents")
        note = guard.text((body or {}).get("note", ""), "note", 300)
        hit = self.edge_store.close_incident(edge_id, guard.ident(incident_id, "incident"), a, note)
        if hit is None:
            raise LookupError("no such incident")
        return {"incident_id": hit["incident_id"], "closed": hit["closed"]}

    def edge_silence(self) -> list[str]:
        """Edges that stopped pulling for longer than pull_max_hours raise edge_silent once."""
        from keyclerk import policy_wasm
        doc, now = self.store.load(), self.clock()
        limit = timedelta(hours=int(policy_wasm.edge("settings", {})["pull_max_hours"]))
        out = []
        for e in doc.get("edges", []):
            if D._revs(doc, e["edge_id"], now):
                continue
            st = self.edge_store.state(e["edge_id"])
            last = st.get("last_served") or st.get("last_pull")      # a refused pull is not a bundle (#53)
            if last and now - D._ts(last) > limit and not st.get("silent"):
                self.edge_store.incident(e["edge_id"], {"kind": "edge_silent", "detail": f"no bundle pulled since {last}"}, core=True)
                self.edge_store.update_state(e["edge_id"], silent=True)
                out.append(e["edge_id"])
            roll = self._rolling(e["edge_id"], st)
            if roll and roll["overdue"] and not st.get("renewal_overdue"):
                self.edge_store.incident(e["edge_id"], {"kind": "renewal_overdue", "detail": (
                    f"no bundle served since {roll['last_served']}, longer than a step ({roll['step_hours']} h) of its "
                    f"rolling ceiling: its leases end by {roll['ends_by']} unless it gets one")}, core=True)
                self.edge_store.update_state(e["edge_id"], renewal_overdue=True)
                out.append(e["edge_id"])
        return out

    def _rolling(self, edge_id: str, st: dict) -> dict | None:
        """A rolling edge's renewal state (edge protocol 1.8, #53): the window, the step, the next tick, the
        last bundle served, whether a step has passed without one, and when its leases end without one."""
        from keyclerk import edge as E
        c, _ = self.edge_store.ceiling(edge_id)
        if not (c and c.get("rolling") and c.get("max_lease_hours")):
            return None
        hours, now = int(c["max_lease_hours"]), self.clock()
        step = timedelta(seconds=max(1, hours * 3600 // 2))
        frm, _ = E.roll_window(hours, now)
        served = st.get("last_served")
        out = {"window_hours": hours, "step_hours": round(step.total_seconds() / 3600, 2),
               "next_tick": _iso(frm + step + timedelta(seconds=E.SKEW)), "last_served": served,
               "overdue": False, "ends_by": None}
        if served:
            at = D._ts(served)
            out["ends_by"] = _iso(E.roll_window(hours, at)[1])
            out["overdue"] = now - at > step
        return out

    def edge_escrow_status(self, edge_id: str, item_id: str) -> dict:
        """Whether both custodians have opened their halves: only then may the edge forget the value (0014b)."""
        item = self.edge_store.escrow_get(edge_id, guard.ident(item_id, "item"))
        if item is None:
            raise LookupError("no escrow by that id from this edge")
        return self._seal("escrow_status", edge_id, item_id=item["item_id"])   # S2: counted by the signer

    EMAIL_PER_LEASE = (6, 60)                     # answers per lease in seconds: a gateway sets a credential, it does not poll

    def _current_ceiling(self, doc: dict, e: dict, edge_id: str, now) -> tuple[dict | None, dict | None]:
        """The stored ceiling, only while it is signed by the edge's officer key as it stands now: after a rotation to
        another officer or key, the old officer's ceiling governs nothing (no ceiling, so no leases) until the new
        officer signs one; the first cut that finds this records an incident."""
        from keyclerk import edge as E
        from keyclerk import edge_records
        ceiling, sealed = self.edge_store.ceiling(edge_id)
        if sealed is None:
            return None, None
        errs, _ = E.check_ceiling(edge_id, edge_records.current(doc, e, now)["officer_key"], sealed)
        if not errs:
            return ceiling, sealed
        if not self.edge_store.state(edge_id).get("ceiling_stale"):
            self.edge_store.incident(edge_id, {"kind": "ceiling_not_current_officer", "detail": errs[0][:900]})
            self.edge_store.update_state(edge_id, ceiling_stale=True)
        return None, None

    def edge_time(self, edge_id: str, request: tuple | None) -> dict:
        """The desk's time for one signed request of this edge (edge protocol 1.5, section 1): after a reboot an edge
        re-anchors its trusted time on this answer, never on its own clock, so a bundle held back and delivered with
        the clock set back cannot keep a lease alive (decision 0032, second adversarial review M1)."""
        nonce = (request or (None, None))[1]
        if not nonce:
            raise Refusal("the time answers an edge's signed request only")
        self._node_seen(edge_id, None)
        return self._seal("time", edge_id, nonce=nonce)

    def edge_email(self, edge_id: str, lease_id: str, request: tuple | None) -> dict:
        """The verified address of a lease's person (decision 0028 point 5, edge protocol 1.3): for a lease in the last
        bundle this edge was served and live now, on an edge whose officer is not frozen; sealed with the bundle key for
        this request's nonce, never cached. The address is not in bundles: an edge fetches it when it sets a gateway
        credential and keeps it nowhere."""
        from keyclerk import edge as E
        lease_id = guard.ident(lease_id, "lease")
        nonce = (request or (None, None))[1]
        if not nonce:
            raise Refusal("the address answers an edge's signed request only")
        state = self.edge_store.state(edge_id)
        if state.get("officer_frozen"):
            raise Refusal("this edge's officer is not independent of the core: it gets no leases, and no addresses")
        last = state.get("last_bundle")
        served = {x.get("lease_id") for x in (E.opened(last).get("leases") or [])} if last else set()
        doc, now = self.store.load(), self.clock()
        e = self._edge(doc, edge_id, now)
        from keyclerk import policy_wasm
        horizons = policy_wasm.edge("settings", {})["horizons"]
        live = next((x for x in self._edge_leases(doc, e, now, horizons) if x["lease_id"] == lease_id), None)
        if live is None or lease_id not in served:
            raise LookupError("no live lease by that id on this edge")
        from keyclerk import edge_records
        if edge_records.officer_errors(doc, e, now):          # decided now, not by what the last cut found
            raise Refusal("this edge's officer is not independent of the core: it gets no leases, and no addresses")
        ceiling, _ = self._current_ceiling(doc, e, edge_id, now)
        hours = E.ceiling_hours(now, D._ts(live["until"]))
        if not ceiling or not policy_wasm.ceiling({"ceiling": ceiling, "entry": {
                "kind": "lease", "person": live["person"], "roles": live["roles"], "targets": [live["target"]],
                "class": live["class"], "hours": hours}})["allow"]:
            raise LookupError("no live lease by that id on this edge")    # outside the officer's ceiling as it stands
        with self._email_lock:                               # check and count as one step: concurrent asks never overrun
            times = self._email_asks.setdefault(lease_id, deque())
            while times and times[0] < time.monotonic() - self.EMAIL_PER_LEASE[1]:
                times.popleft()
            if len(times) >= self.EMAIL_PER_LEASE[0]:
                raise Throttled("too many address requests for this lease: try again in a minute")
            times.append(time.monotonic())
        return self._seal("email", edge_id, lease_id=lease_id, nonce=nonce)

    def edge_evidence_head(self, edge_id: str) -> dict:
        return self._evidence_ack(edge_id, self.edge_store.evidence_head(edge_id)[0])

    def edges(self, who: dict) -> list[dict]:
        """Edges with their state, for a viewer, the root, the security officer, or an edge's own officer."""
        from keyclerk import edge as E
        from keyclerk import edge_records
        doc, now = self.store.load(), self.clock()
        a = who.get("anchor")
        sc = self._scope(doc, who, now)
        officer = (doc.get("root") or {}).get("officer")
        out = []
        for e in doc.get("edges", []):
            if not (sc["all"] or (a and (D.same(doc, a, e["officer"]) or D.same(doc, a, officer)))):
                continue
            st = self.edge_store.state(e["edge_id"])
            c, _ = self.edge_store.ceiling(e["edge_id"])
            out.append({"edge_id": e["edge_id"], "name": e.get("name"), "officer": e["officer"], "officer_name": self._name(doc, e["officer"]),
                        "profile": e["profile"], "attested": ((st.get("report") or {}).get("attestation") or {}).get("profile"),
                        "ended": bool(D._revs(doc, e["edge_id"], now)), "targets": [t["target"] for t in e["targets"]],
                        "serial": int(st.get("serial", 0)), "last_pull": st.get("last_pull"), "last_report": st.get("last_report"),
                        "ceiling_serial": (c or {}).get("serial"), "evidence_seq": int(st.get("evidence_seq", 0)),
                        "enrolment_key_id": E.key_id(edge_records.current(doc, e, now)["enrolment_key"]),
                        "nodes": [{"node": E.key_id(k), **{f: (st.get("nodes") or {}).get(E.key_id(k), {}).get(f)
                                                            for f in ("last_pull", "last_report", "activation")}}
                                  for k in edge_records.node_keys(edge_records.current(doc, e, now))],
                        # a deployment's walk (#18 item 3): is a site key on record, and which node is active, and how
                        "site_key_id": (E.key_id(edge_records.current(doc, e, now)["site_key"])
                                        if edge_records.current(doc, e, now).get("site_key") else None),
                        "active_node": st.get("active_node"),
                        "incidents": self.edge_store.incidents(e["edge_id"])[-20:], "dropped": st.get("last_dropped", [])[:20],
                        "dropped_at": st.get("last_dropped_at"),    # the bundle the list is from: it changes at a pull
                        "silent": bool(st.get("silent")), "unlock": bool(e.get("unlock_key")),
                        "rolling": self._rolling(e["edge_id"], st),    # #53: window, next tick, last served
                        "ended_nodes": sorted(self._ended_nodes(e["edge_id"])),          # 0041 point 3
                        "needs_new_ceiling": self._binding_drift(doc, c, now),          # 0041 point 5
                        "unlock_approver": bool(a and any(D.same(doc, a, x) for x in e.get("unlock_approvers", []))),
                        "may_close": bool(a and (D.same(doc, a, e["officer"]) or D.same(doc, a, officer))),
                        "visit_leases": [{"lease_id": v["lease_id"], "person": v["person"], "person_name": self._name(doc, v["person"]),
                                          "targets": v["targets"], "until": _iso(D._ts(v["until"]))}
                                         for v in doc.get("edge_visit_leases", []) if v["edge"] == e["edge_id"]
                                         and not D._revs(doc, v["lease_id"], now) and D._ts(v["until"]) > now]})
        return out

    def _binding_drift(self, doc: dict, ceiling: dict | None, now) -> list[dict]:
        """Bound people whose sign-in differs from the officer's binding (0041 point 5): the facts the officer would
        sign. The officer checks the fingerprint with the person, out of band; this page is not that check."""
        from keyclerk import edge as E
        out, names = [], None
        keys = [k for k in doc.get("person_keys", []) if not D._revs(doc, k["key_id"], now)]
        for anchor, b in sorted(((ceiling or {}).get("bindings") or {}).items()):
            if names is None:
                names = self._usernames()
            k = next((k for k in keys if D.same(doc, k["anchor"], anchor)), None)
            fp = E.person_key_fingerprint(k["public_key"], k.get("ssh_key")) if k else None
            user = names.get(anchor)
            if ("username" in b and b["username"] != user) or ("keys" in b and fp not in b["keys"]):
                out.append({"person": anchor, "person_name": self._name(doc, anchor), "bound": b,
                            "now": {"username": user, "key": fp}})
        return out

    def relay_list(self, who: dict) -> list[dict]:
        a = who.get("anchor")
        doc = self.store.load()
        return [{"relay_id": x["relay_id"], "edge": x["edge"], "key_id": x["key_id"], "purpose": x["purpose"],
                 "created": x["created"], "expires": x.get("expires"), "taken": x.get("taken")}
                for x in self.edge_store.relay_items() if a and D.same(doc, a, x["anchor"])]

    RELAY_FRESH_SECONDS = 600

    def relay_take(self, who: dict, rid: str) -> dict:
        """The ciphertext, once, to its person, within 10 minutes of a fresh sign-in (decision 0014 point 8)."""
        import time as _time
        a = who.get("anchor")
        if not a:
            raise PermissionError("sign in as yourself to receive what is relayed to you")
        if not isinstance(who.get("auth_time"), (int, float)) or _time.time() - who["auth_time"] > self.RELAY_FRESH_SECONDS:
            raise PermissionError("sign in again first (a fresh sign-in at the broker): a relayed secret is handed over within "
                                  "10 minutes of it")
        doc = self.store.load()
        items = {x["relay_id"]: x for x in self.edge_store.relay_items()}
        x = items.get(guard.ident(rid, "relay"))
        if x is None or not D.same(doc, a, x["anchor"]):
            raise LookupError("nothing by that id waits for you")
        try:
            self._person_key(doc, x["key_id"], self.clock())
        except Refusal:
            raise LookupError("the key it was sent to was ended: it can no longer be opened") from None
        item = self.edge_store.relay_take(x["relay_id"])
        if item is None:
            raise LookupError("already handed over")
        self.store.note({"change_id": "C-" + secrets.token_hex(6), "action": "relay_taken", "actor": a,
                            "summary": f"{item['purpose']} handed over", "records": {}, "outcome": "applied", "reasons": []})
        return {"relay_id": item["relay_id"], "key_id": item["key_id"], "purpose": item["purpose"], "envelope": item["envelope"]}

    def _relay_mine(self, who: dict, rid: str) -> tuple[dict, str, dict]:
        a = who.get("anchor")
        doc = self.store.load()
        x = next((i for i in self.edge_store.relay_items() if i["relay_id"] == guard.ident(rid, "relay")), None)
        if x is None or not a or not D.same(doc, a, x["anchor"]) or not x.get("taken"):
            raise LookupError("nothing by that id waits for your confirmation")
        return x, a, doc

    def relay_confirm_statement(self, who: dict, rid: str) -> dict:
        """What a custodian's fresh sign-in signs to confirm an escrow half (0.29 review S2): the item's digest."""
        from keyclerk.approvals import escrow_statement
        x, a, doc = self._relay_mine(who, rid)
        if not str(x.get("purpose", "")).startswith("escrow:"):
            raise Refusal("only an escrow half is confirmed with a fresh sign-in; a lease credential is confirmed as it "
                          "is opened")
        if not self.proofs_required():
            raise Refusal("an escrow half is confirmed by the custodian's own fresh sign-in, which needs approval proofs "
                          "(approvals.proofs: required); until then the edge keeps the value")
        item = self.edge_store.escrow_get(x["edge"], x["purpose"].split(":", 2)[2]) or {}
        return {"relay_id": x["relay_id"], "by": a, "nonce": escrow_statement(doc["realm"], x["edge"],
                                                                             item.get("item_id", ""),
                                                                             item.get("sha256", ""), a)}

    def relay_confirm(self, who: dict, rid: str, proof: str | None = None) -> dict:
        """The browser opened it: a credential is deleted. An escrow half counts towards the edge forgetting its value
        only with the custodian's own fresh sign-in (proof), counted by the signer (0.29 review S2); without one it
        leaves the custodian's inbox and the edge keeps the value."""
        x, a, _ = self._relay_mine(who, rid)
        counted = None
        if str(x.get("purpose", "")).startswith("escrow:") and proof:
            item_id = x["purpose"].split(":", 2)[2]
            counted = self._seal("escrow_confirm", x["edge"], item_id=item_id, custodian=a, proof=proof)
        self.edge_store.relay_confirm(x["relay_id"])
        return {"relay_id": x["relay_id"], "confirmed": True,
                **({"custodians_confirmed": counted["custodians_confirmed"]} if counted else {})}

    def my_visit_leases(self, who: dict) -> list[dict]:
        doc, now = self.store.load(), self.clock()
        a = who.get("anchor")
        return [{"lease_id": v["lease_id"], "edge": v["edge"], "targets": v["targets"], "from": _iso(D._ts(v["from"])),
                 "until": _iso(D._ts(v["until"]))} for v in doc.get("edge_visit_leases", [])
                if a and D.same(doc, a, v["person"]) and not D._revs(doc, v["lease_id"], now) and D._ts(v["until"]) > now]

    def my_keys(self, who: dict) -> list[dict]:
        doc, now = self.store.load(), self.clock()
        a = who.get("anchor")
        return [{"key_id": k["key_id"], "public_key": k["public_key"], "ssh_key": k.get("ssh_key"), "at": _iso(D._ts(k["at"])),
                 "credential_id": k.get("credential_id"),
                 "active": not D._revs(doc, k["key_id"], now)} for k in doc.get("person_keys", []) if a and D.same(doc, a, k["anchor"])]

    @staticmethod
    def _edge_statement(body: dict) -> dict:
        """The multi-signed statement as sent (amendment 0014d): its signatures are checked over its bytes by the
        engine's checks, against what the record holds."""
        st = body.get("statement")
        if not isinstance(st, dict) or set(st) != {"bytes", "signatures"} or not isinstance(st["bytes"], str) \
                or len(st["bytes"]) > 16384 or not isinstance(st["signatures"], list) or not 2 <= len(st["signatures"]) <= 3:
            raise Refusal("statement: the kc-edge-officer-v2 statement, signed by the officer and by the edge "
                          "(python -m keyclerk.edge_cli statement, then cosign with each key)")
        return {"bytes": st["bytes"], "signatures": [{k: str(s.get(k, ""))[:200] for k in ("key", "key_id", "signature")}
                                                     if isinstance(s, dict) else {} for s in st["signatures"]]}

    def _end_note(self, rid: str, now: datetime, text: str | None, code: str) -> dict:
        """An end's why, kept as a note outside the log (decision 0038 H2), keyed by the record and the moment: one
        record can be ended more than once (retired, then revoked)."""
        from keyclerk import notes
        return notes.make(self.store, end_note_key(rid, now), text, code)

    def _node2_and_site_key(self, body: dict, rec: dict) -> None:
        """#18: a high-availability edge's second node, {enrolment_key, unlock_key?, tpm?} (decision 0031), and the
        site key (decision 0027), sent with an enrolment or a rotation. Their checks are the records' own
        (edge_records: the officer's statement states both nodes; the site key is a key of its own)."""
        n2 = body.get("node2")
        if n2 is not None:
            if not isinstance(n2, dict) or not {"enrolment_key"} <= set(n2) <= {"enrolment_key", "unlock_key", "tpm"}:
                raise Refusal("node2: {enrolment_key, unlock_key?, tpm?}, the second node of a high-availability edge")
            out = {"enrolment_key": str(n2["enrolment_key"]).lower()}
            if n2.get("unlock_key"):
                out["unlock_key"] = self._unlock_key(n2["unlock_key"])
            if n2.get("tpm") is not None:
                t = n2["tpm"]
                if not isinstance(t, dict) or not {"ek_public", "ek_sha256", "ak_public", "pcr_baseline"} <= set(t) \
                        <= {"ek_public", "ek_sha256", "ak_public", "pcr_baseline", "ek_cert"}:
                    raise Refusal("node2.tpm: {ek_public, ek_sha256, ak_public, pcr_baseline, ek_cert?}")
                out["tpm"] = {k: (str(v).lower() if k == "ek_sha256" else
                                  {str(p): str(x).lower() for p, x in v.items()} if k == "pcr_baseline" and isinstance(v, dict)
                                  else str(v)) for k, v in t.items()}
            rec["node2"] = out
        if body.get("site_key") is not None:
            sk = str(body["site_key"]).lower()
            if not re.fullmatch(r"[0-9a-f]{64}", sk):
                raise Refusal("site_key: the site key's Ed25519 public key, 64 hex characters (decision 0027)")
            rec["site_key"] = sk
            pin = body.get("site_pin")                   # 0.30 review B1: the site key and the officer cosign it
            if not isinstance(pin, dict) or set(pin) != {"bytes", "signatures"} or not isinstance(pin["bytes"], str)                     or len(pin["bytes"]) > 4096 or not isinstance(pin["signatures"], list) or len(pin["signatures"]) != 2:
                raise Refusal("site_pin: the kc-edge-site-pin-v1 statement the site key and the officer cosigned "
                              "(python -m keyclerk.edge_cli site-pin, then cosign with both keys)")
            rec["site_pin"] = {"bytes": pin["bytes"], "signatures": [{k: str(s.get(k, ""))[:200] for k in
                                                                      ("key", "key_id", "signature")}
                                                                     if isinstance(s, dict) else {} for s in pin["signatures"]]}

    @staticmethod
    def _unlock_key(v) -> str:
        from keyclerk import edge as E
        try:
            E.load_unlock_public(v)
        except ValueError as x:
            raise Refusal(f"unlock_key: {x}") from None
        return v

    def _build_edge(self, doc: dict, actor: str, body: dict, now: datetime) -> tuple[dict, str]:
        """The records an edge action adds; the engine's checks decide (the officer's or a second key makes them wait)."""
        action = body["action"]
        if action == "enrol_edge":
            eid = body.get("edge_id")
            if not isinstance(eid, str) or not GROUP_ID.fullmatch(eid):
                raise Refusal("an edge id is 2 to 63 lowercase letters, digits and hyphens")
            if any(e["edge_id"] == eid for e in doc.get("edges", [])):
                raise Refusal(f"edge {eid} is enrolled already")
            officer = self._anchor(body.get("officer"), "officer")
            if self._person(doc, officer) is None:
                raise Refusal("the officer is not in the records")
            targets = body.get("targets")
            if not isinstance(targets, list) or not targets or len(targets) > 200:
                raise Refusal("targets: a list of {target, role, entitlement}")
            clean = []
            for x in targets:
                if not isinstance(x, dict) or not {"target", "role", "entitlement"} <= set(x) <= {"target", "role", "entitlement", "max_session_hours"}:
                    raise Refusal("each target is {target, role, entitlement, max_session_hours?}")
                tgt = {"target": guard.ident(x["target"], "target"), "role": guard.ident(x["role"], "role"),
                       "entitlement": guard.ident(x["entitlement"], "entitlement")}
                if x.get("max_session_hours") is not None:
                    if not isinstance(x["max_session_hours"], int) or not 1 <= x["max_session_hours"] <= 24:
                        raise Refusal("max_session_hours: 1 to 24")
                    tgt["max_session_hours"] = x["max_session_hours"]
                clean.append(tgt)
            if body.get("profile") not in ("assured", "basic"):
                raise Refusal("profile: assured or basic (the edge proves it by attestation later)")
            rec = {"edge_id": eid, "enrolment_key": str(body.get("enrolment_key", "")).lower(),
                   "officer": officer, "officer_key": str(body.get("officer_key", "")).lower(), "profile": body["profile"],
                   "statement": self._edge_statement(body), "targets": clean, "by": actor, "approved_by": [], "at": now}
            if body.get("name"):
                rec["name"] = guard.text(body["name"], "name", 120)
            if body.get("unlock_key"):
                rec["unlock_key"] = self._unlock_key(body["unlock_key"])
            if body.get("unlock_approvers"):
                if not isinstance(body["unlock_approvers"], list) or len(body["unlock_approvers"]) > 20:
                    raise Refusal("unlock_approvers: up to twenty people")
                rec["unlock_approvers"] = [self._anchor(c, "approver") for c in body["unlock_approvers"]]
            if body.get("tpm") is not None:                # decision 0016: what the officer pinned on site
                t = body["tpm"]
                if not isinstance(t, dict) or not {"ek_public", "ek_sha256", "ak_public", "pcr_baseline"} <= set(t) \
                        <= {"ek_public", "ek_sha256", "ak_public", "pcr_baseline", "ek_cert"}:
                    raise Refusal("tpm: {ek_public, ek_sha256, ak_public, pcr_baseline, ek_cert?}")
                if body["profile"] != "assured":
                    raise Refusal("a TPM makes sense on an assured edge only")
                rec["tpm"] = {k: (str(v).lower() if k == "ek_sha256" else
                                  {str(p): str(x).lower() for p, x in v.items()} if k == "pcr_baseline" and isinstance(v, dict) else str(v))
                              for k, v in t.items()}
            if body.get("custodians"):
                if not isinstance(body["custodians"], list) or not 2 <= len(body["custodians"]) <= 10:
                    raise Refusal("custodians: two to ten people")
                rec["custodians"] = [self._anchor(c, "custodian") for c in body["custodians"]]
            self._node2_and_site_key(body, rec)          # #18: a spare node and the site key through a change
            if body.get("reason"):
                rec["reason"] = self._reason(body)
            return {"edges": [rec]}, f"enrol edge {eid} (officer {self._name(doc, officer)})"
        if action == "enrol_person_key":
            from keyclerk import relay
            try:
                relay.public_key(body.get("public_key"))
            except (ValueError, TypeError) as e:
                raise Refusal(f"public_key: {e}") from None
            if body.get("user_verification") is not True:
                raise Refusal("the authenticator must verify you (a PIN or a fingerprint): user_verification true")
            rec = {"key_id": self._next_id(doc, "person_keys", "K", "key_id", self._reserved()), "anchor": actor,
                   "public_key": body["public_key"], "user_verification": True, "by": actor, "approved_by": [], "at": now}
            for k, n in (("ssh_key", 900), ("credential_id", 400), ("attestation", 40)):
                if body.get(k):
                    rec[k] = guard.text(body[k], k, n).strip()
            return {"person_keys": [rec]}, f"register a hardware key for {self._name(doc, actor)}"
        if action == "grant_visit_lease":
            edge_id = guard.ident(body.get("edge"), "edge")
            person = self._anchor(body.get("person"), "person")
            targets = body.get("targets")
            if not isinstance(targets, list) or not targets or len(targets) > 20:
                raise Refusal("targets: one or more target names on that edge")
            hours = body.get("hours")
            if not isinstance(hours, int) or isinstance(hours, bool) or not 1 <= hours <= 24 * 30:
                raise Refusal("hours: a whole number of hours, 1 or more")
            start = guard.timestamp(body["from"]) if body.get("from") else now
            if start < now - timedelta(minutes=5):       # 0.29 review X4: a backdated start wins no tie-break
                raise Refusal("from: a visit lease starts now or later, never in the past")
            rec = {"lease_id": self._next_id(doc, "edge_visit_leases", "VL", "lease_id", self._reserved()), "edge": edge_id,
                   "person": person, "ssh_key": guard.text(body.get("ssh_key", ""), "ssh_key", 900).strip(),
                   "targets": [guard.ident(x, "target") for x in targets], "from": start, "until": start + timedelta(hours=hours),
                   "by": actor, "approved_by": []}
            if body.get("reason"):
                rec["reason"] = self._reason(body)
            return {"edge_visit_leases": [rec]}, f"a {hours}-hour visit lease on {edge_id} for {self._name(doc, person)}"
        if action == "rotate_edge":
            eid = guard.ident(body.get("edge_id"), "edge")
            self._edge(doc, eid, now)
            officer = self._anchor(body.get("officer"), "officer")
            rec = {"rotation_id": self._next_id(doc, "edge_rotations", "ER", "rotation_id", self._reserved()), "edge": eid,
                   "enrolment_key": str(body.get("enrolment_key", "")).lower(), "officer": officer,
                   "officer_key": str(body.get("officer_key", "")).lower(), "statement": self._edge_statement(body),
                   "by": actor, "approved_by": [], "at": now}
            if body.get("unlock_key"):
                rec["unlock_key"] = self._unlock_key(body["unlock_key"])
            self._node2_and_site_key(body, rec)          # #18: add or replace the spare, set or rotate the site key
            if body.get("reason"):
                rec["reason"] = self._reason(body)
            return {"edge_rotations": [rec]}, f"rotate the keys of edge {eid}"
        if action == "end_edge_node":                    # 0041 point 3: one node, before repair or when not trusted
            eid = guard.ident(body.get("edge_id"), "edge")
            self._edge(doc, eid, now)
            node = str(body.get("node_key", "")).lower()
            rec = {"end_id": self._next_id(doc, "edge_node_ends", "EN", "end_id", self._reserved()), "edge": eid,
                   "node_key": node, "by": actor, "approved_by": [], "at": now}
            if body.get("reason"):
                rec["reason"] = self._reason(body)
            return {"edge_node_ends": [rec]}, f"end node {node} of edge {eid}: it stops and wipes"
        # end_edge_record: an edge, a person key or a visit lease, ended for good
        rid = guard.ident(body.get("id"), "record")
        kinds = {r[k]: (kind, r) for kind, k in (("edges", "edge_id"), ("person_keys", "key_id"), ("edge_visit_leases", "lease_id"),
                                                 ("edge_exclusions", "exclusion_id"))
                 for r in doc.get(kind, [])}
        if rid not in kinds:
            if self._sees_all(doc, actor, now):
                raise Refusal(f"there is no edge, person key or visit lease {rid}")
            raise Refusal("the root, the security officer, or its owner ends it")      # missing = not yours
        kind, r = kinds[rid]
        root, officer = D.root_at(doc, now), (doc.get("root") or {}).get("officer")
        mine = kind == "person_keys" and D.same(doc, actor, r["anchor"]) or kind == "edge_visit_leases" and D.same(doc, actor, r["by"])
        if not (mine or D.same(doc, actor, root) or D.same(doc, actor, officer)):
            raise Refusal("the root, the security officer, or its owner ends it")
        rec = {"id": rid, "at": now, "by": actor, "mode": "retire",   # 0038 H2: the why is a note
                   **self._end_note(rid, now, self._reason(body), "ended")}
        return {"admin_revocations": [rec]}, f"end {rid}"

    def build(self, doc: dict, actor: str, body: dict, now: datetime) -> tuple[dict, str]:
        """The records an action adds, and a one-line summary of it."""
        action = body.get("action")
        if action not in ACTIONS:
            raise Refusal(f"unknown action; one of {', '.join(ACTIONS)}")
        if action in VISIT_ACTIONS:
            return self._build_visit(doc, actor, body, now)
        if action in EDGE_ACTIONS:
            return self._build_edge(doc, actor, body, now)
        if action in ("add_member", "include_group"):
            gid = guard.ident(body.get("group"), "group")
            power = "members" if action == "add_member" else "includes"
            under = self._under(doc, actor, gid, power, now)
            lim = self._limits(doc, under)
            if action == "add_member":
                member = {"anchor": self._anchor(body.get("anchor"), "anchor")}
                if self._person(doc, member["anchor"]) is None:
                    raise Refusal("that person is not in the records")
                what = f"add {self._name(doc, member['anchor'])} to {gid}"
            else:
                sub = guard.ident(body.get("include"), "included group")
                if sub not in D._groups(doc):
                    raise Refusal(f"there is no group {sub}")
                member = {"group": sub}
                what = f"include {sub} in {gid}"
            days = self._days(body, lim["max_membership_days"])
            if any(m["group"] == gid and m["member"] == member
                   and D.membership_status(doc, m, now) in ("active", "pending", "standby", "unreviewed")
                   for m in doc.get("memberships", [])):                      # W6: overdue is kept by review, not re-added
                raise Refusal(f"{what}: that membership already holds (one overdue for review is kept by its review, "
                              "review_membership, or ended)")
            if any(p["action"] == action and any(r["group"] == gid and r["member"] == member
                                                 for r in p["records"].get("memberships", []))
                   for p in self._live_pending(now).values()):
                raise Refusal(f"{what}: the same change already waits for approval")
            rec = {"membership_id": self._next_id(doc, "memberships", "M", "membership_id", self._reserved()), "group": gid,
                   "member": member, "by": actor, "under": under, "start": now, "end": now + timedelta(days=days)}
            return {"memberships": [rec]}, what
        if action == "end_membership":
            mid = guard.ident(body.get("membership_id"), "membership")
            m = next((x for x in doc.get("memberships", []) if x["membership_id"] == mid), None)
            power = {"anchor": "members", "group": "includes", "rule": "rules"}[D._kind(m)] if m else None
            if m is None or D.authority(doc, actor, m["group"], power, now) is None:
                if m is None and self._sees_all(doc, actor, now):
                    raise Refusal(f"there is no membership {mid}")
                raise Refusal(f"you may end no membership {mid}: none under a group you manage has that id")
            if D.membership_status(doc, m, now) not in ("active", "pending", "standby", "invalid", "unreviewed"):
                raise Refusal(f"{mid} has already ended")
            self._under(doc, actor, m["group"], power, now)
            rec = {"id": mid, "at": now, "by": actor, "mode": "retire",   # 0038 H2: the why is a note
                   **self._end_note(mid, now, self._reason(body), "ended")}
            return {"admin_revocations": [rec]}, f"end {mid} in {m['group']}"
        if action == "exclude_edges":               # 0.29: one person, one of these edges at a time
            root, officer = D.root_at(doc, now), (doc.get("root") or {}).get("officer")
            if not (D.same(doc, actor, root) or D.same(doc, actor, officer)):
                raise Refusal("the root or the security officer sets a cross-edge exclusion")
            want = body.get("edges")
            if not isinstance(want, list) or not 2 <= len(set(want)) == len(want) <= 20:
                raise Refusal("edges: two to twenty different edge ids")
            want = [guard.ident(x, "edge") for x in want]
            known = {e["edge_id"] for e in doc.get("edges", [])}
            if set(want) - known:
                raise Refusal(f"there is no edge {', '.join(sorted(set(want) - known))}")
            rec = {"exclusion_id": "EX-" + secrets.token_hex(6), "edges": want, "by": actor, "at": now,
                   "reason": self._reason(body)}
            return {"edge_exclusions": [rec]}, f"one person on one of {', '.join(want)} at a time"
        if action == "review_membership":           # 0.29, #42: keep; a revoke is end_membership
            mid = guard.ident(body.get("membership_id"), "membership")
            m = next((x for x in doc.get("memberships", []) if x["membership_id"] == mid), None)
            pol = doc.get("reviews")
            if not pol:
                raise Refusal("reviews are off in this realm: there is nothing to review (the records' reviews setting)")
            if m is None or D._kind(m) != "anchor":
                raise Refusal(f"there is no direct membership {mid} to review: a rule or an included group follows its "
                              "source")
            if D.membership_status(doc, m, now) not in ("active", "unreviewed"):
                raise Refusal(f"{mid} is not in force: there is nothing to keep")
            source = "parent" if any(D.same(doc, actor, a) for a in pol.get("parents") or []) else "owner"
            rec = {"decision_id": "RV-" + secrets.token_hex(6), "membership": mid, "decision": "keep", "by": actor,
                   "at": now, "source": source, "reason": self._reason(body)}
            if not D.keep_counts(doc, m, rec):
                raise Refusal(f"you may not review {mid}: its group's owner (members power over {m['group']}) or a "
                              "named parent principal reviews it, never the member")
            return {"review_decisions": [rec]}, f"keep {mid} in {m['group']} after review"
        if action == "create_group":
            parent = guard.ident(body.get("parent"), "parent group")
            under = self._under(doc, actor, parent, "subgroups", now)
            lim = self._limits(doc, under)
            gid = body.get("group_id")
            if not isinstance(gid, str) or not GROUP_ID.fullmatch(gid):
                raise Refusal("a group id is 2 to 63 lowercase letters, digits and hyphens")
            if gid in D._groups(doc):
                raise Refusal(f"{gid} exists already")
            risk = body.get("max_risk", "low")
            if risk not in D.RISK or D.RISK[risk] > D.RISK[lim["max_risk"]]:
                raise Refusal(f"the class must be one of low, elevated, privileged and not above {lim['max_risk']}")
            rec = {"group_id": gid, "parent": parent, "max_risk": risk, "carries": []}
            place = D._groups(doc)[parent].get("place")
            if place:
                rec["place"] = place
            if body.get("description"):
                rec["description"] = guard.text(body["description"], "description", 300)
            return {"groups": [rec]}, f"create {gid} under {parent}"
        if action == "delegate":
            gid = guard.ident(body.get("group"), "group")
            under = self._under(doc, actor, gid, "delegate", now)
            lim = self._limits(doc, under)
            delegate = self._anchor(body.get("delegate"), "delegate")
            if self._person(doc, delegate) is None:
                raise Refusal("that person is not in the records")
            powers = body.get("powers")
            if not isinstance(powers, list) or not powers or len(powers) > 5 or not set(powers) <= D.POWERS:
                raise Refusal(f"powers: a non-empty list from {', '.join(sorted(D.POWERS))}")
            risk = body.get("max_risk", "low")
            if risk not in D.RISK:
                raise Refusal("max_risk: low, elevated or privileged")
            mdays = self._days({"days": body.get("max_membership_days", lim["max_membership_days"])},
                               lim["max_membership_days"])
            depth_default = 0 if lim["depth_left"] is None else max(lim["depth_left"] - 1, 0)
            depth = body.get("depth_left", depth_default)
            if not isinstance(depth, int) or isinstance(depth, bool) or not 0 <= depth <= 5:
                raise Refusal("depth_left: 0 to 5")
            end = now + timedelta(days=self._days(body, 90, D.R["max_delegation_days"]))
            if lim["end"] is not None:
                end = min(end, guard.timestamp(lim["end"]) if not isinstance(lim["end"], datetime) else lim["end"])
            rec = {"delegation_id": self._next_id(doc, "delegations", "D", "delegation_id", self._reserved()), "delegate": delegate,
                   "group": gid, "powers": sorted(set(powers)), "max_risk": risk, "max_membership_days": mdays,
                   "depth_left": depth, "start": now, "end": end, "by": actor, "parent": under}
            if lim["place"]:
                rec["place"] = lim["place"]
            return {"delegations": [rec]}, f"delegate {', '.join(rec['powers'])} over {gid} to {self._name(doc, delegate)}"
        if action == "appoint_approver":
            if not D.same(doc, actor, D.root_at(doc, now)):
                raise Refusal("only the root trust owner appoints a named approver (with the security officer's key)")
            anchor = self._anchor(body.get("anchor"), "approver")
            if self._person(doc, anchor) is None:
                raise Refusal("that person is not in the records")
            rec = {"approver_id": self._next_id(doc, "approvers", "A", "approver_id", self._reserved()), "anchor": anchor,
                   "appointed_by": actor, "approved_by": [], "from": now,
                   "to": now + timedelta(days=self._days(body, 90, D.R.get("max_approver_days", 365))),
                   "reason": self._reason(body)}
            return {"approvers": [rec]}, f"appoint {self._name(doc, anchor)} as a named approver"
        if action == "end_approver":
            aid = guard.ident(body.get("approver_id"), "appointment")
            if not self._sees_all(doc, actor, now):
                raise Refusal("only the root trust owner or the security officer ends an appointment")
            a = next((x for x in doc.get("approvers", []) if x["approver_id"] == aid), None)
            if a is None:
                raise Refusal(f"there is no appointment {aid}")
            rec = {"id": aid, "at": now, "by": actor, "mode": "retire",   # 0038 H2: the why is a note
                   **self._end_note(aid, now, self._reason(body), "ended")}
            return {"admin_revocations": [rec]}, f"end {aid} ({self._name(doc, a['anchor'])} as a named approver)"
        if action in ("migrate_engagements", "confirm_engagement"):
            return self._build_migration(doc, actor, body, now)
        if action == "end_engagement":
            return self._build_end_engagement(doc, actor, body, now)
        if action == "accept_invitation":
            return self._build_acceptance(doc, actor, body, now)
        if action in ("renew_engagement", "name_sponsor_deputy", "end_sponsor_deputy"):        # decision 0043
            return self._build_renewal(doc, actor, body, now)
        if action in ("invite", "approve_invitation", "redeem_invitation", "confirm_redemption", "cancel_invitation"):
            return self._build_invitation(doc, actor, body, now)
        if action in SEAT_ACTIONS:
            return self._build_seat(doc, actor, body, now)
        # end_delegation
        did = guard.ident(body.get("delegation_id"), "delegation")
        d = D._delegations(doc).get(did)
        if d is None:
            if self._sees_all(doc, actor, now):
                raise Refusal(f"there is no delegation {did}")
            raise Refusal("only the root, someone above in its chain, or the deputy (to retire) may end a delegation")
        mode = body.get("mode", "retire")
        if mode not in ("retire", "revoke"):
            raise Refusal("mode: retire (orderly) or revoke (for cause)")
        above = {x["delegate"] for x in D.chain(doc, did)[1:]} | {d["by"]}
        is_root = D.same(doc, actor, D.root_at(doc, now))
        if not (is_root or any(D.same(doc, actor, a) for a in above) or (mode == "retire" and D.same(doc, actor, d["delegate"]))):
            raise Refusal("only the root, someone above in its chain, or the deputy (to retire) may end a delegation")
        rec = {"id": did, "at": now, "by": actor, "mode": mode,   # 0038 H2: the why is a note
                   **self._end_note(did, now, self._reason(body), ("revoked" if mode == "revoke" else "ended"))}
        if mode == "revoke":
            rec["from"] = now
        return {"admin_revocations": [rec]}, f"{mode} {did} ({self._name(doc, d['delegate'])} over {d['group']})"

    # --- seat pools (decision 0035 D3) ------------------------------------------------------------------------------

    def _pool(self, doc: dict, pid) -> dict:
        p = S.pools(doc).get(guard.ident(pid, "pool"))
        if p is None:
            raise Refusal("there is no such pool you work with")
        return p

    def _waiting_seats(self, pid: str, now: datetime, exclude: str | None = None) -> list[dict]:
        """Seats of this pool that wait for the sponsor's approval: they count against the size (N33)."""
        return [m for cid, c in self._live_pending(now).items() if cid != exclude
                for m in c["records"].get("memberships", []) if m.get("under") == S.PREFIX + pid]

    def _seat_refusal(self, doc: dict, p: dict, msg: str, *steps: str) -> Refusal:
        """A refusal to a pool's manager or deputy, with next steps in their words: what they can do, and the
        sponsor by name to ask (never the root or a rule id: 12m)."""
        ask = self._name(doc, p["by"])
        return Refusal(msg, [{"do": s.replace("{sponsor}", ask), **({"who": self._who(doc, [p["by"]])} if "{sponsor}" in s else {})}
                             for s in steps])

    MIGRATE_BATCH = 100                                   # engagements per migration change; the signer caps at 500

    def _build_migration(self, doc: dict, actor: str, body: dict, now: datetime) -> tuple[dict, str]:
        """Decision 0038 point 26: the root makes the migrated engagements in batches (each unconfirmed, so they give
        no power), then anyone allowed confirms them one at a time; engagements.confirm_errors judges who."""
        from keyclerk import engagements as G
        if body["action"] == "confirm_engagement":
            eid = guard.ident(body.get("engagement"), "engagement")
            if not any(e["engagement_id"] == eid for e in doc.get("engagements", [])):
                raise Refusal(f"there is no engagement {eid}")
            if G.confirmed(doc, eid):
                raise Refusal(f"{eid} is confirmed already")
            rec = {"confirm_id": self._next_id(doc, "engagement_confirmations", "EC", "confirm_id", self._reserved()),
                   "engagement": eid, "by": actor, "at": now}
            person = next(e["person"] for e in doc["engagements"] if e["engagement_id"] == eid)
            return {"engagement_confirmations": [rec]}, f"confirm {self._name(doc, person)}'s migrated engagement"
        if not D.same(doc, actor, D.root_at(doc, now)):
            raise Refusal("only the root trust owner runs the migration")
        plan = G.migration_plan(doc, actor, now)
        rows = plan["engagements"][:self.MIGRATE_BATCH]
        if not rows:
            raise Refusal("nothing to migrate: everyone with live access holds an engagement already"
                          + (f"; {len(plan['needs_person'])} lease holders need a person record first"
                             if plan["needs_person"] else ""))
        recs = [G.make(self.store, r["person"], r["details"]) for r in rows]
        left = len(plan["engagements"]) - len(rows)
        return {"engagements": recs}, (f"migrate {len(recs)} people to engagements, unconfirmed"
                                       + (f" ({left} more in later batches)" if left else ""))

    def _build_acceptance(self, doc: dict, actor: str, body: dict, now: datetime) -> tuple[dict, str]:
        """An invited person accepts their engagement (0038 slice 1b): once, before accept_by, with how they signed in
        on record; engagements.activation_errors judges it, here and at the signer."""
        from keyclerk import engagements as G
        eid = guard.ident(body.get("engagement"), "engagement")
        rec = next((e for e in doc.get("engagements", []) if e["engagement_id"] == eid), None)
        if rec is None or not D.same(doc, actor, rec["person"]):
            raise Refusal("you accept only an invitation of your own")      # the same answer: no existence oracle
        d = G.details(self.store, rec)
        if d is None or not d.get("accept_by"):
            raise Refusal(f"{eid} is not an invitation waiting to be accepted")
        if any(a["engagement"] == eid for a in doc.get("activations", [])):
            raise Refusal(f"{eid} is accepted already")
        signin = getattr(self, "_signin", None) or {}
        acc = {"activation_id": self._next_id(doc, "activations", "AC", "activation_id", self._reserved()),
               "engagement": eid, "anchor": actor, "at": now,
               "amr": [str(x)[:40] for x in (signin.get("amr") or []) if isinstance(x, str)][:10]}
        if signin.get("acr"):
            acc["acr"] = str(signin["acr"])[:200]
        return {"activations": [acc]}, "accept the invitation"

    def _build_end_engagement(self, doc: dict, actor: str, body: dict, now: datetime) -> tuple[dict, str]:
        """End an engagement early (review R16, decision 0038 point 6): its end moves to now, never later, and everything
        resting on it ends with it (the effective end, point 7). The root, the security officer, its sponsor, or its
        own person (leaving) may end it; the why is a note outside the log. Narrowing only: nothing is granted."""
        from keyclerk import engagements as G
        eid = guard.ident(body.get("engagement"), "engagement")
        rec = next((e for e in doc.get("engagements", []) if e["engagement_id"] == eid), None)
        old = G.details(self.store, rec) if rec else None
        may = rec is not None and (self._sees_all(doc, actor, now) or D.same(doc, actor, rec["person"])
                                   or (old is not None and old.get("sponsor") and D.same(doc, actor, old["sponsor"])))
        if not may:
            if self._sees_all(doc, actor, now):
                raise Refusal(f"there is no engagement {eid}")
            raise Refusal("only the root, the security officer, the engagement's sponsor or its own person ends it")
        if old is None:
            raise Refusal(f"{eid} has no details on record (erased): it counts as ended already")
        if old.get("end") and G._ts(old["end"]) <= now:
            raise Refusal(f"{eid} ended already ({old['end']})")
        reason = self._reason(body)
        try:
            _, dig = G.stage(self.store, old, {"end": now.strftime("%Y-%m-%dT%H:%M:%SZ")})
        except ValueError as e:
            raise Refusal(str(e)) from None
        self._end_note(eid, now, reason, "ended")
        return ({"engagements": [{**rec, "digest": dig}]},
                f"end {self._name(doc, rec['person'])}'s {old['kind']} engagement now")

    def migration(self, who: dict) -> dict:
        """The migration as it stands (point 26): what it would make, who needs a person record or an issuer first, and
        the migrated engagements still waiting for confirmation. For the root, the security officer and a viewer."""
        from keyclerk import engagements as G
        doc, now = self.store.load(), self.clock()
        self._may_read(doc, who)
        if not (self._viewer(who) or self._sees_all(doc, who.get("anchor"), now)):
            raise PermissionError("the migration is for the root trust owner, the security officer and a viewer")
        plan = G.migration_plan(doc, who.get("anchor") or "", now)
        names = {o["issuer"]: o["name"] for o in doc.get("connected_organisations", [])}
        org = lambda o: names.get(o, o)                    # noqa: E731 - a partner by its name, never its issuer URL
        waiting = []
        for e in doc.get("engagements", []):
            d = G.details(self.store, e)
            if d and d.get("migrated") and not G.confirmed(doc, e["engagement_id"]):
                waiting.append({"engagement": e["engagement_id"], "person": self._name(doc, e["person"]),
                                "kind": d["kind"], "organisation": org(d["organisation"]), "end": d.get("end")})
        to_make = [{"person": r["name"], "kind": r["details"]["kind"], "organisation": org(r["details"]["organisation"]),
                    "end": r["details"]["end"], "keeps": r["keeps"]} for r in plan["engagements"]]
        return {"to_make": to_make, "needs_person": plan["needs_person"], "refused": plan["refused"],
                "unconfirmed": waiting}

    def _build_seat(self, doc: dict, actor: str, body: dict, now: datetime) -> tuple[dict, str]:
        action = body["action"]
        if action == "create_pool":
            gid = guard.ident(body.get("group"), "group")
            under = self._under(doc, actor, gid, "members", now)
            lim = self._limits(doc, under)
            manager = self._anchor(body.get("manager"), "manager")
            org = body.get("organisation") or S.organisation_of(doc, manager)   # the desk's form names the manager only
            if not any(o["issuer"] == org and not o.get("refused") for o in doc.get("connected_organisations", [])):
                raise Refusal("organisation: the issuer of a connected organisation")
            if S.organisation_of(doc, manager) != org:
                raise Refusal("the manager is a person of that organisation known to the desk")
            size = body.get("size")
            if not isinstance(size, int) or isinstance(size, bool) or not 1 <= size <= S.MAX_SIZE:
                raise Refusal(f"size: 1 to {S.MAX_SIZE} seats")
            seat_days = self._days({"days": body.get("max_seat_days", lim["max_membership_days"])},
                                   lim["max_membership_days"])
            end = now + timedelta(days=self._days(body, 365, 730))
            if lim["end"] is not None:
                end = min(end, guard.timestamp(lim["end"]) if not isinstance(lim["end"], datetime) else lim["end"])
            rec = {"pool_id": self._next_id(doc, "seat_pools", "P", "pool_id", self._reserved()), "organisation": org,
                   "group": gid, "size": size, "manager": manager, "under": under, "by": actor, "start": now,
                   "end": end, "max_seat_days": seat_days}
            if body.get("title"):
                rec["title"] = guard.text(body["title"], "title", 80)
            for k in S.DEFAULTS:
                if k in body:
                    v = body[k]
                    if not isinstance(v, int) or isinstance(v, bool) or v < 0:
                        raise Refusal(f"{k}: a whole number")
                    rec[k] = v
            return {"seat_pools": [rec]}, f"give {self._name(doc, manager)} a pool of {size} seats in {gid}"
        if action in ("assign_seat", "name_deputy", "confirm_pool"):
            p = self._pool(doc, body.get("pool"))
            role = S.role(doc, p, actor, now)
            if role not in ("manager", "deputy") or (action == "name_deputy" and role != "manager"):
                raise Refusal("only the pool's manager names deputies" if action == "name_deputy" and role == "deputy"
                              else "there is no such pool you work with")
            if S.pool_status(doc, p, now) not in ("ok", "unconfirmed") or (
                    action != "confirm_pool" and S.pool_status(doc, p, now) != "ok"):
                if S.pool_status(doc, p, now) == "ended":
                    raise self._seat_refusal(doc, p, "this pool is closed", "Ask {sponsor} whether it continues")
                raise self._seat_refusal(doc, p, "your list was due: confirm the list first, then seats can be given "
                                         "again", "Confirm the list")
            if action == "confirm_pool":
                rec = {"confirm_id": self._next_id(doc, "pool_confirmations", "PC", "confirm_id", self._reserved()),
                       "pool": p["pool_id"], "by": actor, "at": now}
                return {"pool_confirmations": [rec]}, f"confirm the list of {p['pool_id']}"
            anchor = self._anchor(body.get("anchor"), "colleague")
            if S.organisation_of(doc, anchor) != p["organisation"]:
                raise self._seat_refusal(doc, p, "that person is not a colleague of your organisation known to the desk",
                                         "Ask {sponsor} to invite them first")
            if action == "name_deputy":
                if any(D.same(doc, anchor, d["anchor"]) for d in S.deputies(doc, p["pool_id"], now)):
                    raise Refusal(f"{self._name(doc, anchor)} is already your deputy")
                rec = {"deputy_id": self._next_id(doc, "pool_deputies", "PD", "deputy_id", self._reserved()),
                       "pool": p["pool_id"], "anchor": anchor, "by": actor, "start": now}
                return {"pool_deputies": [rec]}, f"name {self._name(doc, anchor)} deputy for {p['pool_id']}"
            if any(m["member"].get("anchor") and D.same(doc, m["member"]["anchor"], anchor) and S.live_at(doc, m, now)
                   for m in S.seats(doc, p["pool_id"])) or any(
                    D.same(doc, m["member"].get("anchor"), anchor) for m in self._waiting_seats(p["pool_id"], now)):
                raise Refusal(f"{self._name(doc, anchor)} already has a seat in this pool")
            a = S.availability(doc, p, now, waiting=len(self._waiting_seats(p["pool_id"], now)))
            if a["free"] <= 0:
                if a["cooling"] and a["used"] + a["waiting"] < p["size"]:
                    raise self._seat_refusal(doc, p, f"the freed seat can be given again from {_iso(a['cooling_until'])}",
                                             "Try again after that time", "If it is urgent, ask {sponsor} to lift the wait")
                raise self._seat_refusal(doc, p, f"all {p['size']} seats are taken", "End access for someone who left",
                                         "Ask {sponsor} for more seats")
            if a["given_30d"] >= a["give_cap_30d"]:
                raise self._seat_refusal(doc, p, f"you have given {a['given_30d']} seats in 30 days, this pool's cap",
                                         "Try again later in the month", "Ask {sponsor} if it cannot wait")
            days = self._days(body, p["max_seat_days"], p["max_seat_days"])
            end = min(now + timedelta(days=days), guard.timestamp(p["end"]) if not isinstance(p["end"], datetime)
                      else p["end"])
            rec = {"membership_id": self._next_id(doc, "memberships", "M", "membership_id", self._reserved()),
                   "group": p["group"], "member": {"anchor": anchor}, "by": actor, "under": S.PREFIX + p["pool_id"],
                   "start": now, "end": end}
            return {"memberships": [rec]}, f"give {self._name(doc, anchor)} a seat in {p['group']}"
        if action == "unassign_seat":                       # always allowed, a leaver report (12g)
            mid = guard.ident(body.get("membership_id"), "seat")
            m = next((x for x in doc.get("memberships", []) if x["membership_id"] == mid), None)
            p = S.of_under(doc, m["under"]) if m else None
            if p is None or S.role(doc, p, actor, now) is None:
                raise Refusal("there is no such seat in a pool you work with")
            if not S.live_at(doc, m, now):
                raise Refusal(f"{self._name(doc, m['member'].get('anchor'))}'s access has already ended")
            reason = self._reason(body) if body.get("reason") else "no longer needs this access (a leaver report)"
            rec = {"id": mid, "at": now, "by": actor, "mode": "retire",   # 0038 H2: the why is a note
                   **self._end_note(mid, now, reason, "ended")}
            return {"admin_revocations": [rec]}, f"end {self._name(doc, m['member'].get('anchor'))}'s seat"
        if action == "end_pool":                            # the sponsor closes it: every seat's access ends with it
            p = self._pool(doc, body.get("pool"))
            if S.role(doc, p, actor, now) != "sponsor" and not D.same(doc, actor, D.root_at(doc, now)):
                raise Refusal("only the pool's sponsor or the root holder ends a pool")
            if S.pool_status(doc, p, now) == "ended":
                raise Refusal("this pool has already ended")
            n = sum(1 for m in S.seats(doc, p["pool_id"]) if S.live_at(doc, m, now))
            reason = self._reason(body) if body.get("reason") else "the pool ends"
            rec = {"id": p["pool_id"], "at": now, "by": actor, "mode": "retire",   # 0038 H2: the why is a note
                   **self._end_note(p["pool_id"], now, reason, "ended")}
            title = p.get("title") or p["group"]
            return {"admin_revocations": [rec]}, f"end the {title} pool: {n} {'person loses' if n == 1 else 'people lose'} this access"
        # remove_deputy
        did = guard.ident(body.get("deputy_id"), "deputy")
        x = next((d for d in doc.get("pool_deputies", []) if d["deputy_id"] == did), None)
        p = S.pools(doc).get(x["pool"]) if x else None
        if p is None or S.role(doc, p, actor, now) not in ("manager", "sponsor"):
            raise Refusal("only the pool's manager or its sponsor removes a deputy")
        if not any(d["deputy_id"] == did for d in S.deputies(doc, p["pool_id"], now)):
            raise Refusal(f"{self._name(doc, x['anchor'])} is no longer a deputy")
        reason = self._reason(body) if body.get("reason") else "no longer a deputy"
        rec = {"id": did, "at": now, "by": actor, "mode": "retire",   # 0038 H2: the why is a note
                   **self._end_note(did, now, reason, "ended")}
        return {"admin_revocations": [rec]}, f"remove {self._name(doc, x['anchor'])} as deputy"

    def seat_pools(self, who: dict) -> list[dict]:
        """The pools this person manages, deputises for or sponsors, as they see them: their own organisation's
        people and states, nothing of other organisations or of the records around it (12m, N11)."""
        doc, now = self.store.load(), self.clock()
        self._may_read(doc, who)
        a = who.get("anchor")
        out = []
        for p in doc.get("seat_pools", []):
            role = S.role(doc, p, a, now)
            if role is None:
                continue
            waiting = self._waiting_seats(p["pool_id"], now)
            av = S.availability(doc, p, now, waiting=len(waiting))
            risk = D.effective_risk(doc, p["group"]) if p["group"] in D._groups(doc) else "low"
            holders = []
            for m in S.seats(doc, p["pool_id"]):
                st = D.membership_status(doc, m, now)
                if st not in ("active", "pending", "standby"):
                    continue
                end = guard.timestamp(m["end"]) if not isinstance(m["end"], datetime) else m["end"]
                end, _ = self._effective(doc, "memberships", m, now, end)   # #28: the sponsor's chain, the pool, ...
                holders.append({"membership_id": m["membership_id"], "anchor": m["member"].get("anchor"),
                                "name": self._name(doc, m["member"].get("anchor")), "since": _iso(m["start"]),
                                "until": _iso(end),
                                "state": "ending" if end - now <= timedelta(days=14) else "active"})
            for m in waiting:
                holders.append({"membership_id": None, "anchor": m["member"].get("anchor"),
                                "name": self._name(doc, m["member"].get("anchor")), "since": None,
                                "until": m.get("end"), "state": "waiting"})
            seated = {h["anchor"] for h in holders}
            colleagues = sorted(({"anchor": x["anchors"][0], "name": x["person"]} for x in doc.get("persons", [])
                                 if x.get("kind") == "external" and x.get("organisation") == p["organisation"]
                                 and not D.same(doc, x["anchors"][0], a)), key=lambda c: c["name"])
            org = next((o["name"] for o in doc.get("connected_organisations", []) if o["issuer"] == p["organisation"]),
                       p["organisation"])
            due = S.confirm_due(doc, p, now)
            from keyclerk import lifecycle as L
            pend = guard.timestamp(p["end"]) if not isinstance(p["end"], datetime) else p["end"]
            chain = L._chain_bounds(doc, {"under": p.get("under")}, now) + L._revoked(doc, p["pool_id"], "pool ended early")
            chain = sorted(chain, key=lambda x: x[1])[:1]                     # #28, V1, V8: what ends the pool first
            ends, ends_why = (chain[0][1], chain[0][0]) if chain and chain[0][1] < pend else (pend, None)
            out.append({
                "pool_id": p["pool_id"], "role": role, "class": risk, "organisation": org,
                "application": p.get("title") or D._groups(doc).get(p["group"], {}).get("description") or p["group"],
                "sponsor_name": self._name(doc, p["by"]), "size": p["size"], "status": S.pool_status(doc, p, now),
                "ends": _iso(ends), "ends_why": ends_why, "max_seat_days": p["max_seat_days"], "needs_approval": D.RISK[risk] >= 1,
                "used": av["used"], "waiting": av["waiting"], "free": av["free"], "cooling": av["cooling"],
                "cooling_until": _iso(av["cooling_until"]) if av["cooling_until"] else None,
                "given_30d": av["given_30d"], "give_cap_30d": av["give_cap_30d"],
                "confirm_due": _iso(due), "access_ends_if_unconfirmed":
                    _iso(due + timedelta(days=S.setting(p, "confirm_grace_days"))),
                "holders": holders,
                "colleagues": [c for c in colleagues if c["anchor"] not in seated],
                "deputies": [{"deputy_id": d["deputy_id"], "anchor": d["anchor"], "name": self._name(doc, d["anchor"]),
                              "since": _iso(d["start"])} for d in S.deputies(doc, p["pool_id"], now)]
                if role in ("manager", "sponsor") else []})
        return out

    ENDED_SEAT_DAYS = 30                                  # an ended seat stays in its holder's view this long

    def my_seats(self, who: dict) -> list[dict]:
        """The seats this person holds (decision 0035 D3), as they see them: what each opens, who gave it, whom to ask,
        when it ends, and one that ended in the last 30 days with when and by whom. Nothing of the pool's size, its
        other holders or the organisation's colleagues (N11): those are the manager's."""
        doc, now = self.store.load(), self.clock()
        self._may_read(doc, who)
        a = who.get("anchor")
        out = []
        if not a:
            return out
        for p in doc.get("seat_pools", []):
            risk = D.effective_risk(doc, p["group"]) if p["group"] in D._groups(doc) else "low"
            base = {"pool_id": p["pool_id"], "class": risk,
                    "application": p.get("title") or D._groups(doc).get(p["group"], {}).get("description") or p["group"],
                    "organisation": next((o["name"] for o in doc.get("connected_organisations", [])
                                          if o["issuer"] == p["organisation"]), p["organisation"]),
                    "ask": self._name(doc, p["manager"])}
            for m in S.seats(doc, p["pool_id"]):
                if not D.same(doc, m["member"].get("anchor"), a):
                    continue
                start = m["start"] if isinstance(m["start"], datetime) else guard.timestamp(m["start"])
                end = m["end"] if isinstance(m["end"], datetime) else guard.timestamp(m["end"])
                revs = sorted((r for r in doc.get("admin_revocations", []) if r["id"] == m["membership_id"]),
                              key=lambda r: str(r["at"]))
                rev_at = (revs[0]["at"] if isinstance(revs[0]["at"], datetime) else guard.timestamp(revs[0]["at"])) \
                    if revs else None
                st = D.membership_status(doc, m, now)
                end, why = self._effective(doc, "memberships", m, now, end)    # #28: the chain, the pool, ... (0038)
                seat = {**base, "given_by": self._name(doc, m["by"]), "since": _iso(start), "until": _iso(end),
                        "until_why": why, "waiting_for": None, "ended": None, "ended_by": None}
                if st in ("active", "pending", "standby"):
                    seat["state"] = "ending" if end - now <= timedelta(days=14) else "active"
                else:                                     # its own end, its revocation, or the pool's end, first wins
                    prevs = sorted((r for r in doc.get("admin_revocations", []) if r["id"] == p["pool_id"]),
                                   key=lambda r: str(r["at"]))
                    pool_at = (prevs[0]["at"] if isinstance(prevs[0]["at"], datetime)
                               else guard.timestamp(prevs[0]["at"])) if prevs else None
                    pool_end = p["end"] if isinstance(p["end"], datetime) else guard.timestamp(p["end"])
                    ended = min(x for x in (rev_at, end, pool_at, pool_end) if x is not None)
                    if ended > now or now - ended > timedelta(days=self.ENDED_SEAT_DAYS):
                        continue                          # not started yet, or ended long ago: the records keep it
                    by = revs[0]["by"] if revs and rev_at == ended else prevs[0]["by"] if prevs and pool_at == ended else None
                    seat.update(state="ended", ended=_iso(ended), ended_by=self._name(doc, by) if by else None)
                out.append(seat)
            for m in self._waiting_seats(p["pool_id"], now):
                if D.same(doc, m["member"].get("anchor"), a):
                    out.append({**base, "given_by": self._name(doc, m.get("by")), "since": None, "until": m.get("end"),
                                "until_why": None, "state": "waiting", "waiting_for": self._name(doc, p["by"]), "ended": None,
                                "ended_by": None})
        return out

    def _effective(self, doc: dict, kind: str, rec: dict, now: datetime, own: datetime) -> tuple[datetime, str | None]:
        """A record's end as it will happen (keyclerk.lifecycle, decision 0038 point 12) and, when an earlier bound than
        its own end decides it, which one: what a holder's view shows (#24, #28)."""
        from keyclerk import lifecycle as L
        found = [(t, src) for src, t in L.bounds(doc, self.store, kind, rec, now)]
        if not found:
            return own, None
        t, src = min(found, key=lambda x: x[0])
        return (t, None) if t >= own else (t, src)

    def my_reviews(self, who: dict) -> dict:
        """Decision 0043 in the web app: the deputies you named for your engagements' reviews, the sponsors whose deputy
        you are, the renewals due for you now (as the sponsor, or once escalated as their deputy or the root) with what
        each allows, and whom you may name. A renewal is done from here: a deputy need not see the person's page."""
        from keyclerk import engagements as G
        from keyclerk import renewals as RN
        doc, now = self.store.load(), self.clock()
        self._may_read(doc, who)
        out = {"deputies": [], "deputy_for": [], "due": [], "candidates": [], "may_name": False}
        a = who.get("anchor")
        if not a:
            return out
        me = self._anchor(a)
        recent = now - timedelta(days=30)
        for x in doc.get("sponsor_deputies", []):
            rev = next((r for r in doc.get("admin_revocations", []) if r["id"] == x["deputy_id"]), None)
            ended_at = guard.timestamp(rev["at"]) if rev else guard.timestamp(x["end"])
            if ended_at <= recent:
                continue
            row = {"deputy_id": x["deputy_id"], "at": _iso(guard.timestamp(x["at"])), "end": _iso(guard.timestamp(x["end"])),
                   "ended": ended_at <= now and _iso(ended_at) or None}
            if D.same(doc, me, x["sponsor"]):
                out["deputies"].append({**row, "deputy": x["deputy"], "deputy_name": self._name(doc, x["deputy"])})
            elif D.same(doc, me, x["deputy"]):
                out["deputy_for"].append({**row, "sponsor_name": self._name(doc, x["sponsor"])})
        recs = {e["engagement_id"]: e for e in doc.get("engagements", [])}
        for e in recs.values():
            d = G.details(self.store, e)
            if not d or not d.get("end") or not d.get("sponsor") or D.same(doc, me, e["person"]):
                continue
            from keyclerk import lifecycle
            if lifecycle.derive(doc, self.store, e["engagement_id"], now)["state"] != "recert":
                continue
            k = G.kinds(doc).get(d["kind"]) or {}
            before = int(k.get("review_before_days") or 0)
            role = RN.reviewer_role(doc, d, before, me, now, RN.renewals_of(doc, e["engagement_id"]))[0]
            if role is None:
                continue
            row = {"engagement": e["engagement_id"], "person": self._name(doc, e["person"]) or e["person"],
                   "kind": d["kind"], "end": d["end"], "as": role,
                   "sponsor_name": self._name(doc, d["sponsor"]),
                   "renew_until": None if role == "sponsor" else _iso(G._ts(d["end"]) + timedelta(days=before))}
            out["due"].append(row)
        out["due"].sort(key=lambda r: r["end"])
        names_me = any(D.same(doc, me, x["deputy"]) for x in doc.get("sponsor_deputies", [])
                       if guard.timestamp(x["at"]) <= now < guard.timestamp(x["end"]) and not RN._revoked(doc, x["deputy_id"], now))

        def details_of(eid):
            return G.details(self.store, recs[eid]) if eid in recs else None
        if not names_me and not G.sponsor_errors(doc, details_of, me, "", None, None, now):
            out["may_name"] = True
            for p in doc.get("persons", []):
                if p.get("kind") != "tenant" or any(D.same(doc, me, x) for x in p["anchors"]):
                    continue
                if not G.sponsor_errors(doc, details_of, p["anchors"][0], "", None, None, now):
                    out["candidates"].append({"anchor": p["anchors"][0], "person": self._name(doc, p["anchors"][0])
                                              or p["person"]})
            out["candidates"].sort(key=lambda c: c["person"])
        return out

    def my_leases(self, who: dict) -> list[dict]:
        """The leases this person holds (#24): what each is for, who sponsors it and whom to ask, and when it really
        ends; one that ended in the last 30 days stays in view. Nothing of other people's leases."""
        doc, now = self.store.load(), self.clock()
        self._may_read(doc, who)
        a = who.get("anchor")
        out = []
        for ls in doc.get("leases", []) if a else []:
            if not D.same(doc, ls.get("anchor"), a):
                continue
            start, own = guard.timestamp(str(ls["start"])) if not isinstance(ls["start"], datetime) else ls["start"], \
                guard.timestamp(str(ls["end"])) if not isinstance(ls["end"], datetime) else ls["end"]
            end, why = self._effective(doc, "leases", ls, now, own)
            if own <= now and now - own > timedelta(days=self.ENDED_SEAT_DAYS):
                continue
            state = "starts" if start > now else "ended" if own <= now else \
                "ending" if min(end, own) - now <= timedelta(days=14) else "active"   # V5: the enforced end decides
            sponsor = (ls.get("sponsor") or {}).get("anchor")
            out.append({"lease_id": ls["lease_id"], "category": ls["category"], "sites": list(ls.get("sites") or []),
                        "label_ceiling": ls.get("label_ceiling"), "since": _iso(start), "until": _iso(end),
                        "until_why": why, "state": state, "sponsor": self._name(doc, sponsor) if sponsor else None,
                        "owner": self._name(doc, ls["resource_owner"]) if ls.get("resource_owner") else None})
        return sorted(out, key=lambda x: (x["state"] == "ended", x["until"]))

    # --- acting ---------------------------------------------------------------------------------------------------

    def propose(self, who: dict, body: dict) -> dict:
        if not isinstance(body, dict):
            raise Refusal("the request body is a JSON object")
        if self._soar(who):                               # a SOAR never reaches the general path
            return self.soar_propose(who, body)
        with self.lock:
            doc, now = self.store.load(), self.clock()
            actor = (self._redeemer(doc, who) if body.get("action") == "redeem_invitation"     # 0042: a person new
                     else self._actor(doc, who))                                                # to the records
            self._throttle(who)
            self._signin = {k: who.get(k) for k in ("amr", "acr", "email", "email_verified", "idp")}   # 1b, 0042
            try:
                add, what = self.build(doc, actor, body, now)
            except (Refusal, guard.InputRejected) as e:   # an attempt beyond what one holds is on record too
                if isinstance(e, Refusal) and not e.next:
                    e.next = self._next(doc, actor, [str(e)], gid=body.get("group") if isinstance(body.get("group"), str) else None,
                                        sc=self._scope(doc, who, now))
                self.store.note({"change_id": "C-" + secrets.token_hex(6), "action": str(body.get("action"))[:40],
                                    "summary": "attempt refused before the checks", "actor": actor, "records": {},
                                    "outcome": "refused", "reasons": [guard.safe_for_log(e, 300)]})
                raise
            outcome, reasons, cand = self._evaluate(doc, add)
            signs = outcome in ("applied", "pending") and self._needs_proposer(doc, add)
            if signs:                                     # high risk: it waits for the proposer's own signature too
                outcome, reasons = "pending", [*reasons, SIGN_OWN]
            cid = "C-" + secrets.token_hex(6)
            entry = {"change_id": cid, "action": body["action"], "summary": what, "actor": actor,
                     "records": _jsonable(add), "outcome": outcome, "reasons": reasons}
            if outcome == "applied":
                self._commit(cand, entry)
            elif outcome == "refused":
                self.store.note(entry)
            elif outcome == "pending":
                p = self._live_pending(now)
                if len(p) >= MAX_PENDING:
                    raise Refusal(f"{MAX_PENDING} changes already wait for approval: settle some first")
                p[cid] = {**entry, "at": _iso(now), "approvals": [], **({"needs_proposer": True} if signs else {}),
                          "waiting_for": self._approvers(doc, add, [], actor), "waiting_rev": self.store.revision()}
                self.store.save_pending(p)
                self.store.note({**entry, "outcome": "pending"})
            out = {"change_id": cid, "outcome": outcome, "summary": what, "reasons": reasons,
                   "records": _jsonable(add), "revision": self.store.revision(),
                   "next": [] if outcome == "applied" else self._next(doc, actor, reasons, add)}
            if outcome != "refused":
                warn = self._ceiling_warnings(cand, add, now)
                if warn:
                    out["warnings"] = warn
            return out

    def _ceiling_warnings(self, doc: dict, add: dict, now: datetime) -> list[str]:
        """Issue 52: a membership longer than an edge's ceiling allows reaches that edge only in its last hours (a lease
        longer than the ceiling is dropped, never shortened; rolling leases are for 0.30). Said at the grant, from the
        membership's own window and the ceilings the officers sealed, for every edge whose targets the group carries
        directly; it never stops a change."""
        from keyclerk import edge as E
        new = [m for m in add.get("memberships", []) if isinstance(m, dict) and m.get("end")]
        if not new or self.edge_store is None:
            return []
        groups = D._groups(doc)
        out = []
        for e in doc.get("edges", []):
            if D._revs(doc, e["edge_id"], now):
                continue
            try:
                ceiling, _ = self._current_ceiling(doc, e, e["edge_id"], now)
            except Exception:   # noqa: BLE001 - a warning, never a reason to refuse the change
                continue
            if not ceiling or (ceiling.get("rolling") and ceiling.get("max_lease_hours")):
                continue                    # a rolling ceiling carries any membership, one window at a time (#53)
            cap = int(ceiling.get("max_lease_hours", 0))
            ents = {t["entitlement"] for t in e.get("targets", [])}
            for m in new:
                carries = (groups.get(m.get("group")) or {}).get("carries", [])
                if not any(c.get("entitlement") in ents for c in carries):
                    continue
                start = max(now, D._ts(m["start"])) if m.get("start") else now
                if E.ceiling_hours(start, D._ts(m["end"])) > cap:
                    out.append(f"edge {e['edge_id']}'s ceiling allows leases of at most {cap} hours: this membership "
                               f"does not reach that edge: its lease runs longer, so the bundle drops it (#53). Ask "
                               "the edge's officer for a ceiling that fits, or grant a shorter membership")
        return sorted(set(out))[:20]

    # --- a SOAR's protective proposals (decision 0018 H5, issue 30) ------------------------------------------------

    PROTECTIVE = ("suspend_person", "end_membership", "raise_situation")

    @staticmethod
    def _soar_cfg() -> dict:
        from keyclerk import config
        return ((config.current() or {}).get("soar") or {}).get("protective") or {}

    def _soar(self, who: dict) -> bool:
        cfg = self._soar_cfg()
        return bool(cfg.get("client")) and who.get("azp") == cfg["client"] and not who.get("csrf")

    def _confirmers(self, doc: dict, now: datetime) -> list[str]:
        """Who confirms what a SOAR's policy held back: the security officer, the root and the people on call."""
        root = doc.get("root") or {}
        return [a for a in dict.fromkeys([root.get("officer"), D.root_at(doc, now), *(root.get("on_call") or [])]) if a]

    def _protective(self, doc: dict, actor: str, body: dict, now: datetime, cfg: dict) -> tuple[dict, str, str | None]:
        """The records of one protective change, the summary, and the person it touches (for the spare rule)."""
        from keyclerk import situation
        from keyclerk.access_state import suspended
        action = body.get("action")
        if action not in self.PROTECTIVE:
            raise Refusal(f"a SOAR proposes only protective changes ({', '.join(self.PROTECTIVE)}), never a grant")
        reason = self._reason(body)
        if action == "suspend_person":
            anchor = self.store.inward(guard.anchor(body.get("anchor"), "anchor"))
            if self._person(doc, anchor) is None:
                raise Refusal("there is no such person to suspend")
            if suspended(doc, anchor, now):
                raise Refusal("that person is suspended already")
            from keyclerk import notes
            sid = "S-" + secrets.token_hex(6)
            rec = {"suspension_id": sid, "anchor": anchor, "at": now, "by": actor,   # 0038 H2: the why is a note,
                   **notes.make(self.store, sid, reason, "protective")}            # never in the log
            return {"suspensions": [rec]}, "suspend a person", anchor
        if action == "end_membership":
            mid = guard.ident(body.get("membership_id"), "membership")
            m = next((x for x in doc.get("memberships", []) if x["membership_id"] == mid), None)
            if m is None or D.membership_status(doc, m, now) not in ("active", "pending", "standby", "invalid",
                                                                      "unreviewed"):      # R5: overdue can be ended
                raise Refusal(f"there is no live membership {mid}")
            rec = {"id": mid, "at": now, "by": actor, "mode": "retire",   # 0038 H2: the why is a note
                   **self._end_note(mid, now, reason, "ended")}
            return {"admin_revocations": [rec]}, f"end {mid} in {m['group']}", (m.get("member") or {}).get("anchor")
        if action == "raise_situation":
            feed = cfg.get("feed")
            if not feed or not any(f.get("feed") == feed for f in doc.get("situation_feeds", [])):
                raise Refusal("a SOAR raises a situation through its feed: register it in situation_feeds and name it "
                              "in soar.protective.feed")
            level, scope = body.get("level"), body.get("scope") or {"kind": "tenant"}
            if level not in situation.LEVELS or not isinstance(scope, dict) or scope.get("kind") not in ("tenant", "place"):
                raise Refusal(f"level is one of {', '.join(situation.LEVELS)}; scope is the tenant or a place")
            scope = {"kind": scope["kind"], **({"id": guard.text(scope.get("id"), "place", 200)}
                                               if scope["kind"] == "place" else {})}
            now_level = situation.levels(doc, scope.get("id"), now)["restriction"]
            if situation.rank(level) <= situation.rank(now_level):
                raise Refusal(f"the level is {now_level} already: a SOAR only raises it (lowering takes people)")
            cid = "S-" + secrets.token_hex(6)
            rec = {"situation_id": cid, "level": level, "scope": scope, "source": f"feed:{feed}", "by": f"feed:{feed}",
                   "at": now, "issued_at": now, "nonce": cid,                          # 0038 H2: a note
                   **__import__("keyclerk.notes", fromlist=["make"]).make(self.store, cid, reason, "protective")}
            after = situation.levels({**doc, "situations": [*doc.get("situations", []), rec]}, scope.get("id"), now)
            if after["restriction"] == now_level:        # capped (one step above what people announced) or bursting
                raise Refusal(f"the feed's announcement would leave the level at {now_level}: a feed raises at most one "
                              "step above what people announced, and not again within its minimum interval")
            return {"situations": [rec]}, f"raise the level of {scope.get('id', 'the tenant')} to {level}", None

    def soar_propose(self, who: dict, body: dict) -> dict:
        """A protective change proposed by a SOAR (decision 0018 H5): suspend a person, end a membership, or raise a
        situation level through its registered feed; never a grant. It is checked by the engine like any change and
        signed when it applies, with the SOAR's workload as its author. It waits for the security officer, the root or
        a person on call when the policy says so (soar.protective.apply_at_once), when it touches a person on call, or
        when the SOAR has used its hourly ceiling (soar.protective.max_per_hour), which also raises an incident. Its
        effects reach the broker only through the reconciler; lifting a suspension still takes two people."""
        cfg = self._soar_cfg()
        with self.lock:
            doc, now = self.store.load(), self.clock()
            actor = self.store.inward(cfg.get("workload") or "")
            p = self._person(doc, actor) if actor else None
            if p is None or p.get("kind") != "workload":
                raise Refusal("soar.protective.workload names no workload in the records: the SOAR acts as one")
            self._throttle(who)
            try:
                add, what, touches = self._protective(doc, actor, body, now, cfg)
            except (Refusal, guard.InputRejected) as e:
                self.store.note({"change_id": "C-" + secrets.token_hex(6), "action": str(body.get("action"))[:40],
                                 "summary": "a SOAR proposal refused before the checks", "actor": actor, "records": {},
                                 "outcome": "refused", "reasons": [guard.safe_for_log(e, 300)]})
                raise
            outcome, reasons, cand = self._evaluate(doc, add)
            hold = []
            if body["action"] not in cfg.get("apply_at_once", self.PROTECTIVE):
                hold.append("the SOAR policy has a person confirm this action")
            if touches and any(D.same(doc, touches, x) for x in (doc.get("root") or {}).get("on_call") or []):
                hold.append("the person is on call: a person confirms before a SOAR acts on them")
            since = now - timedelta(hours=1)
            used = sum(1 for e in self.store.log(LOG_PAGE) if e.get("actor") == actor and e.get("action") in self.PROTECTIVE
                       and e.get("outcome") in ("applied", "pending") and guard.timestamp(e["at"]) >= since)
            if used >= cfg.get("max_per_hour", 10):
                hold.append(f"the SOAR used its ceiling of {cfg.get('max_per_hour', 10)} changes this hour: a person decides")
                if not any(e.get("action") == "soar_ceiling" and guard.timestamp(e["at"]) >= since
                           for e in self.store.log(LOG_PAGE)):
                    self.store.note({"change_id": "C-" + secrets.token_hex(6), "action": "soar_ceiling", "actor": actor,
                                     "outcome": "finding", "records": {}, "reasons": [],
                                     "summary": f"a SOAR reached its hourly ceiling of {cfg.get('max_per_hour', 10)}"})
            if outcome == "applied" and hold:
                outcome, reasons = "pending", hold
            cid = "C-" + secrets.token_hex(6)
            entry = {"change_id": cid, "action": body["action"], "summary": what, "actor": actor,
                     "records": _jsonable(add), "outcome": outcome, "reasons": reasons}
            if outcome == "applied":
                self._commit(cand, entry)
            elif outcome == "refused":
                self.store.note(entry)
            else:
                pend = self._live_pending(now)
                if len(pend) >= MAX_PENDING:
                    raise Refusal(f"{MAX_PENDING} changes already wait for approval: settle some first")
                pend[cid] = {**entry, "at": _iso(now), "approvals": [], "held": hold,
                             "waiting_for": self._confirmers(doc, now) if hold else self._approvers(doc, add, [], actor),
                             "waiting_rev": self.store.revision()}
                self.store.save_pending(pend)
                self.store.note({**entry, "outcome": "pending"})
            return {"change_id": cid, "outcome": outcome, "summary": what, "reasons": reasons,
                    "records": _jsonable(add), "revision": self.store.revision()}

    @staticmethod
    def proofs_required() -> bool:
        from keyclerk import config
        return ((config.current().get("approvals") or {}).get("proofs")) == "required"

    def _needs_proposer(self, doc: dict, add: dict) -> bool:
        """Whether a change is high risk, so its proposer signs it at the broker too (decision 0015, replan D2)."""
        if not self.proofs_required():
            return False
        from keyclerk import approvals, config
        pol = config.current().get("approvals") or {}
        return any(approvals.needs_proposal_proof(doc, kind, r, pol) for kind, _ in approvals.KEYED for r in add.get(kind, []))

    def _sign_own(self, doc: dict, pend: dict, cid: str, p: dict, actor: str, proof: str | None) -> dict:
        """The proposer's own signature on a high-risk change; it applies when no other key is missing."""
        from keyclerk.approvals import KEYED, statement
        if not proof:
            raise Refusal("a high-risk change carries your own signature: sign in again at the broker "
                          "(GET /changes/{id}/statement gives the nonce), then send the ID token as the proof")
        if self.proofs is None:
            raise Refusal("this desk cannot verify proofs")
        items = [(kind, r) for kind, _ in KEYED for r in p["records"].get(kind, [])]
        try:
            self.proofs(proof, statement(doc["realm"], items, actor, purpose="proposal"), actor)
        except guard.InputRejected as e:
            raise Refusal(f"the proof does not fit your change: {e}") from None
        p["proposal_proofs"] = [{"records": self._ids(p["records"]), "by": actor, "token": proof}]
        p["needs_proposer"] = False
        given = p.get("approvals", [])
        add = self._with_approvals(p["records"], given) if given else copy.deepcopy(p["records"])
        if p.get("proofs"):
            add["approval_proofs"] = p["proofs"]
        add["proposal_proofs"] = p["proposal_proofs"]
        outcome, reasons, cand = self._evaluate(doc, add)
        entry = {"change_id": cid, "action": p["action"], "summary": p["summary"], "actor": p["actor"], "signed_by": actor,
                 "records": self._public(add), "outcome": outcome, "reasons": reasons}
        if outcome == "pending":
            p["reasons"] = reasons
            self.store.save_pending(pend)
            self.store.note(entry)
            return {"change_id": cid, "outcome": "pending", "summary": p["summary"], "reasons": reasons,
                    "records": self._public(add), "revision": self.store.revision(),
                    "next": self._next(doc, p["actor"], reasons, p["records"], given)}
        if outcome == "applied":
            self._commit(cand, entry)
        else:
            self.store.note(entry)
        pend.pop(cid)
        self.store.save_pending(pend)
        return {"change_id": cid, "outcome": outcome, "summary": p["summary"], "reasons": reasons,
                "records": self._public(add), "revision": self.store.revision()}

    @staticmethod
    def _ids(recs: dict) -> list[str]:
        from keyclerk.approvals import KEYED
        return [str(r[field]) for kind, field in KEYED for r in recs.get(kind, [])]

    def _statement(self, doc: dict, p: dict, actor: str) -> tuple[str, list[str]]:
        from keyclerk.approvals import KEYED, statement
        items = [(kind, r) for kind, _ in KEYED for r in p["records"].get(kind, [])]
        return statement(doc["realm"], items, actor), self._ids(p["records"])

    def statement(self, who: dict, cid: str) -> dict:
        """What an approver signs: the nonce for a fresh sign-in at the broker (decision 0006)."""
        doc = self.store.load()
        actor = self._actor(doc, who)
        p = self.store.pending().get(guard.ident(cid, "change"))
        sc = self._scope(doc, who, self.clock()) if p else None
        if p is None or not (sc["all"] or self._sees_entry(doc, sc, p) or self._counts(doc, actor, p)):
            raise Refusal("no such change waits for approval")    # the same answer either way: no existence oracle
        nonce, ids = self._statement(doc, p, actor)
        purpose = "approval"
        if p.get("needs_proposer") and D.same(doc, actor, p["actor"]):    # the proposer signs their own change
            from keyclerk.approvals import KEYED, statement
            purpose = "proposal"
            nonce = statement(doc["realm"], [(k, r) for k, _ in KEYED for r in p["records"].get(k, [])], actor, purpose="proposal")
        return {"change_id": cid, "nonce": nonce, "records": ids, "by": actor, "summary": p["summary"],
                "required": self.proofs_required(), "purpose": purpose}

    # --- approving on a phone ------------------------------------------------------------------------------------
    # A short-lived link, signed by this desk, that lets this approver start the same signed approval on another
    # device (a phone): the link only says who may try; the broker's fresh sign-in, stepped up, is the approval.

    PHONE_LINK_SECONDS = 600

    def _link_sig(self, cid: str, anchor: str, exp: int) -> str:
        import base64
        import hmac
        mac = hmac.new(self.link_key, f"phone|{cid}|{anchor}|{exp}".encode(), hashlib.sha256).digest()
        return base64.urlsafe_b64encode(mac).rstrip(b"=").decode()[:32]

    def phone_link(self, who: dict, cid: str) -> dict:
        from urllib.parse import quote, urlencode
        st = self.statement(who, cid)                      # waits, and this person is a known approver
        exp = int(time.time()) + self.PHONE_LINK_SECONDS
        q = urlencode({"for": st["by"], "exp": exp, "sig": self._link_sig(st["change_id"], st["by"], exp)})
        path = f"/approve/{quote(st['change_id'], safe='')}?{q}"
        return {"change_id": st["change_id"], "url": self.public_base + path,
                "qr": f"/approve-qr/{quote(st['change_id'], safe='')}?{q}", "expires_at": _iso(datetime.fromtimestamp(exp, timezone.utc))}

    def phone_link_valid(self, cid: str, anchor: str, exp: str, sig: str) -> bool:
        import hmac
        try:
            e = int(exp)
            guard.ident(cid, "change")
            self._anchor(anchor, "anchor")
        except (ValueError, guard.InputRejected):
            return False
        return time.time() <= e <= time.time() + self.PHONE_LINK_SECONDS + 5 and \
            hmac.compare_digest(self._link_sig(cid, anchor, e), str(sig))

    def preview(self, who: dict, body: dict) -> dict:
        """What propose would answer now, without doing anything: nothing is applied or held, but the preview is logged
        (review 2026-10-26: a preview that left no trace was a free probe). It counts against the same per-person
        limit as a change."""
        if not isinstance(body, dict):
            raise Refusal("the request body is a JSON object")
        with self.lock:
            doc, now = self.store.load(), self.clock()
            actor = self._actor(doc, who)
            self._throttle(who)
            try:
                add, what = self.build(doc, actor, body, now)
            except (Refusal, guard.InputRejected) as e:
                if isinstance(e, Refusal) and not e.next:
                    e.next = self._next(doc, actor, [str(e)], gid=body.get("group") if isinstance(body.get("group"), str) else None,
                                        sc=self._scope(doc, who, now))
                self.store.note({"change_id": "C-" + secrets.token_hex(6), "action": str(body.get("action"))[:40],
                                 "summary": "preview refused before the checks", "actor": actor, "records": {},
                                 "outcome": "preview", "answer": "refused", "reasons": [guard.safe_for_log(e, 300)]})
                raise
            outcome, reasons, _ = self._evaluate(doc, add)
            if outcome in ("applied", "pending") and self._needs_proposer(doc, add):   # as propose would answer
                outcome, reasons = "pending", [*reasons, SIGN_OWN]
            self.store.note({"change_id": "C-" + secrets.token_hex(6), "action": body["action"], "summary": what,
                             "actor": actor, "records": {}, "outcome": "preview", "answer": outcome,
                             "reasons": [guard.safe_for_log(r, 300) for r in reasons[:20]]})
            return {"outcome": outcome, "summary": what, "reasons": reasons, "records": _jsonable(add),
                    "revision": self.store.revision(),
                    "next": [] if outcome == "applied" else self._next(doc, actor, reasons, add)}

    def approve(self, who: dict, cid: str, proof: str | None = None) -> dict:
        try:
            return self._approve(who, cid, proof)
        except Refusal as e:
            if not e.next:
                doc = self.store.load()
                p = self.store.pending().get(str(cid))
                actor = who.get("anchor")
                e.next = self._next(doc, p["actor"] if p else actor, [str(e)], p["records"] if p else None,
                                    p.get("approvals", []) if p else (), sc=self._scope(doc, who, self.clock()),
                                    viewer=actor)
            raise

    def _approve(self, who: dict, cid: str, proof: str | None = None) -> dict:
        if self._soar(who):
            raise PermissionError("a SOAR proposes protective changes; it approves nothing")
        with self.lock:
            doc, now = self.store.load(), self.clock()
            actor = self._actor(doc, who)
            self._throttle(who)
            pend = self.store.pending()
            p = pend.get(guard.ident(cid, "change"))
            if p is None:
                raise Refusal("no such change waits for approval")
            if p.get("held") and not any(D.same(doc, actor, x) for x in self._confirmers(doc, now)):
                raise Refusal("a SOAR's held change is confirmed by the security officer, the root or a person on call")
            if guard.timestamp(p["at"]) < now - timedelta(days=PENDING_DAYS):
                raise Refusal("this change waited too long and has expired: propose it again")
            if D.same(doc, actor, p["actor"]) and p.get("needs_proposer"):
                return self._sign_own(doc, pend, cid, p, actor, proof)
            if D.same(doc, actor, p["actor"]):
                raise Refusal("you proposed this change: a second key is someone else's")
            given = p.get("approvals", [])
            if any(D.same(doc, actor, a) for a in given):
                raise Refusal("you approved this change already: the key still missing is someone else's")
            proofs = list(p.get("proofs", []))
            if self.proofs_required() or proof:
                if not proof:
                    raise Refusal("an approval is your own signature: sign in again at the broker to approve "
                                  "(GET /changes/{id}/statement gives the nonce), then send the ID token as the proof")
                if self.proofs is None:
                    raise Refusal("this desk cannot verify approval proofs")
                nonce, ids = self._statement(doc, p, actor)
                try:
                    self.proofs(proof, nonce, actor)
                except guard.InputRejected as e:
                    raise Refusal(f"the proof does not fit this approval: {e}") from None
                proofs.append({"records": ids, "by": actor, "token": proof})
            add = self._with_approvals(p["records"], [*given, actor])
            if proofs:
                add["approval_proofs"] = proofs
            if p.get("proposal_proofs"):
                add["proposal_proofs"] = p["proposal_proofs"]
            outcome, reasons, cand = self._evaluate(doc, add)
            if outcome == "applied" and p.get("needs_proposer"):   # every key is in; the proposer has not signed yet
                outcome, reasons = "pending", [SIGN_OWN]
            if outcome == "pending":
                before = _bare(self._evaluate(doc, self._with_approvals(p["records"], given))[1])
                if not before - _bare(reasons):
                    raise Refusal("your approval does not count as a key this change needs: " + "; ".join(reasons))
                p["approvals"], p["reasons"] = [*given, actor], reasons     # one key of several: it waits for the rest
                p["proofs"] = proofs
                p["waiting_for"] = self._waiting_for(doc, p)
                p["waiting_rev"] = self.store.revision()
                self.store.save_pending(pend)
                self.store.note({"change_id": cid, "action": p["action"], "summary": p["summary"], "actor": p["actor"],
                                    "approved_by": actor, "records": self._public(add), "outcome": "pending", "reasons": reasons})
                return {"change_id": cid, "outcome": "pending", "summary": p["summary"], "reasons": reasons,
                        "records": self._public(add), "revision": self.store.revision(),
                        "next": self._next(doc, p["actor"], reasons, p["records"], p["approvals"])}
            entry = {"change_id": cid, "action": p["action"], "summary": p["summary"], "actor": p["actor"],
                     "approved_by": actor, "records": self._public(add), "outcome": outcome, "reasons": reasons}
            if outcome == "applied":
                self._commit(cand, entry)
            else:
                self.store.note(entry)
            pend.pop(cid)
            self.store.save_pending(pend)
            return {"change_id": cid, "outcome": outcome, "summary": p["summary"], "reasons": reasons,
                    "records": self._public(add), "revision": self.store.revision()}

    @staticmethod
    def _with_approvals(recs: dict, approvers: list[str]) -> dict:
        add = copy.deepcopy(recs)
        for kind in ("memberships", "delegations", "approvers", "badges", "edges", "person_keys", "edge_visit_leases", "edge_rotations",
                     "edge_node_ends", "review_decisions"):
            for r in add.get(kind, []):
                r["approved_by"] = sorted(set(r.get("approved_by", [])) | set(approvers))
        return add

    def withdraw(self, who: dict, cid: str) -> dict:
        with self.lock:
            doc = self.store.load()
            actor = self._actor(doc, who)
            self._throttle(who)
            pend = self.store.pending()
            p = pend.get(guard.ident(cid, "change"))
            if p is None:
                raise Refusal("no such change waits for approval")
            if not (D.same(doc, actor, p["actor"]) or D.same(doc, actor, D.root_at(doc, self.clock()))):
                raise Refusal("only who proposed it, or the root, may withdraw a change")
            pend.pop(cid)
            self.store.save_pending(pend)
            self.store.note({"change_id": cid, "action": p["action"], "summary": p["summary"], "actor": actor,
                                "outcome": "withdrawn", "reasons": []})
            return {"change_id": cid, "outcome": "withdrawn", "summary": p["summary"], "reasons": [], "records": {},
                    "revision": self.store.revision()}

    # --- views ----------------------------------------------------------------------------------------------------

    def _powers(self, doc: dict, actor: str | None, gid: str, now: datetime) -> list[str]:
        if not actor:
            return []
        return [p for p in sorted(D.POWERS) if D.authority(doc, actor, gid, p, now)]

    def _observed(self) -> set:
        f = (self.broker_state / "observed.json") if self.broker_state else None
        if not f or not f.exists():
            return set()
        try:
            return {(str(g), str(a)) for g, a in guard.load_json_bytes(f.read_bytes(), "observed", guard.MAX_FILE_BYTES)}
        except (guard.InputRejected, ValueError, TypeError, OSError):
            return set()                                      # unknown, shown as such, never an error page

    # --- lobby requests (issue #21, decision 0036): what the people who decide see and do --------------------------

    def lobby_requests(self, who: dict) -> list[dict]:
        doc = self.store.load()
        self._may_read(doc, who)
        return self.lobby.visible(who) if self.lobby else []

    def lobby_open(self, who: dict, ref: str) -> dict:
        self._may_read(self.store.load(), who)
        if not self.lobby:
            raise LookupError("there is no request with this reference that you decide")
        return self.lobby.open(who, guard.ident(ref, "reference"))

    def lobby_decide(self, who: dict, ref: str, body: dict | None) -> dict:
        self._may_read(self.store.load(), who)
        if not self.lobby:
            raise LookupError("there is no request with this reference that you decide")
        body = body or {}
        try:
            return self.lobby.decide(who, guard.ident(ref, "reference"), str(body.get("outcome", "")),
                                     str(body.get("text", "")))
        except ValueError as e:
            raise Refusal(str(e)) from None

    def me(self, who: dict) -> dict:
        doc, now = self.store.load(), self.clock()
        self._may_read(doc, who)
        a = who.get("anchor")
        p = self._person(doc, a)
        held = [self._delegation_view(doc, d, now, a) for d in doc.get("delegations", []) if p and D.same(doc, d["delegate"], a)]
        manages = [{"group": g["group_id"], "powers": pw} for g in doc.get("groups", [])
                   if (pw := self._powers(doc, a, g["group_id"], now))]
        ents = D.effective_entitlements(doc, a, now) if p else {}
        return {"anchor": a, "name": who.get("name"), "person": p["person"] if p else None, "kind": p["kind"] if p else None,
                "roles": who.get("roles") or [], "viewer": self._viewer(who),
                "root": bool(p) and D.same(doc, a, D.root_at(doc, now)), "realm": doc.get("realm"),
                "sees_all": bool(p) and self._sees_all(doc, a, now),        # the root or the security officer
                "revision": self.store.revision(), "delegations": held, "manages": manages,
                "entitlements": [{"entitlement": k, "via": sorted(set(v))} for k, v in sorted(ents.items())],
                "waiting_for_me": sum(1 for c in self.changes(who)["pending"] if c["can_approve"]),
                "pools": sum(1 for sp in doc.get("seat_pools", []) if S.role(doc, sp, a, now) is not None),
                "seats": sum(1 for sp in doc.get("seat_pools", []) for m in S.seats(doc, sp["pool_id"])
                             if a and D.same(doc, m["member"].get("anchor"), a)
                             and D.membership_status(doc, m, now) in ("active", "pending", "standby")),
                "guests_waiting": sum(self._visit_summary(doc, v, now, a)["waiting_for_me"] for v in doc.get("visits", [])
                                      if a and (D.same(doc, a, v["host"]) or D.same(doc, a, v["organiser"])))}

    def people(self, who: dict) -> list[dict]:
        doc = self.store.load()
        self._may_read(doc, who)
        sc = self._scope(doc, who, self.clock())
        if not sc["all"] and not sc["manage"]:
            raise PermissionError("the directory is for people who manage a group, a viewer and the root")
        return [{"anchor": a, "person": p["person"], "kind": p["kind"]} for p in doc.get("persons", []) for a in p["anchors"]]

    def groups(self, who: dict) -> list[dict]:
        doc, now = self.store.load(), self.clock()
        self._may_read(doc, who)
        sc = self._scope(doc, who, now)
        out = []
        for g in sorted(doc.get("groups", []), key=lambda x: [*reversed(D.ancestors(doc, x["group_id"]))]):
            gid = g["group_id"]
            if not sc["all"] and gid not in sc["tree"]:
                continue
            opened = sc["all"] or gid in sc["open"]
            out.append({"group_id": gid, "parent": g.get("parent"), "depth": len(D.ancestors(doc, gid)) - 1,
                        "max_risk": g["max_risk"], "effective_risk": D.effective_risk(doc, gid), "place": g.get("place"),
                        "description": g.get("description"), "carries": [c["entitlement"] for c in g.get("carries", [])],
                        "members": len(D.effective_members(doc, gid, now)) if opened else 0,
                        "my_powers": self._powers(doc, who.get("anchor"), gid, now)})
        return out

    def group(self, who: dict, gid: str) -> dict:
        doc, now = self.store.load(), self.clock()
        self._may_read(doc, who)
        gid = guard.ident(gid, "group")
        g = D._groups(doc).get(gid)
        sc = self._scope(doc, who, now)
        if g is None or not (sc["all"] or gid in sc["open"]):
            raise LookupError(f"there is no group {gid} that you manage or belong to")   # one answer: no existence oracle
        a = who.get("anchor")
        mine = self._powers(doc, a, gid, now)
        obs = self._observed()
        rows = []
        for m in doc.get("memberships", []):
            if m["group"] != gid:
                continue
            kind = D._kind(m)
            power = {"anchor": "members", "group": "includes", "rule": "rules"}[kind]
            status = D.membership_status(doc, m, now)
            rows.append({"membership_id": m["membership_id"], "kind": kind,
                         "member": m["member"].get("anchor") or m["member"].get("group") or m["member"]["rule"]["attribute"],
                         "member_name": self._name(doc, m["member"].get("anchor")), "by": m["by"],
                         "by_name": self._name(doc, m["by"]), "under": m["under"],
                         "chain": [d["delegation_id"] for d in D.chain(doc, m["under"])] + ["root"] if m["under"] != "root" else ["root"],
                         "approved_by": m.get("approved_by", []), "start": _iso(m["start"]), "end": _iso(m["end"]),
                         "status": status, "can_end": power in mine and status in ("active", "pending", "standby", "invalid",
                                                                                 "unreviewed")})
        members = sorted(D.effective_members(doc, gid, now))
        managers = []
        for d in doc.get("delegations", []):
            if D.covers(doc, d["group"], gid) and D.place_covers(doc, d, gid):
                st = D.chain_status(doc, d["delegation_id"], now)[0]
                managers.append({"anchor": d["delegate"], "name": self._name(doc, d["delegate"]),
                                 "delegation_id": d["delegation_id"], "over": d["group"], "powers": d["powers"],
                                 "status": st, "chain": [x["delegation_id"] for x in D.chain(doc, d["delegation_id"])] + ["root"]})
        root = D.root_at(doc, now)
        return {"group_id": gid, "parent": g.get("parent"), "ancestors": D.ancestors(doc, gid)[1:],
                "children": [x["group_id"] for x in doc.get("groups", []) if x.get("parent") == gid],
                "max_risk": g["max_risk"], "effective_risk": D.effective_risk(doc, gid), "place": g.get("place"),
                "description": g.get("description"), "carries": [c["entitlement"] for c in g.get("carries", [])],
                "included_by": sorted(D._includers(doc, gid)), "memberships": rows,
                "effective_members": [{"anchor": x, "name": self._name(doc, x),
                                       "paths": D.explain(doc, x, gid, now),
                                       "in_broker": (D.GROUP_PREFIX + gid, x) in obs if obs else None} for x in members],
                "managers": [{"anchor": root, "name": self._name(doc, root), "delegation_id": "root", "over": "everything",
                              "powers": sorted(D.POWERS), "status": "ok", "chain": ["root"]}] + managers,
                "my_powers": mine}

    def _delegation_view(self, doc: dict, d: dict, now: datetime, actor: str | None) -> dict:
        st, until = D.chain_status(doc, d["delegation_id"], now)
        above = {x["delegate"] for x in D.chain(doc, d["delegation_id"])[1:]} | {d["by"]}
        can = bool(actor) and st != "dead" and (D.same(doc, actor, D.root_at(doc, now)) or any(D.same(doc, actor, x) for x in above)
                                                or D.same(doc, actor, d["delegate"]))
        return {"delegation_id": d["delegation_id"], "delegate": d["delegate"], "delegate_name": self._name(doc, d["delegate"]),
                "group": d["group"], "powers": d["powers"], "max_risk": d["max_risk"],
                "max_membership_days": d["max_membership_days"], "depth_left": d["depth_left"], "place": d.get("place"),
                "start": _iso(d["start"]), "end": _iso(d["end"]), "by": d["by"], "by_name": self._name(doc, d["by"]),
                "parent": d["parent"], "approved_by": d.get("approved_by", []), "status": st, "grace_until": _iso(until),
                "chain": [x["delegation_id"] for x in D.chain(doc, d["delegation_id"])] + ["root"],
                "can_end": can, "impact": D.impact(doc, d["delegation_id"], now)}

    def delegations(self, who: dict) -> list[dict]:
        doc, now = self.store.load(), self.clock()
        self._may_read(doc, who)
        sc = self._scope(doc, who, now)
        return [self._delegation_view(doc, d, now, who.get("anchor")) for d in doc.get("delegations", [])
                if sc["all"] or d["delegation_id"] in sc["delegations"]]

    def person(self, who: dict, anchor: str) -> dict:
        doc, now = self.store.load(), self.clock()
        self._may_read(doc, who)
        anchor = self._anchor(anchor, "anchor")
        if not (self._viewer(who) or D.same(doc, who.get("anchor"), anchor)
                or D.same(doc, who.get("anchor"), D.root_at(doc, now))):        # before the lookup: no existence oracle
            raise PermissionError("you may see your own access; a viewer or the root sees everyone's")
        p = self._person(doc, anchor)
        if p is None:
            raise LookupError("that person is not in the records")
        groups = [{"group": g["group_id"], "paths": D.explain(doc, anchor, g["group_id"], now)}
                  for g in doc.get("groups", []) if anchor in D.effective_members(doc, g["group_id"], now)]
        ents = D.effective_entitlements(doc, anchor, now)
        return {"anchor": anchor, "person": p["person"], "kind": p["kind"], "groups": groups,
                "entitlements": [{"entitlement": k, "via": sorted(set(v))} for k, v in sorted(ents.items())],
                "delegations": [self._delegation_view(doc, d, now, who.get("anchor")) for d in doc.get("delegations", [])
                                if D.same(doc, d["delegate"], anchor)],
                "suspensions": [{"suspension_id": x["suspension_id"], "at": _iso(guard.timestamp(x["at"])), "by": x["by"],
                                 "by_name": self._name(doc, x["by"]), "reason_code": x.get("reason_code"),
                                 "reason": __import__("keyclerk.notes", fromlist=["read"]).read(
                                     self.store, x["suspension_id"], x),     # the note, kept out of the log (0038)
                                 "lifted": _iso(guard.timestamp(x["lifted"]["at"])) if x.get("lifted") else None}
                                for x in doc.get("suspensions", []) if D.same(doc, x["anchor"], anchor)],
                "engagements": self._engagements_of(doc, anchor, who.get("anchor"), now)}

    def _engagements_of(self, doc: dict, anchor: str, viewer: str | None, now: datetime) -> list[dict]:
        """A person's engagements on their page (decision 0038): what each is, its state, and whether the viewer may
        end it now (the root, the security officer, its sponsor, or its own person: end_engagement)."""
        from keyclerk import engagements as G
        names = {o["issuer"]: o["name"] for o in doc.get("connected_organisations", [])}
        out = []
        for e in doc.get("engagements", []):
            if not D.same(doc, e["person"], anchor):
                continue
            d = G.details(self.store, e)
            if d is None:                                 # erased or altered: it counts as ended (point 4)
                out.append({"engagement": e["engagement_id"], "state": "no_details", "may_end": False})
                continue
            ended = bool(d.get("end")) and G._ts(d["end"]) <= now
            state = ("ended" if ended else "not_started" if G._ts(d["start"]) > now
                     else "unconfirmed" if not G.counts(doc, d) else "active")
            from keyclerk import lifecycle
            derived = lifecycle.derive(doc, self.store, e["engagement_id"], now)["state"]     # 0038 section 4
            if derived in ("invited", "suspended", "offboarded", "disabled", "recert") or (derived == "expired"
                                                                                           and not ended):
                state = derived
            mine = bool(viewer) and D.same(doc, viewer, anchor)
            renew = None                                  # decision 0043: who may renew it, as what
            if viewer and not mine and derived in ("active", "recert") and d.get("end") and d.get("sponsor"):
                from keyclerk import renewals as RN
                k = G.kinds(doc).get(d["kind"]) or {}
                renew = RN.reviewer_role(doc, d, int(k.get("review_before_days") or 0), self._anchor(viewer), now,
                                         RN.renewals_of(doc, e["engagement_id"]))[0]
            may = not ended and bool(viewer) and (self._sees_all(doc, viewer, now) or D.same(doc, viewer, anchor)
                                                  or (bool(d.get("sponsor")) and D.same(doc, viewer, d["sponsor"])))
            out.append({"engagement": e["engagement_id"], "kind": d["kind"], "state": state,
                        "may_accept": mine and derived == "invited", "accept_by": d.get("accept_by"),
                        "organisation": names.get(d["organisation"], d["organisation"]),
                        "sponsor": self._name(doc, d["sponsor"]) if d.get("sponsor") else None,
                        "start": d["start"], "end": d.get("end"), "may_end": may, "may_renew": renew})
        return sorted(out, key=lambda x: (x["state"] == "ended", x.get("start") or ""))

    def person_graph(self, who: dict, anchor: str, at: str | None = None) -> dict:
        """One person's graph at a moment (decision 0009): what view.rego lets this viewer see. Every look is logged."""
        from keyclerk import graph, policy_wasm
        doc, now = self.store.load(), self.clock()
        self._may_read(doc, who)
        anchor = self._anchor(anchor, "anchor")
        t = now if at in (None, "") else guard.timestamp(at)
        if abs((t - now).total_seconds()) > 5 * 366 * 86400:
            raise Refusal("pick a moment within five years of today")
        g = graph.build(doc, anchor, t)
        sc = self._scope(doc, who, now)
        a = who.get("anchor")
        mine_places = sorted({pl["place_id"] for pl in doc.get("places", [])
                              if any(D.same(doc, a, x) for x in [pl.get("steward"), pl.get("deputy"), *(pl.get("front_office") or [])])}) if a else []
        viewer = {"all": bool(sc["all"]), "self": bool(a) and D.same(doc, a, anchor),
                  "tree": sorted(sc.get("manage", set())), "delegations": sorted(sc.get("delegations", set())),
                  "places": mine_places}
        known = self._person(doc, anchor) is not None
        dec = policy_wasm.view(viewer, g["facts"] if known else {"groups": [], "delegations": [], "places": []},
                               [{"id": n["id"], "kind": n["kind"], "contexts": n["contexts"]} for n in g["nodes"]])
        if not dec["subject"]:                    # the same answer for unknown and not yours: no existence oracle
            raise PermissionError("you may see people in groups you manage, in your chain of delegations or at places "
                                  "you look after; a viewer or the root sees everyone")
        if not known:
            raise LookupError("that person is not in the records")
        keep = set(dec["nodes"])
        nodes = [{k: v for k, v in n.items() if k != "contexts"} for n in g["nodes"] if n["id"] in keep]
        edges = [{k: v for k, v in e.items() if k != "contexts"} for e in g["edges"]
                 if e["source"] in keep and e["target"] in keep]
        self.store.log_view({"at": now, "viewer": a or "viewer-role", "subject": anchor, "moment": t,
                             "nodes": len(nodes)})
        return {"subject": anchor, "at": g["at"], "nodes": nodes, "edges": edges, "marks": g["marks"],
                "realm_sources": graph.realm_sources(doc) if dec["realm"] else None}

    def delegation_tree(self, who: dict, at: str | None = None) -> dict:
        """The delegation tree at a moment (decision 0009): what tree.rego lets this viewer see. A viewer and the root
        see all of it; anyone else what they hold or held, below it and the chain above it. Every look is logged."""
        from keyclerk import graph, policy_wasm
        doc, now = self.store.load(), self.clock()
        self._may_read(doc, who)
        t = now if at in (None, "") else guard.timestamp(at)
        if abs((t - now).total_seconds()) > 5 * 366 * 86400:
            raise Refusal("pick a moment within five years of today")
        g = graph.delegation_tree(doc, t)
        a = who.get("anchor")
        held = sorted(d["delegation_id"] for d in doc.get("delegations", []) if a and D.same(doc, a, d["delegate"]))
        dec = policy_wasm.tree({"all": bool(self._scope(doc, who, now)["all"]), "held": held},
                               [{"id": n["id"], "chain": n["chain"]} for n in g["nodes"]])
        keep = set(dec["nodes"])
        nodes = [{k: v for k, v in n.items() if k != "chain"} for n in g["nodes"] if n["id"] in keep]
        edges = [e for e in g["edges"] if e["source"] in keep and e["target"] in keep]
        self.store.log_view({"at": now, "viewer": a or "viewer-role", "subject": "delegation-tree", "moment": t,
                             "nodes": len(nodes)})
        return {"at": g["at"], "nodes": nodes, "edges": edges, "marks": g["marks"], "whole": dec["whole"],
                "held": [d for d in held if d in keep]}

    # --- visits (decision 0009) -----------------------------------------------------------------------------------
    # visits.rego decides who may act, entry at a checkpoint, which timer steps are due and who may see a visit; the
    # desk gathers the facts, builds the records and runs the timer tick.

    def _plate_key(self) -> bytes:
        """The key plates are digested with: kept in the store, never in the records (a plate is not written down)."""
        f = self.store.path / "plate.key"
        if not f.exists():
            f.write_text(os.urandom(32).hex(), encoding="utf-8")
        return bytes.fromhex(f.read_text(encoding="utf-8").strip())

    def _place_staff(self, doc: dict, place: str, anchor: str | None) -> tuple[bool, bool]:
        from keyclerk import visits as V
        return V.place_staff(doc, place, anchor)

    def _badge_key(self) -> bytes:
        """The key badge numbers are digested with: kept in the store, never in the records."""
        f = self.store.path / "badge.key"
        if not f.exists():
            f.write_text(os.urandom(32).hex(), encoding="utf-8")
        return bytes.fromhex(f.read_text(encoding="utf-8").strip())

    def _visit_actor(self, doc: dict, v: dict, anchor: str | None) -> dict:
        from keyclerk import visits as V
        fo, st = self._place_staff(doc, v["place"], anchor)
        people = V.attendees(doc, v)
        return {"anchor": anchor, "is_host": bool(anchor) and D.same(doc, anchor, v["host"]),
                "is_organiser": bool(anchor) and D.same(doc, anchor, v["organiser"]), "front_office": fo, "steward": st,
                "is_party": bool(anchor) and any(D.same(doc, anchor, p.get("anchor")) for p in people),
                "is_escort": bool(anchor) and any(D.same(doc, anchor, x) for x in V.escorts_of(v) + [p.get("escort") for p in people] if x)}

    STRANGER = "you take no part in that visit"

    def _stranger(self, doc: dict, actor: str, now: datetime) -> Refusal:
        """The refusal for a visit that does not exist and for one the actor has no part in: the same words and the
        same next step, without the names of its host, organiser or front office."""
        if self._sees_all(doc, actor, now):
            return Refusal("there is no such visit")
        return Refusal(self.STRANGER, [{"why": "the host, the organiser, an escort or the place's front office records this",
                                        "do": "ask whoever invited you or the front office of the place", "who": []}])

    def _may_act_on_visit(self, doc: dict, action: str, v: dict, actor: str) -> None:
        from keyclerk import policy_wasm
        host = self._person(doc, v["host"]) or {}
        rel = self._visit_actor(doc, v, actor)
        dec = policy_wasm.visits("act", {"action": action, "actor": rel, "visit": {"host_kind": host.get("kind")}})
        if not dec["allow"]:
            part = any(rel[k] for k in ("is_host", "is_organiser", "front_office", "steward", "is_party", "is_escort"))
            if not part and action != "register_visit":
                raise self._stranger(doc, actor, self.clock())
            staff = action in ("record_entry", "record_departure", "issue_badge", "return_badge", "register_on_site")
            byid = {x["place_id"]: x for x in doc.get("places", [])}
            fo = [a for pid in [v["place"], (byid.get(v["place"]) or {}).get("within")] for a in (byid.get(pid) or {}).get("front_office") or []]
            raise Refusal("; ".join(dec["reasons"]), [
                {"why": "the front office of the place does this" if staff
                 else "the host, the organiser or an escort of the visit does this",
                 "do": "ask them to record it on this desk", "who": self._who(doc, fo if staff else [v["host"], v["organiser"]])}])

    def _visit_of(self, doc: dict, body: dict, action: str, actor: str) -> tuple[dict, dict]:
        from keyclerk import visits as V
        v = V.visit(doc, guard.ident(body.get("visit_id"), "visit"))
        if v is None:
            raise self._stranger(doc, actor, self.clock())
        self._may_act_on_visit(doc, action, v, actor)            # before anything about its attendees
        p = V.party(doc, v, guard.ident(body.get("party"), "party"))
        if p is None:
            raise Refusal(f"{v['visit_id']} has no attendee {body.get('party')}")
        return v, p

    def _visit_event(self, doc: dict, v: dict, p: dict | None, kind: str, actor: str, now: datetime, **extra) -> dict:
        rec = {"event_id": self._next_id(doc, "visit_events", "VE", "event_id", self._reserved()), "visit_id": v["visit_id"],
               "kind": kind, "at": now, "by": actor, **{k: x for k, x in extra.items() if x is not None}}
        if p is not None:
            rec["party"] = p["party"]
        return rec

    def _party_name(self, doc: dict, p: dict) -> str:
        if "anchor" in p:
            return self._name(doc, p["anchor"]) or p["anchor"]
        return p.get("name") or p.get("label") or "unregistered guest"

    def _attendee(self, doc: dict, x, i: int, opens: datetime, closes: datetime) -> dict:
        """One attendee from a request: a registered person (anchor), someone invited by name, or an unregistered
        companion (a label)."""
        if not isinstance(x, dict):
            raise Refusal(f"attendee {i}: an anchor, a name or unregistered with a label")
        if x.get("anchor"):
            a = {"state": "registered", "anchor": self._anchor(x["anchor"], "attendee")}
            if self._person(doc, a["anchor"]) is None:
                raise Refusal(f"attendee {i} is not in the records: invite them by name, or add them as unregistered")
        elif x.get("unregistered"):
            a = {"state": "unregistered", "label": guard.text(x.get("label") or f"companion {i}", "label", 60)}
        elif x.get("name"):
            a = {"state": "invited", "name": guard.text(x["name"], "name", 80)}
        else:
            raise Refusal(f"attendee {i}: an anchor, a name or unregistered with a label")
        if x.get("organisation"):
            a["organisation"] = guard.text(x["organisation"], "organisation", 80)
        if x.get("expected"):
            t = guard.timestamp(x["expected"])
            if not opens <= t < closes:
                raise Refusal(f"attendee {i}: expected inside the visit window")
            a["expected"] = t
        if x.get("escort"):
            a["escort"] = self._anchor(x["escort"], "escort")
            if self._person(doc, a["escort"]) is None:
                raise Refusal(f"attendee {i}: the escort is not in the records")
        kit = []
        for k in (x.get("kit") or [])[:20]:
            c = k.get("count", 1) if isinstance(k, dict) else None
            if not isinstance(c, int) or isinstance(c, bool):
                raise Refusal(f"attendee {i}: kit is a class and a whole number")
            item = {"class": guard.text(k.get("class", ""), "kit class", 40), "count": c}
            if k.get("note"):
                item["note"] = guard.text(k["note"], "note", 80)
            kit.append(item)
        if kit:
            a["kit"] = kit
        return a

    def _build_visit(self, doc: dict, actor: str, body: dict, now: datetime) -> tuple[dict, str]:
        from keyclerk import policy_wasm
        from keyclerk import visits as V
        action = body["action"]
        if action == "register_visit":
            place = guard.text(body.get("place", ""), "place", 120)
            if place not in {p["place_id"] for p in doc.get("places", [])}:
                raise Refusal(f"there is no place {place}")
            host = self._anchor(body.get("host") or actor, "host")
            organiser = self._anchor(body.get("organiser") or actor, "organiser")
            escorts = [self._anchor(x, "escort") for x in (body.get("escorts") or [])[:20]]
            for a, what in [(host, "host"), (organiser, "organiser")] + [(x, "escort") for x in escorts]:
                if self._person(doc, a) is None:
                    raise Refusal(f"the {what} is not in the records")
            start, end = guard.timestamp(body.get("start")), guard.timestamp(body.get("end"))
            if not start < end or end <= now or start > now + timedelta(days=366):
                raise Refusal("the meeting starts before it ends, ends in the future and starts within a year")
            opens, closes = V.window(start, end)
            raw = body.get("attendees")
            if not isinstance(raw, list) or not raw:
                raise Refusal("name who comes: registered people, people invited by name, unregistered companions")
            people = []
            for i, x in enumerate(raw[:V.rules()["max_parties"]], 1):
                people.append({"party": f"P{i}", **self._attendee(doc, x, i, opens, closes)})
            ids = {str(i): a["party"] for i, a in enumerate(people, 1)} | {a["party"]: a["party"] for a in people}
            vehicles = []
            for i, x in enumerate((body.get("vehicles") or [])[:10], 1):
                try:
                    digest, tail = V.plate_digest(self._plate_key(), guard.text(x.get("plate", ""), "plate", 20))
                except ValueError as e:
                    raise Refusal(f"vehicle {i}: a plate has {e}") from None
                rec = {"vehicle": f"K{i}", "plate_digest": digest, "plate_tail": tail}
                if x.get("driver") is not None:
                    rec["driver"] = ids.get(str(x["driver"]), str(x["driver"]))
                for f, n in (("make", 40), ("model", 40), ("colour", 30)):
                    if x.get(f):
                        rec[f] = guard.text(x[f], f, n)
                vehicles.append(rec)
            zones = [guard.text(z, "zone", 120) for z in (body.get("zones") or [])[:10]]
            v = {"visit_id": self._next_id(doc, "visits", "V", "visit_id", self._reserved()), "place": place,
                 "host": host, "organiser": organiser, "purpose": guard.text(body.get("purpose", ""), "purpose", 300),
                 "start": start, "end": end, "opens": opens, "closes": closes, "attendees": people, "by": actor, "at": now}
            if escorts:
                v["escorts"] = escorts
            if zones:
                v["zones"] = zones
            if vehicles:
                v["vehicles"] = vehicles
            dlg = body.get("delegation")
            if isinstance(dlg, dict) and dlg.get("name"):
                v["delegation"] = {"name": guard.text(dlg["name"], "delegation", 80),
                                   **({"organisation": guard.text(dlg["organisation"], "organisation", 80)} if dlg.get("organisation") else {}),
                                   **({"contact": guard.text(dlg["contact"], "contact", 120)} if dlg.get("contact") else {})}
            self._may_act_on_visit(doc, action, v, actor)
            codes, extra = [], {**doc, "visits": doc.get("visits", []) + [v]}
            for p in people:                        # each registered guest gets a code (serial 1), kept as a digest
                if V.registered(p):
                    codes.append(self._visit_event({**extra, "visit_events": extra.get("visit_events", []) + codes}, v, p,
                                                   "qr-issued", actor, now, serial=1, qr=self._code_digest(v, p["party"], 1)))
            add = {"visits": [v]}
            if codes:
                add["visit_events"] = codes
            return add, f"register a visit to {place} hosted by {self._name(doc, host)} ({len(people)} attendees)"
        if action == "return_badge":
            bid = guard.ident(body.get("badge_id"), "badge")
            b = next((x for x in doc.get("badges", []) if x["badge_id"] == bid), None)
            if b is None:
                if self._sees_all(doc, actor, now):
                    raise Refusal("there is no such badge")
                raise self._stranger(doc, actor, now)
            v = V.visit(doc, b["visit_id"])
            self._may_act_on_visit(doc, action, v, actor)
            if V.returned(doc, b) is not None:
                raise Refusal("that badge was already returned")
            ev = self._visit_event(doc, v, V.party(doc, v, b["party"]), "badge-returned", actor, now, badge=bid)
            return {"visit_events": [ev]}, f"badge {b['kind']} ...{b['badge_tail']} returned"
        if action == "add_attendee":
            v = V.visit(doc, guard.ident(body.get("visit_id"), "visit"))
            if v is None:
                raise self._stranger(doc, actor, now)
            self._may_act_on_visit(doc, action, v, actor)
            if V.ended(v, now):
                raise Refusal("the visit has closed")
            if len(V.attendees(doc, v)) >= V.rules()["max_parties"]:
                raise Refusal(f"a visit has at most {V.rules()['max_parties']} attendees")
            a = self._attendee(doc, body.get("attendee"), 1, V._ts(v["opens"]), V._ts(v["closes"]))
            pid = V.next_party(doc, v)
            ev = self._visit_event(doc, v, {"party": pid}, "attendee-added", actor, now, attendee=a)
            add = [ev]
            if V.registered(a):
                code = self._code_digest(v, pid, 1)
                add.append(self._visit_event({**doc, "visit_events": doc.get("visit_events", []) + [ev]}, v, {"party": pid},
                                             "qr-issued", actor, now, serial=1, qr=code))
            return {"visit_events": add}, f"add {self._party_name(doc, a)} to {v['visit_id']}"
        code = None
        if action == "record_entry" and body.get("token"):        # the scanned code names the visit and the attendee
            pl = qr_mod.read(str(body["token"]))
            if pl is None:
                raise Refusal("this is not a KeyClerk visit code")
            body = {**body, "visit_id": pl["v"], "party": pl["p"], "presented": body.get("presented") or "qr"}
            code = str(body["token"])
        v, p = self._visit_of(doc, body, action, actor)
        st = V.state(doc, v, p["party"], now)
        who = self._party_name(doc, p)
        if action == "register_on_site":
            if V.registered(p):
                raise Refusal(f"{who} is registered already")
            anchor = self._anchor(body.get("anchor"), "anchor")
            if self._person(doc, anchor) is None:
                raise Refusal("that person is not in the records yet: they self-register first (a phone at the front "
                              "office will do), then the front office links them here")
            ev = self._visit_event(doc, v, p, "registered-on-site", actor, now, anchor=anchor)
            qr = self._visit_event({**doc, "visit_events": doc.get("visit_events", []) + [ev]}, v, p, "qr-issued", actor,
                                   now, serial=V.qr_serial(doc, v, p["party"]) + 1,
                                   qr=self._code_digest(v, p["party"], V.qr_serial(doc, v, p["party"]) + 1))
            return {"visit_events": [ev, qr]}, f"{who} registered at the front office as {self._name(doc, anchor)}"
        if action == "issue_badge":
            kind = body.get("kind")
            if kind not in V.BADGES:
                raise Refusal("kind: visitor or restricted")
            try:
                digest, tail = V.plate_digest(self._badge_key(), guard.text(body.get("badge", ""), "badge number", 40))
            except ValueError:
                raise Refusal("the badge number as printed on it: 2 to 12 letters and digits") from None
            until = min(V._ts(v["closes"]), guard.timestamp(body["until"]) if body.get("until") else V._ts(v["closes"]))
            b = {"badge_id": self._next_id(doc, "badges", "B", "badge_id", self._reserved()), "visit_id": v["visit_id"],
                 "party": p["party"], "kind": kind, "badge_digest": digest, "badge_tail": tail, "issued_by": actor,
                 "approved_by": [], "from": max(now, V._ts(v["opens"])), "to": until}
            if any(x["kind"] == kind and V.returned(doc, x, now) is None and V._ts(x["to"]) > now
                   for x in V.badges_of(doc, v["visit_id"], p["party"])):
                raise Refusal(f"{who} already holds a {kind} badge: take it back first")
            return {"badges": [b]}, f"a {kind.upper() if kind == 'restricted' else kind} badge ...{tail} for {who}"
        if action == "issue_qr":
            if not V.registered(p):
                raise Refusal("someone without an identity gets no code: they are signed in at the front office")
            if V.ended(v, now):
                raise Refusal("the visit has closed")
            n = V.qr_serial(doc, v, p["party"]) + 1
            ev = self._visit_event(doc, v, p, "qr-issued", actor, now, serial=n, qr=self._code_digest(v, p["party"], n))
            return {"visit_events": [ev]}, f"a new QR code for {who} (the old one stops working)"
        if action == "record_entry":
            presented = body.get("presented", "none")
            if presented not in V.PRESENTED:
                raise Refusal(f"presented: one of {', '.join(V.PRESENTED)}")
            zone = body.get("zone") or None
            if zone is not None and zone not in {z["zone_id"] for z in doc.get("zones", [])}:
                raise Refusal(f"there is no zone {zone}")
            qr = {"required": bool(V.rules()["qr_required"]), "valid": False, "problem": "no code was presented"}
            if code is not None:
                problem = self._code_problem(doc, code, now)
                qr.update(valid=not problem, problem=problem)
            vid_, vdig, vtail = None, None, None              # the vehicle they drive in: announced, or typed at the gate
            if body.get("vehicle_id"):
                vid_ = guard.ident(body["vehicle_id"], "vehicle")
                if not any(k["vehicle"] == vid_ for k in V.vehicles(v)):
                    raise Refusal(f"{v['visit_id']} announced no vehicle {vid_}")
            elif body.get("plate"):
                try:
                    vdig, vtail = V.plate_digest(self._plate_key(), guard.text(body["plate"], "plate", 20))
                except ValueError as e:
                    raise Refusal(f"a plate has {e}") from None
            driving = bool(body.get("vehicle")) or bool(vid_ or vdig)
            if driving and not (vid_ or vdig):                # the vehicle announced with this driver, when there is one
                own = [k["vehicle"] for k in V.vehicles(v) if k.get("driver") == p["party"]]
                vid_ = own[0] if len(own) == 1 else None
            dec = policy_wasm.visits("entry", V.entry_input(doc, v, p["party"], now, zone, presented, driving,
                                                            qr if presented == "qr" else None))
            if not dec["allow"]:
                steps = []
                if dec["front_office"]:
                    steps.append({"why": f"{who} needs " + (f"a {dec['badge']} badge" if dec["badge"] else "to be identified"),
                                  "do": "go to the front office" + (f" for a {dec['badge']} badge" if dec["badge"] else "")
                                  + "; it records the entry again", "who": []})
                raise Refusal(f"{who} may not enter: " + "; ".join(dec["reasons"]), steps)
            first = st["arrived"] is None
            ev = self._visit_event(doc, v, p, "arrived" if first else "entered", actor, now,
                                   checkpoint=guard.text(body["checkpoint"], "checkpoint", 80) if body.get("checkpoint") else None,
                                   zone=zone, presented=presented, vehicle=driving or None, vehicle_id=vid_,
                                   vehicle_digest=vdig, vehicle_tail=vtail,
                                   notify=sorted({v["host"], v["organiser"], *([p["escort"]] if p.get("escort") else [])}) if first else None,
                                   reason="escorted, temporary visitor badge" if dec["escort"] else None)
            return {"visit_events": [ev]}, f"{'arrival' if first else 'entry'} of {who} on {v['visit_id']}"
        if st["arrived"] is None:
            raise Refusal(f"{who} has not arrived yet")
        if action == "acknowledge_arrival":
            if st["acknowledged"]:
                raise Refusal("already acknowledged")
            return {"visit_events": [self._visit_event(doc, v, p, "acknowledged", actor, now)]}, f"acknowledge {who}'s arrival"
        if action == "confirm_guest":
            if st["confirmed"]:
                raise Refusal("already confirmed")
            if st["suspended"] or st["departed"]:
                raise Refusal("too late to confirm: the front office decides what happens next")
            return {"visit_events": [self._visit_event(doc, v, p, "confirmed", actor, now)]}, f"confirm {who} is with the host"
        # record_departure
        if st["departed"]:
            raise Refusal("already left")
        return {"visit_events": [self._visit_event(doc, v, p, "left", actor, now)]}, f"departure of {who} from {v['visit_id']}"

    def _qr(self):
        from keyclerk.qr import QrKey
        if getattr(self, "_qr_key", None) is None:
            self._qr_key = QrKey(self.store.path)
        return self._qr_key

    def _code(self, v: dict, pid: str, serial: int) -> str:
        """A party's code with this serial: signatures are deterministic, so it is made again, never stored."""
        from keyclerk import visits as V
        return self._qr().sign(v["visit_id"], pid, serial, V._epoch(v["closes"]))

    def _code_digest(self, v: dict, pid: str, serial: int) -> str:
        return qr_mod.digest(self._code(v, pid, serial))

    def _code_problem(self, doc: dict, token: str, now: datetime) -> str:
        """Why a code does not count now (online: signature, expiry, the latest serial for a registered party), or ""."""
        from keyclerk import visits as V
        pl, why = qr_mod.verify(self._qr().public, token, int(now.timestamp()))
        if pl is None:
            return why
        v = V.visit(doc, pl["v"])
        p = V.party(doc, v, pl["p"]) if v else None
        if not V.registered(p):
            return "the code names no registered guest of a known visit"
        if pl["n"] != V.qr_serial(doc, v, p["party"], now):
            return "a newer code was issued; this one no longer works"
        return ""

    def visit_qr(self, who: dict, vid: str, pid: str) -> dict:
        """A guest's current QR code, for the guest themselves, the host or the organiser: the code, the link it opens
        and the image. Every look is logged."""
        import base64
        import io
        import segno
        from keyclerk import visits as V
        doc, now = self.store.load(), self.clock()
        actor = self._actor(doc, who)
        v = V.visit(doc, guard.ident(vid, "visit"))
        p = V.party(doc, v, guard.ident(pid, "party")) if v else None
        if v is None or p is None or not self._sees_visit(doc, who, v, now):
            raise PermissionError("you may see the QR code of your own visit, or of a visit you host or organise")
        try:
            self._may_act_on_visit(doc, "issue_qr", v, actor)
        except Refusal:
            raise PermissionError("a guest's code is for the guest themselves, the host and the organiser") from None
        n = V.qr_serial(doc, v, p["party"], now)
        if n == 0:
            raise Refusal("no code was issued for this party", [{"why": "an unregistered passenger gets no code",
                                                                  "do": "they are signed in at the front office", "who": []}])
        token = self._code(v, p["party"], n)
        url = f"{self.public_base}/#/scan/{token}"
        buf = io.BytesIO()
        segno.make(url, error="m").save(buf, kind="svg", scale=5, border=2, dark="#1F0E36", light="#ffffff", xmldecl=False)
        self.store.log_view({"at": now, "viewer": actor, "subject": f"{v['visit_id']}/{p['party']} qr", "moment": now, "nodes": 1})
        return {"visit_id": v["visit_id"], "party": p["party"], "serial": n, "until": _iso(V._ts(v["closes"])),
                "token": token, "url": url, "image": "data:image/svg+xml;base64," + base64.b64encode(buf.getvalue()).decode()}

    def qr_key(self) -> dict:
        """The public half of the QR key, for checkpoints that check codes offline (signature and expiry only)."""
        return self._qr().published()

    def scan(self, token: str) -> dict:
        """What anyone who scans a guest's code with a phone learns: yes or no, and until when; checked online now,
        decided by visits.rego (unescorted). Nothing else: no name, no purpose, no host. Every scan is logged."""
        from keyclerk import policy_wasm
        from keyclerk import visits as V
        doc, now = self.store.load(), self.clock()
        pl = qr_mod.read(token)
        problem = self._code_problem(doc, token, now) if pl else "not a code"
        v = V.visit(doc, pl["v"]) if pl else None
        p = V.party(doc, v, pl["p"]) if v else None
        if v is None or p is None:
            dec = {"unescorted": False, "until": None}
        else:
            st = V.state(doc, v, p["party"], now)
            dec = policy_wasm.visits("unescorted", {
                "now": int(now.timestamp()), "code": {"valid": not problem},
                "visit": {"opens": V._epoch(v["opens"]), "closes": V._epoch(v["closes"])},
                "party": {"registered": V.registered(p), "arrived": st["arrived"] is not None, "suspended": st["suspended"],
                          "departed": st["departed"]}})
        self.store.log_view({"at": now, "viewer": "phone-scan", "subject": f"{pl['v']}/{pl['p']}" if pl else "not a code",
                             "moment": now, "nodes": int(bool(dec["unescorted"]))})
        until = dec.get("until")
        return {"unescorted": bool(dec["unescorted"]), "checked": "online", "at": _iso(now),
                "until": _iso(datetime.fromtimestamp(until, timezone.utc)) if until else None}

    def tick(self) -> list[dict]:
        try:
            self.edge_silence()
        except Exception as e:   # noqa: BLE001 - the visit timers still run
            sys.stderr.write(f"keyclerk.desk: edge silence check: {type(e).__name__}\n")
        try:
            self.remind_pending()
        except Exception as e:   # noqa: BLE001 - retried at the next tick; the visit timers still run
            sys.stderr.write(f"keyclerk.desk: approval reminders: {type(e).__name__}\n")
        return self._tick_visits()

    REMINDERS = (("waiting", "approval_waiting"), ("expiring", "change_expiring"), ("escalated", "approval_escalated"))

    def remind_pending(self) -> list[dict]:
        """Approvers are reminded, never handed an action (decision 0030 point 2): for each pending change the desk
        writes, once each, an approval_waiting line when it first sees the change, change_expiring when it has less than
        approvals.remind.expiring_hours left, and approval_escalated when it has waited approvals.remind.
        escalate_after_hours (then the root and the security officer are named too). Each line names the change and
        the approvers it waits for, and carries no link, button or code that approves: the approver acts in the desk
        after signing in. The deployment routes the lines (SOAR webhooks, keyclerk.soar) to mail or chat; KeyClerk
        holds no mail credential. Returns the lines written."""
        from keyclerk import config
        cfg = ((config.current() or {}).get("approvals") or {}).get("remind") or {}
        expiring, escalate = cfg.get("expiring_hours", 24), cfg.get("escalate_after_hours", 72)
        out = []
        with self.lock:
            doc, now = self.store.load(), self.clock()
            pend, rev, changed = self.store.pending(), self.store.revision(), False
            for cid, p in sorted(pend.items(), key=lambda kv: kv[1]["at"])[:MAX_PENDING]:
                at = guard.timestamp(p["at"])
                ends = at + timedelta(days=PENDING_DAYS)
                if now >= ends:
                    continue                                  # expired: nothing left to remind of
                done = p.setdefault("reminded", [])
                due = [k for k, _ in self.REMINDERS if k not in done and (
                    k == "waiting" or (k == "expiring" and now >= ends - timedelta(hours=expiring))
                    or (k == "escalated" and now >= at + timedelta(hours=escalate)))]
                if not due:
                    continue
                if p.get("waiting_rev") != rev or p.get("waiting_for") is None:
                    p["waiting_for"] = self._waiting_for(doc, p)
                    p["waiting_rev"] = rev
                own = list(p.get("reasons") or []) == [SIGN_OWN]   # 0.30 review B8: only the proposer can sign it
                for k in due:
                    who = [p["actor"]] if own else list(p["waiting_for"])
                    if k == "escalated" and not own:
                        who = list(dict.fromkeys(who + [x for x in (D.root_at(doc, now),
                                                                     (doc.get("root") or {}).get("officer")) if x]))
                    out.append(self.store.note({"change_id": cid, "action": dict(self.REMINDERS)[k], "actor": None,
                                                "outcome": "reminder", "records": {}, "reasons": [],
                                                "summary": f"{dict(self.REMINDERS)[k].replace('_', ' ')}: {cid}",
                                                "approvers": who, "waiting_since": p["at"], "ends": _iso(ends)}))
                    done.append(k)
                    changed = True
            if changed:
                self.store.save_pending(pend)
        return out

    def _tick_visits(self) -> list[dict]:
        """The visit timers: the steps visits.rego finds due now (a reminder, then a suspension that is flagged for the
        officer), each re-checking its reason; written as events by the engine's own schedule."""
        from keyclerk import policy_wasm
        from keyclerk import visits as V
        with self.lock:
            doc, now = self.store.load(), self.clock()
            self._erase_expired(doc, now)
            doc = self.store.load()
            if not doc.get("visits"):
                return []
            due = policy_wasm.visits("timers", V.timer_input(doc, now))
            if not due:
                return []
            recs = []
            for d in due:
                v = V.visit(doc, d["visit_id"])
                p = V.party(doc, v, d["party"])
                ev = self._visit_event({**doc, "visit_events": doc.get("visit_events", []) + recs}, v, p,
                                       "reminded" if d["step"] == "remind" else "suspended", V.TIMER, now, reason=d["reason"],
                                       notify=sorted({v["host"], v["organiser"]} | ({(doc.get("root") or {}).get("officer")}
                                                                                 if d["step"] == "suspend" else set()) - {None}))
                recs.append(ev)
            add = {"visit_events": recs}
            outcome, reasons, cand = self._evaluate(doc, add)
            entry = {"change_id": "C-" + secrets.token_hex(6), "action": "visit_timer",
                     "summary": "; ".join(f"{r['kind']} {r['party']} on {r['visit_id']}" for r in recs), "actor": V.TIMER,
                     "records": _jsonable(add), "outcome": outcome, "reasons": reasons}
            if outcome == "applied":
                self._commit(cand, entry)
            else:                                   # a reminder or a suspension that did not happen: an alarm
                from keyclerk import metrics
                self.store.note(entry)
                metrics.inc("keyclerk_timer_refused_total")
                print(f"visit timers: refused, {guard.safe_for_log('; '.join(reasons), 300)}", flush=True)
            return recs

    def _sees_visit(self, doc: dict, who: dict, v: dict, now: datetime, sees_all: bool | None = None) -> bool:
        from keyclerk import policy_wasm
        a = who.get("anchor")
        if sees_all is None:
            sees_all = bool(self._scope(doc, who, now)["all"])
        facts = {**self._visit_actor(doc, v, a), "all": sees_all}
        return bool(policy_wasm.visits("see", {"viewer": facts}))

    def _guest_only(self, doc: dict, v: dict, me: str | None, sees_all: bool) -> set[str] | None:
        """The parties that are the viewer's own when the viewer takes part only as a guest (decision 0009, amended for
        review C5): such a viewer sees the other guests' names and nothing else about them. None for everyone with a
        wider part in the visit, who see it whole."""
        from keyclerk import visits as V
        if sees_all or not me:
            return None
        rel = self._visit_actor(doc, v, me)
        if not rel["is_party"] or any(rel[k] for k in ("is_host", "is_organiser", "front_office", "steward", "is_escort")):
            return None
        return {p["party"] for p in V.attendees(doc, v) if D.same(doc, me, p.get("anchor"))}

    def _visit_summary(self, doc: dict, v: dict, now: datetime, me: str | None, own: set[str] | None = None) -> dict:
        from keyclerk import visits as V
        people = V.attendees(doc, v, now)
        states = {p["party"]: V.state(doc, v, p["party"], now) for p in people}
        mine = bool(me) and (D.same(doc, me, v["host"]) or D.same(doc, me, v["organiser"]))
        todo = [p for p, s in states.items() if mine and s["arrived"] and not (s["departed"] or s["suspended"])
                and not (s["acknowledged"] and s["confirmed"])]
        when = "upcoming" if now < V._ts(v["opens"]) else "closed" if V.ended(v, now) else "open"
        return {"visit_id": v["visit_id"], "place": v["place"],
                "place_name": next((p.get("name") for p in doc.get("places", []) if p["place_id"] == v["place"]), None) or v["place"],
                "host": v["host"], "host_name": self._name(doc, v["host"]), "organiser": v["organiser"],
                "organiser_name": self._name(doc, v["organiser"]), "purpose": v["purpose"],
                "start": _iso(V._ts(v["start"])), "end": _iso(V._ts(v["end"])), "opens": _iso(V._ts(v["opens"])),
                "closes": _iso(V._ts(v["closes"])), "when": when,
                "parties": len(people), "unregistered": sum(1 for p in people if not V.registered(p)),
                "arrived": sum(1 for s in states.values() if s["arrived"]),
                "delegation": (v.get("delegation") or {}).get("name"),
                "vehicles": [f"{k.get('colour', '')} {k.get('make', '')} {k.get('model', '')} ...{k['plate_tail']}".strip()
                             for k in v.get("vehicles") or [] if own is None or k.get("driver") in own],
                "suspended": sum(1 for s in states.values() if s["suspended"]), "waiting_for_me": len(todo)}

    def visits(self, who: dict) -> list[dict]:
        doc, now = self.store.load(), self.clock()
        self._may_read(doc, who)
        sees_all = bool(self._scope(doc, who, now)["all"])          # once per request, not once per visit
        out = [self._visit_summary(doc, v, now, who.get("anchor"), self._guest_only(doc, v, who.get("anchor"), sees_all))
               for v in doc.get("visits", []) if self._sees_visit(doc, who, v, now, sees_all)]
        return sorted(out, key=lambda x: x["start"], reverse=True)

    def _erase_expired(self, doc: dict, now: datetime) -> list[str]:
        """Visits closed longer ago than visits.retention_days are erased: their files go, the log keeps their ids."""
        from keyclerk import visits as V
        keep = timedelta(days=int(V.rules()["retention_days"]))
        held = set(self.store.visit_ids())
        old = [v["visit_id"] for v in doc.get("visits", []) if v["visit_id"] in held
               and guard.timestamp(v["closes"]) + keep < now if isinstance(v.get("closes"), str)]
        old += [v["visit_id"] for v in doc.get("visits", []) if v["visit_id"] in held
                and isinstance(v.get("closes"), datetime) and v["closes"] + keep < now]
        if old:
            self.store.erase_visits(sorted(set(old)), {
                "change_id": "C-" + secrets.token_hex(6), "action": "visit_erased", "actor": V.TIMER, "outcome": "applied",
                "summary": f"{len(set(old))} visit(s) erased after {keep.days} days", "records": {}, "reasons": []})
        return sorted(set(old))

    def visit_detail(self, who: dict, vid: str, at: str | None = None) -> dict:
        """One visit at a moment: who comes with what, the timeline, each party's state and what the gate would say
        now, and what this person may do on it. Every look is logged."""
        from keyclerk import policy_wasm
        from keyclerk import visits as V
        doc, now = self.store.load(), self.clock()
        self._may_read(doc, who)
        t = now if at in (None, "") else guard.timestamp(at)
        v = V.visit(doc, guard.ident(vid, "visit"))
        if v is None or not self._sees_visit(doc, who, v, now):     # the same answer either way: no existence oracle
            raise PermissionError("you may see visits you host or organise, visits to a place whose front office or "
                                  "steward you are, and your own; a viewer or the root sees all")
        a = who.get("anchor")
        own = self._guest_only(doc, v, a, bool(self._scope(doc, who, now)["all"]))
        kit = {k["class"]: k["name"] for k in V.rules()["kit_classes"]}
        parties = []
        for p in V.attendees(doc, v, t):
            if own is not None and p["party"] not in own:                # another guest: the name only
                parties.append({"party": p["party"], "name": self._party_name(doc, p)})
                continue
            st = V.state(doc, v, p["party"], t)
            shown = [e["presented"] for e in V.events(doc, v["visit_id"], t) if e.get("party") == p["party"] and e.get("presented")]
            serial = V.qr_serial(doc, v, p["party"], t)               # the preview assumes the guest's current code
            gate = policy_wasm.visits("entry", V.entry_input(doc, v, p["party"], t, None,   # as they last showed, or first time
                                                             shown[-1] if shown else ("qr" if V.registered(p) else "none"), False,
                                                             {"required": bool(V.rules()["qr_required"]), "valid": serial > 0,
                                                              "problem": "" if serial else "no code was issued"}))
            acts = [x for x in ("record_entry", "register_on_site", "issue_badge", "acknowledge_arrival", "confirm_guest",
                                "record_departure")
                    if a and self._person(doc, a) is not None
                    and policy_wasm.visits("act", {"action": x, "actor": self._visit_actor(doc, v, a), "visit": {}})["allow"]
                    and (x in ("record_entry", "issue_badge", "register_on_site") or st["arrived"] is not None)
                    and not (x == "register_on_site" and V.registered(p))
                    and not (x == "issue_badge" and (st["suspended"] or st["departed"]))
                    and not (x == "acknowledge_arrival" and st["acknowledged"])
                    and not (x == "confirm_guest" and (st["confirmed"] or st["suspended"] or st["departed"]))
                    and not (x == "record_departure" and st["departed"])]
            arrival = next((e for e in V.events(doc, v["visit_id"], t) if e.get("party") == p["party"] and e["kind"] == "arrived"), None)
            parties.append({"party": p["party"], "state": p["state"], "registered": V.registered(p),
                            "anchor": p.get("anchor"), "name": self._party_name(doc, p), "organisation": p.get("organisation"),
                            "expected": _iso(V._ts(p["expected"])) if p.get("expected") else None,
                            "escort": self._name(doc, p["escort"]) if p.get("escort") else None,
                            "kit": [{"class": i["class"], "name": kit.get(i["class"], i["class"]), "count": i["count"],
                                     "note": i.get("note")} for i in p.get("kit") or []],
                            "came": None if not arrival else "on foot" if not arrival.get("vehicle")
                            else "vehicle " + arrival["vehicle_id"] if arrival.get("vehicle_id")
                            else "vehicle ..." + arrival["vehicle_tail"] if arrival.get("vehicle_tail") else "a vehicle",
                            "arrived": _iso(st["arrived"]) if st["arrived"] else None,
                            **{k: st[k] for k in ("acknowledged", "confirmed", "suspended", "departed")},
                            "gate": gate, "last_presented": shown[-1] if shown else None, "actions": acts if t == now else [],
                            "qr": V.qr_serial(doc, v, p["party"], t) > 0 and t == now and bool(a)
                            and policy_wasm.visits("act", {"action": "issue_qr", "actor": self._visit_actor(doc, v, a),
                                                           "visit": {}})["allow"]})
        line = []
        for x in V.timeline(doc, v, t):
            if own is not None and x.get("party") and x["party"] not in own:   # another guest's gate times
                continue
            item = {k: (_iso(V._ts(val)) if k == "at" else val) for k, val in x.items()
                    if k in ("at", "kind", "party", "text", "by", "checkpoint", "zone", "presented", "vehicle", "notify",
                             "vehicle_id", "vehicle_tail")}
            if "by" in item:
                item["by_name"] = "timer" if item["by"] == V.TIMER else self._name(doc, item["by"])
            line.append(item)
        self.store.log_view({"at": now, "viewer": a or "viewer-role", "subject": v["visit_id"], "moment": t,
                             "nodes": len(parties)})
        return {**self._visit_summary(doc, v, t, a, own), "at": _iso(t), "zones": v.get("zones") or [],
                "escorts": [self._name(doc, x) or x for x in V.escorts_of(v)], "delegation_detail": v.get("delegation"),
                "may_add": t == now and bool(a) and self._person(doc, a) is not None
                and policy_wasm.visits("act", {"action": "add_attendee", "actor": self._visit_actor(doc, v, a), "visit": {}})["allow"],
                "parties": parties, "vehicles_detail": [{**{k: x.get(k) for k in ("vehicle", "make", "model", "colour", "plate_tail")},
                                                         "driver": next((q["name"] for q in parties if q["party"] == x.get("driver")), None)}
                                                        for x in V.vehicles(v) if own is None or x.get("driver") in own],
                "kit": [{**i, "with": q["name"]} for q in parties for i in q.get("kit") or []],   # others' kit is not shown to a guest
                "timeline": line,
                "badges": [{"badge_id": b["badge_id"], "party": b["party"],
                            "holder": next((q["name"] for q in parties if q["party"] == b["party"]), b["party"]),
                            "kind": b["kind"], "tail": b["badge_tail"], "issued_by": self._name(doc, b["issued_by"]),
                            "second": [self._name(doc, x) for x in b.get("approved_by") or []],
                            "from": _iso(V._ts(b["from"])), "to": _iso(V._ts(b["to"])),
                            "returned": _iso(V.returned(doc, b, t)) if V.returned(doc, b, t) else None,
                            "may_return": t == now and V.returned(doc, b, t) is None and bool(a)
                            and policy_wasm.visits("act", {"action": "return_badge", "actor": self._visit_actor(doc, v, a),
                                                           "visit": {}})["allow"]}
                           for b in V.badges_of(doc, v["visit_id"]) if own is None or b["party"] in own]}

    def changes(self, who: dict) -> dict:
        doc, now = self.store.load(), self.clock()
        self._may_read(doc, who)
        a = who.get("anchor")
        sc = self._scope(doc, who, now)
        pend, refresh = [], 3
        for cid, p in sorted(self.store.pending().items(), key=lambda kv: kv[1]["at"])[:MAX_PENDING]:
            gave = bool(a) and any(D.same(doc, a, x) for x in p.get("approvals", []))
            if not (sc["all"] or gave or self._sees_entry(doc, sc, p) or (bool(a) and self._counts_cached(doc, a, cid, p))):
                continue
            expired = guard.timestamp(p["at"]) < now - timedelta(days=PENDING_DAYS)
            mine = bool(a) and D.same(doc, a, p["actor"])
            given = bool(a) and any(D.same(doc, a, x) for x in p.get("approvals", []))
            if p.get("waiting_rev") != self.store.revision() and refresh > 0 and self.lock.acquire(blocking=False):
                try:                                       # a few stale answers refreshed per request, never all at once
                    refresh -= 1
                    p["waiting_for"] = self._waiting_for(doc, p)
                    p["waiting_rev"] = self.store.revision()
                    stored = self.store.pending()
                    if cid in stored:
                        stored[cid].update(waiting_for=p["waiting_for"], waiting_rev=p["waiting_rev"])
                        self.store.save_pending(stored)
                finally:
                    self.lock.release()
            groups = {r.get("group") for kind in ("memberships", "delegations") for r in p["records"].get(kind, [])}
            waiting = list(p.get("waiting_for") or [])
            shown = sc["all"] or bool(a) and (D.same(doc, a, p["actor"]) or any(D.same(doc, a, x) for x in waiting)
                                              or bool(groups & sc.get("manage", set()))
                                              or self._counts_cached(doc, a, cid, p))    # capped list: ask the engine
            pend.append({"change_id": cid, "summary": p["summary"], "action": p["action"], "actor": p["actor"],
                         "waiting_for": self._who(doc, waiting) if shown else [],
                         "needs": list(dict.fromkeys(remedies.match(r)[0] for r in p["reasons"]))[:5],
                         "actor_name": self._name(doc, p["actor"]), "at": p["at"], "reasons": p["reasons"],
                         "expired": expired, "approvals": p.get("approvals", []),
                         "what": self._what(doc, p["records"]),
                         "approval_names": [self._name(doc, x) for x in p.get("approvals", [])],
                         "can_approve": bool(a) and not mine and not given and not expired and self._counts_cached(doc, a, cid, p),
                         "can_sign": mine and bool(p.get("needs_proposer")) and not expired,
                         "can_withdraw": mine or (bool(a) and D.same(doc, a, D.root_at(doc, now)))})
        log = [{**e, "actor_name": self._name(doc, e.get("actor")), "approver_name": self._name(doc, e.get("approved_by"))}
               for e in reversed(self.store.log()) if self._sees_entry(doc, sc, e)]
        return {"pending": pend, "log": log}

    def _counts(self, doc: dict, approver: str, p: dict) -> bool:
        """Whether this person's approval would complete the change or add one of the keys it still needs."""
        if self._person(doc, approver) is None:
            return False
        given = p.get("approvals", [])
        outcome, reasons, _ = self._evaluate(doc, self._with_approvals(p["records"], [*given, approver]))
        if outcome == "applied":
            return True
        before = _bare(self._evaluate(doc, self._with_approvals(p["records"], given))[1])
        return outcome == "pending" and bool(before - _bare(reasons))

    def note_console_grants(self) -> int:
        """Privileged roles granted in the broker outside KeyClerk, as the reconciler found them (decision 0030 point
        3): each noted once in the activity log, so it reaches the security officer and the SIEM signed in the chain.
        Report-only: KeyClerk never touches what it did not create. Returns how many were new."""
        f = (self.broker_state / "runs.jsonl") if self.broker_state else None
        if not f or not f.exists():
            return 0
        seen_f = self.store.path / "console-grants-noted.json"
        try:
            seen = json.loads(seen_f.read_text(encoding="utf-8")) if seen_f.exists() else []
        except ValueError:
            seen = []
        new = 0
        for line in guard.read_bounded(f).splitlines()[-50:]:
            try:
                r = guard.load_json_bytes(line.encode(), "run")
            except guard.InputRejected:
                continue
            for x in (r.get("console_grants") or []) if isinstance(r, dict) else []:
                if not isinstance(x, dict) or not isinstance(x.get("event"), str) or x["event"] in seen:
                    continue
                roles = [str(v)[:120] for v in (x.get("roles") or [])][:20]
                self.store.note({"change_id": "C-" + secrets.token_hex(6), "action": "console_grant", "actor": None,
                                 "outcome": "finding", "records": {}, "reasons": [],
                                 "summary": f"privileged roles granted outside KeyClerk: {', '.join(roles)}"[:300],
                                 "console_grant": {k: str(x.get(k))[:200] for k in (
                                     "subject_kind", "subject", "subject_name", "by_user", "by_name", "by_client", "from",
                                     "at_ms", "exact") if x.get(k) is not None} | {"roles": roles}})
                seen.append(x["event"])
                new += 1
        if new:
            _atomic(seen_f, json.dumps(seen[-5000:]).encode("utf-8"))
        return new

    def broker(self, who: dict) -> dict:
        doc = self.store.load()
        self._may_read(doc, who)
        sc = self._scope(doc, who, self.clock())
        if not sc["all"] and not sc["manage"]:
            raise PermissionError("the reconciler's runs are for people who manage a group, a viewer and the root")
        runs, manual = [], []
        f = (self.broker_state / "runs.jsonl") if self.broker_state else None
        if f and f.exists():
            for line in guard.read_bounded(f).splitlines()[-20:]:
                try:
                    r = guard.load_json_bytes(line.encode(), "run")
                except guard.InputRejected:
                    r = {"error": "an unreadable run line"}
                if isinstance(r, dict):
                    for x in r.get("findings") or []:      # memberships added by hand in the broker, and by whom
                        if not (isinstance(x, dict) and x.get("why") == "added by hand in the broker"):
                            continue
                        gid = str(x.get("group", "")).removeprefix(D.GROUP_PREFIX)
                        if sc["all"] or gid in sc["manage"]:
                            manual.append({"at": r.get("at"), "group": str(x.get("group", ""))[:200],
                                           "member": str(x.get("anchor", ""))[:256],
                                           "member_name": self._name(doc, x.get("anchor")),
                                           "by": str(x.get("by_name") or x.get("by_user") or "unknown")[:120],
                                           "client": str(x.get("by_client") or "")[:120]})
                    runs.append({k: (len(v) if isinstance(v, list) else v) for k, v in r.items()
                                 if k in ("at", "applied", "desired", "observed_before", "add", "remove", "findings",
                                          "failed", "refused", "error", "alert", "seconds", "intrusions_removed")})
        grants = [{"at": e.get("at"), **(e.get("console_grant") or {})} for e in self.store.log(200)
                  if e.get("action") == "console_grant"] if sc["all"] else []    # the security officer, a viewer, the root
        return {"revision": self.store.revision(), "observed": len(self._observed()), "runs": list(reversed(runs)),
                "log_intact": not self.store.verify_log(), "manual_changes": list(reversed(manual))[:50],
                "console_grants": list(reversed(grants))[:50]}


for _name, _fn in list(vars(Desk).items()):          # every public method a person calls: who, then the rest
    if callable(_fn) and not _name.startswith("_") and getattr(_fn, "__code__", None)             and _fn.__code__.co_varnames[1:2] == ("who",):
        setattr(Desk, _name, _inward_who(_fn))
