# SPDX-License-Identifier: EUPL-1.2
"""The home's side of the lobby (decision 0036, answer Q3): sign the manifest, pull sealed requests, open and check
them, acknowledge them, publish statuses. The lobby itself is the Go service `cmd/keyclerk-lobby`; this module and
`go/kccanon` agree byte for byte through tests/conformance/lobby-crypto.json.

The home trusts nothing the lobby says unless the lobby's pinned key signed it, and checks every field of every
attestation against what it published itself (points 30 and 31). A request that fails a check is acknowledged as
failed and never acted on.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from keyclerk import edge, relay

MANIFEST = "kc-lobby-manifest-v1"
FETCH = "kc-lobby-fetch-v1"
ACK = "kc-lobby-ack-v1"
STATUS = "kc-lobby-status-v1"
ANSWER = "kc-lobby-answer-v1"
ATTEST = "kc-lobby-attest-v1"
KINDS = {"access", "data_protection", "partner_report", "withdraw", "remind"}
LANGS = {"en", "nl", "fr"}
STATES = {"received", "in_review", "needs_evidence", "approved", "refused", "withdrawn", "ask_again", "expired",
          "answered"}                     # answered: a data-protection request or a partner report handled (review L15)
WHO = {"", "you", "organisation", "team", "sponsor"}                     # who acts next (decision 0036 point 47)
WARN_SKEW = timedelta(minutes=2)    # point 22: alert above two minutes of lobby clock skew, refuse above five
MAX_SKEW = timedelta(minutes=5)
B64URL = re.compile(r"[A-Za-z0-9_-]*")


class LobbyRefusal(Exception):
    """The lobby refused a call, with its code (point 33), or its answer failed the home's checks."""

    def __init__(self, code: str, text: str):
        super().__init__(f"{code}: {text}")
        self.code, self.text = code, text


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _stamp(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _b64url_strict(s) -> bytes:
    """Unpadded, canonical base64url only (relay.b64d is lenient; adversarial review 5d)."""
    if not isinstance(s, str) or not B64URL.fullmatch(s) or len(s) > 16384 or len(s) % 4 == 1:
        raise ValueError("not unpadded base64url")
    raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if relay.b64e(raw) != s:
        raise ValueError("not canonical base64url")
    return raw


def enc_public(private: bytes) -> tuple[str, str]:
    """The home's encryption key as the manifest carries it, and its key id (first 16 hex of its SHA-256)."""
    raw = X25519PrivateKey.from_private_bytes(private).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return relay.b64e(raw), hashlib.sha256(raw).hexdigest()[:16]


@dataclass
class Request:
    """One opened, checked request: what the home acts on."""
    reference: str
    kind: str
    entry: str
    address: str
    fields: dict
    checked_at: datetime
    deadline: datetime | None
    method: str
    sequence: int
    digest: str                      # what the acknowledgement names
    lang: str = "en"                 # the requester's language: answer in it (decision 0036 point 42)

    @property
    def notify(self) -> bool:
        """The requester asked to be mailed when the status changes (decision 0036 point 49): the home mails them."""
        return self.fields.get("notify") == "yes"


def withdrawal_applies(withdrawal: Request, original: Request | None) -> bool:
    """Whether a withdrawal may end the request it names (decision 0036 point 40, #27): only one confirmed from the
    original request's own address (case-folded), for a request of this home that is itself not a withdrawal or a
    reminder. The lobby already refuses another address for references it tagged; this check also covers older ones
    and a lobby that does not. A withdrawal that does not apply changes nothing: keep the request, record the attempt."""
    if withdrawal.kind != "withdraw" or original is None or original.kind in ("withdraw", "remind"):
        return False
    if withdrawal.fields.get("reference") != original.reference:
        return False
    return bool(original.address) and withdrawal.address.strip().casefold() == original.address.strip().casefold()


@dataclass
class PullResult:
    requests: list[Request] = field(default_factory=list)
    failed: list[tuple[str, str]] = field(default_factory=list)   # (digest, why): acknowledged as failed
    alerts: list[str] = field(default_factory=list)               # for the home's operators
    duplicates: list[str] = field(default_factory=list)           # digests seen before: acknowledge as opened
    pending: dict = field(default_factory=dict)                   # the pull's new position, saved by commit()


class LobbyHome:
    """A home's client of one lobby. `enc_keys` maps key id to X25519 private key: the current one first, older ones
    kept until every request sealed to them is past its deadline (point 34)."""

    def __init__(self, home_id: str, sign_key: Ed25519PrivateKey, enc_keys: list[bytes], lobby_public_hex: str,
                 lobby_url: str, state_path: Path, opener=None, clock=_now):
        self.home, self.key, self.lobby_hex = home_id, sign_key, lobby_public_hex
        self.lobby_id = edge.key_id(lobby_public_hex)
        self.url = lobby_url.rstrip("/")
        self.keys = {enc_public(k)[1]: k for k in enc_keys}
        self.current_enc = enc_public(enc_keys[0])
        self.state_path = Path(state_path)
        self.opener = opener or urllib.request.build_opener()   # honours the standard proxy variables (point 18)
        self.clock = clock
        self.state = self._load()
        self.state.setdefault("lobby_pins", [lobby_public_hex])
        if self.state.get("lobby_current"):                      # after a rollover this home already followed
            self.lobby_hex = self.state["lobby_current"]
            self.lobby_id = edge.key_id(self.lobby_hex)

    # -- state ---------------------------------------------------------------------------------------------------
    def _load(self) -> dict:
        try:
            return json.loads(self.state_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {"serial": 0, "digest": "", "cursor": 0, "last_seq": 0, "seen": [], "status_serials": {}}

    def _save(self) -> None:
        self.state["seen"] = self.state["seen"][-5000:]
        d = self.state_path.parent
        d.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".lobby-home-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(self.state, f, sort_keys=True)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.state_path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    # -- transport -----------------------------------------------------------------------------------------------
    def _post(self, path: str, sealed: dict, nonce: str | None) -> dict:
        req = urllib.request.Request(self.url + path, data=json.dumps(sealed).encode("utf-8"), method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            with self.opener.open(req, timeout=30) as r:
                ans = json.loads(r.read())
        except urllib.error.HTTPError as e:            # an unsigned answer: its code only, never its words (L14)
            try:
                body = json.loads(e.read())
            except ValueError:
                body = {}
            code = body.get("refusal") if isinstance(body, dict) else None
            if not (isinstance(code, str) and re.fullmatch(r"[a-z0-9_]{1,40}", code)):
                code = f"http_{e.code}"
            raise LobbyRefusal(code, "") from None
        return self._answer(ans, nonce)

    def _answer(self, ans: dict, nonce: str | None) -> dict:
        """A lobby answer counts only signed by the pinned lobby key, for this home, with the call's nonce and a lobby
        time within five minutes of ours (points 17, 22, 30)."""
        obj, signer = None, None
        for pin in self.state["lobby_pins"]:                    # during a rollover both keys are pinned (point 34)
            try:
                obj, signer = edge.unseal(ans, pin, ANSWER), pin
                break
            except ValueError:
                continue
        if obj is None:
            raise LobbyRefusal("bad_answer", "the answer is not signed by a pinned lobby key")
        if obj.get("lobby") != edge.key_id(signer) or obj.get("home") != self.home:
            raise LobbyRefusal("bad_answer", "the answer is for another lobby or home")
        if nonce is not None and obj.get("nonce") != nonce:
            raise LobbyRefusal("bad_answer", "the answer does not echo this call's nonce")
        skew = abs(edge._ts(obj["at"]) - self.clock())
        if skew > MAX_SKEW:
            raise LobbyRefusal("skew", f"the lobby's clock is {skew} off; refused above five minutes")
        obj["_skew_alert"] = skew > WARN_SKEW
        pins = self.state["lobby_pins"]
        if pins.index(signer) > pins.index(self.lobby_hex):      # the lobby switched to the key it announced;
            self.lobby_hex, self.lobby_id = signer, edge.key_id(signer)   # never back to an older one
            self.state["lobby_current"] = signer
            self._save()
        nxt = obj.get("next_lobby_key")
        if isinstance(nxt, str) and re.fullmatch(r"[0-9a-f]{64}", nxt) and nxt not in self.state["lobby_pins"]:
            self.state["lobby_pins"].append(nxt)                 # announced under a pinned key: pin it too
            self._save()
        return obj

    def _signed(self, fmt: str, path: str, **extra) -> tuple[dict, str]:
        nonce = secrets.token_hex(16)
        body = {"home": self.home, "lobby": self.lobby_id, "method": "POST", "path": path, "nonce": nonce,
                "at": _stamp(self.clock()), **extra}
        return edge.seal(self.key, body, fmt), nonce

    # -- manifest ------------------------------------------------------------------------------------------------
    def probe_key(self) -> None:
        """Round-trip a test envelope to the current key before publishing it (point 34)."""
        env = relay.encrypt(self.current_enc[0], b"kc-lobby-probe", "kc-lobby-probe-v1")
        if relay.decrypt(self.keys[self.current_enc[1]], env) != b"kc-lobby-probe":
            raise ValueError("the encryption key does not round-trip")

    def manifest(self, entries: list[dict]) -> dict:
        """The next manifest: every entry the home offers ({id, public, routing}), its current key, a higher serial."""
        self.probe_key()
        return edge.seal(self.key, {"home": self.home, "lobby": self.lobby_id, "serial": self.state["serial"] + 1,
                                    "at": _stamp(self.clock()), "enc_key": self.current_enc[0],
                                    "enc_key_id": self.current_enc[1], "entries": entries}, MANIFEST)

    def publish(self, entries: list[dict]) -> dict:
        sealed = self.manifest(entries)
        ans = self._post("/home/manifest", sealed, None)
        if ans.get("manifest_serial") != self.state["serial"] + 1:
            raise LobbyRefusal("bad_answer", "the lobby applied another serial")
        self.state["serial"] = ans["manifest_serial"]
        self.state["digest"] = hashlib.sha256(base64.b64decode(sealed["bytes"])).hexdigest()
        self._save()
        return ans

    # -- pull, open, acknowledge ---------------------------------------------------------------------------------
    def pull(self, limit: int = 50, commit: bool = True) -> PullResult:
        """Fetch and open what the lobby holds. With commit=False the new position (cursor, sequence, references seen)
        is only returned in result.pending, for commit() once every request is kept (review L1)."""
        sealed, nonce = self._signed(FETCH, "/home/fetch", after=self.state["cursor"], limit=limit)
        ans = self._post("/home/fetch", sealed, nonce)
        out = PullResult()
        if ans.pop("_skew_alert"):
            out.alerts.append("the lobby's clock is more than two minutes off")
        if ans["manifest_serial"] != self.state["serial"] or ans["manifest_digest"] != self.state["digest"]:
            out.alerts.append("the lobby applies a manifest that is not this home's newest: republish and check the "
                              "lobby (a restored lobby may seal to a retired key)")
        if ans["next_seq"] - 1 < self.state["last_seq"]:
            out.alerts.append("the lobby's sequence went backwards: it was restored or replaced")
        seen, last_seq, new_seen = set(self.state["seen"]), self.state["last_seq"], []
        for item in ans["items"]:
            try:
                req = self.open(item)
            except ValueError as e:
                out.failed.append((item.get("digest", ""), str(e)))
                continue
            if req.reference in seen:
                out.duplicates.append(req.digest)  # a duplicate after a restore (point 24): acknowledged, not acted on
                continue
            if req.sequence != last_seq + 1 and last_seq:
                out.alerts.append(f"a gap in the lobby's sequence before {req.sequence}")
            last_seq = max(last_seq, req.sequence)
            seen.add(req.reference)
            new_seen.append(req.reference)
            out.requests.append(req)
        out.pending = {"cursor": ans["last"], "last_seq": last_seq, "seen": new_seen}
        if commit:
            self.commit(out)
        return out

    def commit(self, res: PullResult) -> None:
        """Save the position a pull reached: after its requests are kept, never before (review L1)."""
        if not res.pending:
            return
        self.state["cursor"] = res.pending["cursor"]
        self.state["last_seq"] = max(self.state["last_seq"], res.pending["last_seq"])
        self.state["seen"].extend(r for r in res.pending["seen"] if r not in self.state["seen"])
        res.pending = {}
        self._save()

    def open(self, item: dict) -> Request:
        """Open one fetched item and check everything (point 31); ValueError says why it fails."""
        env = item.get("envelope")
        if not isinstance(env, dict) or not isinstance(item.get("ref"), str):
            raise ValueError("an item has a ref and an envelope")
        if edge.sha256(edge.canonical(env)) != item.get("digest"):
            raise ValueError("the envelope's digest is not the one listed")
        for k in ("epk", "nonce", "ct"):
            _b64url_strict(env.get(k))
        relay.check(env)
        if env["context"] != "kc-lobby-request-v1|" + item["ref"]:
            raise ValueError("the envelope's context does not bind its reference")
        last_error = None
        for private in self.keys.values():
            try:
                plain = relay.decrypt(private, env)
                break
            except Exception as e:          # noqa: BLE001 - try the next retained key
                last_error = e
        else:
            raise ValueError(f"no key of this home opens it: {type(last_error).__name__}")
        inner = edge._parse(plain)
        if set(inner) != {"attestation", "fields"} or not isinstance(inner["fields"], dict):
            raise ValueError("the plaintext is exactly {attestation, fields}")
        att = None
        for pin in self.state["lobby_pins"]:
            try:
                att = edge.unseal(inner["attestation"], pin, ATTEST)
                break
            except ValueError:
                continue
        if att is None:
            raise ValueError("the attestation is not signed by a pinned lobby key")
        want = {"format", "key_id", "reference", "kind", "home", "entry", "manifest_serial", "enc_key_id", "address",
                "fields_digest", "checked_at", "sequence", "method", "wait_days", "lang"}
        if set(att) != want:
            raise ValueError("the attestation's fields are not the expected set")
        if att["reference"] != item["ref"] or att["home"] != self.home or att["kind"] not in KINDS:
            raise ValueError("the attestation names another reference, another home, or an unknown kind")
        if att["enc_key_id"] not in self.keys:
            raise ValueError("sealed to a key this home does not hold")
        if not 1 <= att["manifest_serial"] <= self.state["serial"]:
            raise ValueError("the attestation names a manifest this home never published")
        if att["sequence"] != item.get("seq"):
            raise ValueError("the attestation's sequence is not the item's")
        if edge.sha256(edge.canonical(inner["fields"])) != att["fields_digest"]:
            raise ValueError("the fields are not the ones the lobby attested")
        if att["method"] not in ("code", "link"):
            raise ValueError("an unknown possession method")
        if att["lang"] not in LANGS:
            raise ValueError("an unknown language")
        checked = edge._ts(att["checked_at"])
        if checked - self.clock() > MAX_SKEW:
            raise ValueError("checked in the future")
        if att["kind"] in ("withdraw", "remind"):      # both name an earlier request, never an entry
            if att["entry"] != "" or not re.fullmatch(r"r-[0-9a-f]{16}", str(inner["fields"].get("reference", ""))):
                raise ValueError("a withdrawal or a reminder names a reference and no entry")
        elif not att["entry"].startswith(edge.key_id(edge.public_hex(self.key)) + "/"):
            raise ValueError("the entry is not one of this home's")
        deadline = checked + timedelta(days=att["wait_days"]) if att["wait_days"] else None
        return Request(att["reference"], att["kind"], att["entry"], att["address"], inner["fields"], checked,
                       deadline, att["method"], att["sequence"], item["digest"], att["lang"])

    def acknowledge(self, opened: list[str], failed: list[str]) -> dict:
        items = [{"digest": d, "outcome": "opened"} for d in opened] + [{"digest": d, "outcome": "failed"} for d in failed]
        sealed, nonce = self._signed(ACK, "/home/ack", items=items)
        return self._post("/home/ack", sealed, nonce)

    def publish_status(self, ref: str, state: str, text: str | dict | None = None, next_deadline: datetime | None = None,
                       keep_days: int = 60, who: str = "") -> dict:
        """The home's word on one of its references: a state from the closed list, who acts next, and its own text per
        language ({"en": ..., "nl": ...}; a plain string counts as English)."""
        if state not in STATES:
            raise ValueError(f"a state is one of {sorted(STATES)}")
        if who not in WHO:
            raise ValueError(f"who acts next is one of {sorted(WHO)}")
        texts = {"en": text} if isinstance(text, str) and text else dict(text or {})
        if not set(texts) <= LANGS:
            raise ValueError(f"status texts are per language, one of {sorted(LANGS)}")
        serial = self.state["status_serials"].get(ref, 0) + 1
        sealed, nonce = self._signed(STATUS, "/home/status", ref=ref, serial=serial, state=state, who=who, text=texts,
                                     next_deadline=_stamp(next_deadline) if next_deadline else "",
                                     keep_until=_stamp(self.clock() + timedelta(days=keep_days)))
        ans = self._post("/home/status", sealed, nonce)
        self.state["status_serials"][ref] = serial
        self._save()
        return ans
