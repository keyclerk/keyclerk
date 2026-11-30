# SPDX-License-Identifier: EUPL-1.2
"""Why something happened, kept out of the signed records (decision 0038 point 4, review H2; 0032 point 44: no cause
in the log). A signed record carries only a neutral reason code from a closed set and a salted digest of its note; the
note itself (the salt, the code and the free text) is kept outside the log, by the store, and can be erased. Erasing a
note leaves the digest, which without the salt says nothing. Every record that once carried a reason gets a note,
empty text included, so the presence of a note reveals nothing either.

    make(store, record_id, text, code) -> {"reason_code", "note"}    the fields the signed record carries
    read(store, record_id, rec) -> str | None                        the text, when kept and matching the digest
    erase(store, record_id)                                          the note goes; the digest stays
"""
from __future__ import annotations

import hashlib
import secrets

# neutral reason codes (0038, H2): what kind of thing happened, never why
CODES = ("ended", "suspended", "revoked", "no_longer_needed", "protective")


def digest(salt: str, code: str, text: str) -> str:
    return hashlib.sha256(f"kc-note-v1|{salt}|{code}|{text}".encode("utf-8")).hexdigest()


def make(store, record_id: str, text: str | None, code: str) -> dict:
    """Keep a note for a record and return what the signed record carries instead of the text."""
    if code not in CODES:
        raise ValueError(f"reason code: one of {', '.join(CODES)}")
    salt, text = secrets.token_hex(16), (text or "")
    store.note_put(record_id, {"salt": salt, "code": code, "text": text})
    return {"reason_code": code, "note": digest(salt, code, text)}


def read(store, record_id: str, rec: dict) -> str | None:
    """The note's text, if it is still kept and is the one the record vouches for; else None (erased, or a legacy
    record that still carries its reason in the log, which is returned as it is)."""
    if "reason" in rec and "note" not in rec:
        return rec["reason"]                             # a record written before 0038: its reason is in the log
    n = store.note_get(record_id)
    if not n or digest(n.get("salt", ""), n.get("code", ""), n.get("text", "")) != rec.get("note"):
        return None
    return n["text"]


def erase(store, record_id: str) -> None:
    store.note_delete(record_id)
