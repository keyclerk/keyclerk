# SPDX-License-Identifier: EUPL-1.2
"""Seat pools: a partner's account manager gives her own colleagues seats (decision 0035 D3).

A sponsor (a deputy who may add members to a group, or the root) gives a connected organisation's account manager a
pool of seats for one group: an application's access class. She, and deputies she names, give colleagues of her own
organisation a seat; a seat is an ordinary membership of the group made under "pool:<pool_id>", so every rule, review,
revocation and the reconciler treat it like any other membership. The pool hangs off the sponsor's own delegation:
when that ends, the seats follow it.

Records (schema/records.schema.json):
  seat_pools          {pool_id, organisation, group, size, manager, under, by, start, end, max_seat_days,
                       cool_down_hours?, reassign_cap?, confirm_every_days?, confirm_grace_days?}
  pool_deputies       {deputy_id, pool, anchor, by, start}: ended by an admin revocation of deputy_id
  pool_confirmations  {confirm_id, pool, by, at}: "these people still work for us and still need it"
A person's organisation is `organisation` on their person record (an external's connected organisation, by issuer).

Rules (N33 to N38; the acting manager of 12j, the freeze of 12n and requests for more seats come later):
  - seats never exceed the size; a seat freed less than cool_down_hours ago is not yet free (12h);
  - in any 30 days at most size + reassign_cap seats are given, so one seat cannot serve many people in turn (12h);
  - a seat above the low class waits for the sponsor's approval of that person, the second key (12f, N37);
  - only the manager names deputies; deputies give and end seats in their own name (12i, N35);
  - an unconfirmed list (confirm_every_days, then confirm_grace_days) ends every seat's access (12k);
  - manager, deputies and seat holders are externals of the pool's organisation; a sponsor is never an external.
Every number is a setting of the pool, with these defaults (decision 0037 point 7.25).
"""
from __future__ import annotations

from datetime import datetime, timedelta

from keyclerk.grants import _ts

PREFIX = "pool:"
PERIOD = timedelta(days=30)
DEFAULTS = {"cool_down_hours": 24, "reassign_cap": 3, "confirm_every_days": 90, "confirm_grace_days": 7}
MAX_SIZE = 500
MAX_DEPUTIES = 3


def setting(p: dict, key: str):
    return p.get(key, DEFAULTS[key])


def pools(doc: dict) -> dict:
    return {p["pool_id"]: p for p in doc.get("seat_pools", [])}


def of_under(doc: dict, under) -> dict | None:
    if not isinstance(under, str) or not under.startswith(PREFIX):
        return None
    return pools(doc).get(under[len(PREFIX):])


def _revoked(doc: dict, rid: str, at: datetime) -> bool:
    return any(r["id"] == rid and _ts(r["at"]) <= at for r in doc.get("admin_revocations", []))


def person(doc: dict, anchor: str | None) -> dict | None:
    if anchor is None:
        return None
    from keyclerk import delegation as D
    pid = D.person_of(doc, anchor)
    return next((p for p in doc.get("persons", []) if p["person"] == pid or anchor in p["anchors"]), None)


def organisation_of(doc: dict, anchor: str | None) -> str | None:
    p = person(doc, anchor)
    return p.get("organisation") if p and p.get("kind") == "external" else None


def deputies(doc: dict, pid: str, at: datetime) -> list[dict]:
    return [d for d in doc.get("pool_deputies", []) if d["pool"] == pid and _ts(d["start"]) <= at
            and not _revoked(doc, d["deputy_id"], at)]


def role(doc: dict, p: dict, anchor: str | None, at: datetime) -> str | None:
    """manager, deputy or sponsor of this pool at that moment, else None. A suspended person holds no pool role (#20,
    decision 0038)."""
    from keyclerk import delegation as D
    from keyclerk.access_state import suspended
    if anchor is None or suspended(doc, anchor, at):
        return None
    if D.same(doc, anchor, p["manager"]):
        return "manager"
    if any(D.same(doc, anchor, d["anchor"]) for d in deputies(doc, p["pool_id"], at)):
        return "deputy"
    if D.same(doc, anchor, p["by"]):
        return "sponsor"
    return None


def last_confirmed(doc: dict, p: dict, at: datetime) -> datetime:
    times = [_ts(c["at"]) for c in doc.get("pool_confirmations", []) if c["pool"] == p["pool_id"] and _ts(c["at"]) <= at]
    return max(times + [_ts(p["start"])])


def confirm_due(doc: dict, p: dict, at: datetime) -> datetime:
    return last_confirmed(doc, p, at) + timedelta(days=setting(p, "confirm_every_days"))


def pool_status(doc: dict, p: dict, at: datetime) -> str:
    """ok, ended (its end, or revoked), not_yet, or unconfirmed (the list's confirmation is past its grace)."""
    if at < _ts(p["start"]):
        return "not_yet"
    if at >= _ts(p["end"]) or _revoked(doc, p["pool_id"], at):
        return "ended"
    if at >= confirm_due(doc, p, at) + timedelta(days=setting(p, "confirm_grace_days")):
        return "unconfirmed"
    return "ok"


def seats(doc: dict, pid: str) -> list[dict]:
    return [m for m in doc.get("memberships", []) if m["under"] == PREFIX + pid]


def live_at(doc: dict, m: dict, at: datetime) -> bool:
    """Holding at that moment by its own dates and revocations (not the full status, so counting never recurses)."""
    return _ts(m["start"]) <= at < _ts(m["end"]) and not _revoked(doc, m["membership_id"], at)


def freed(doc: dict, pid: str) -> list[datetime]:
    """When each seat of the pool was freed early (unassigned)."""
    out = []
    for m in seats(doc, pid):
        ts = [_ts(r["at"]) for r in doc.get("admin_revocations", []) if r["id"] == m["membership_id"]]
        if ts and min(ts) < _ts(m["end"]):
            out.append(min(ts))
    return out


def availability(doc: dict, p: dict, at: datetime, exclude: str | None = None, waiting: int = 0) -> dict:
    """Seats used, waiting (for the sponsor), cooling and given in the last 30 days at that moment. exclude: judging
    that seat as it was given, so only the seats given before it count (one given at the same instant is later)."""
    pid = p["pool_id"]
    earlier = [m for m in seats(doc, pid) if exclude is None or m["membership_id"] != exclude
               and (_ts(m["start"]), m["membership_id"]) < (at, exclude)]
    live = [m for m in earlier if live_at(doc, m, at)]
    cool = timedelta(hours=setting(p, "cool_down_hours"))
    cooling = sorted(t + cool for t in freed(doc, pid) if t <= at < t + cool)
    given = [m for m in earlier if at - PERIOD < _ts(m["start"]) <= at]
    return {"used": len(live), "waiting": waiting, "cooling": len(cooling),
            "cooling_until": cooling[0] if cooling else None,
            "free": max(0, p["size"] - len(live) - waiting - len(cooling)),
            "given_30d": len(given), "give_cap_30d": p["size"] + setting(p, "reassign_cap")}


def chain_status(doc: dict, under: str, at: datetime):
    """The chain of a seat: the pool's own state, then the sponsor's delegation (decision 0035 D3)."""
    from keyclerk import delegation as D
    p = of_under(doc, under)
    if p is None or pool_status(doc, p, at) != "ok":
        return ("dead", None)
    return D.chain_status(doc, p["under"], at)


def seat_errors(doc: dict, m: dict, risk: str) -> tuple[list[str], int]:
    """The pool's rules for one seat as it was given, and the longest a seat may run."""
    from keyclerk import delegation as D
    mid, t0 = m["membership_id"], _ts(m["start"])
    p = of_under(doc, m["under"])
    if p is None:
        return [f"{mid}: no pool {m['under'][len(PREFIX):]}"], 0
    errs = []
    if m["group"] != p["group"]:
        errs.append(f"{mid}: pool {p['pool_id']} gives seats in {p['group']}, not {m['group']}")
    if role(doc, p, m["by"], t0) not in ("manager", "deputy"):
        errs.append(f"{mid}: not given by the pool's manager or a deputy of it")
    if pool_status(doc, p, t0) != "ok":
        errs.append(f"{mid}: pool {p['pool_id']} was not open when the seat was given")
    member = m["member"].get("anchor")
    if member is None:
        errs.append(f"{mid}: a seat is held by one named person")
    elif D.persona_mode() != "off" and organisation_of(doc, member) != p["organisation"]:
        # persons carry no history: an ended seat is judged as it was made (D.persona_mode is off then), a live one by
        # today's records, so moving its holder to another organisation waits until the seat is ended
        errs.append(f"{mid}: a seat goes to a colleague of the pool's organisation; end the seat before the person "
                    "moves to another organisation")
    if _ts(m["end"]) > _ts(p["end"]):
        errs.append(f"{mid}: ends after the pool")
    a = availability(doc, p, t0, exclude=mid)
    if a["used"] + a["cooling"] >= p["size"]:
        errs.append(f"{mid}: pool {p['pool_id']} has no free seat"
                    + (" (a freed seat is cooling down)" if a["cooling"] else ""))
    if a["given_30d"] >= a["give_cap_30d"]:
        errs.append(f"{mid}: pool {p['pool_id']} gave {a['given_30d']} seats in 30 days, its cap")
    if D.RISK[risk] >= 1 and not any(D.same(doc, x, p["by"]) for x in m.get("approved_by", [])):
        errs.append(f"{mid}: needs a second key: the pool's sponsor approves each person for a {risk} class")
    return errs, p["max_seat_days"]


def check(doc: dict) -> list[str]:
    """The pools' own records: who gives, who manages, who deputises, who confirms. A pool record is never deleted, so
    today's partners and persons judge only a pool that has not ended (persons and partners carry no history)."""
    from keyclerk import clock, delegation as D
    errs, now = [], clock.now()
    orgs = {o["issuer"]: o for o in doc.get("connected_organisations", [])}
    seen = set()
    for p in doc.get("seat_pools", []):
        pid = p["pool_id"]
        if pid in seen:
            errs.append(f"{pid}: pool id used twice")
        seen.add(pid)
        t0 = _ts(p["start"])
        live = pool_status(doc, p, now) != "ended"
        o = orgs.get(p["organisation"])
        if o is None or (live and o.get("refused")):
            errs.append(f"{pid}: {p['organisation']} is not a connected organisation"
                        + ("; end the pool (an admin revocation of it) before refusing the organisation" if o else ""))
        if live and organisation_of(doc, p["manager"]) != p["organisation"]:
            errs.append(f"{pid}: the manager is no longer an external of the pool's organisation; end the pool before "
                        "the manager moves")
        if p["group"] not in D._groups(doc):
            errs.append(f"{pid}: unknown group {p['group']}")
        if not 1 <= p["size"] <= MAX_SIZE:
            errs.append(f"{pid}: a pool has 1 to {MAX_SIZE} seats")
        if _ts(p["end"]) <= t0:
            errs.append(f"{pid}: ends before it starts")
        if (person(doc, p["by"]) or {}).get("kind") != "tenant":    # a sponsor without a person record fails closed
            errs.append(f"{pid}: the sponsor is a person of the organisation, never an external or an agent")
        days = 0
        if p["under"] == "root":
            if not D.same(doc, p["by"], D.root_at(doc, t0)):
                errs.append(f"{pid}: given under root by someone who did not hold it then")
            days = D.R["root_max_membership_days"]
        else:
            d = D._delegations(doc).get(p["under"])
            if d is None or not D.same(doc, d["delegate"], p["by"]):
                errs.append(f"{pid}: not given by the delegate of {p['under']}")
            else:
                if "members" not in d["powers"] or not D.covers(doc, d["group"], p["group"]):
                    errs.append(f"{pid}: {p['under']} does not give members over {p['group']}")
                elif D.RISK[D.effective_risk(doc, p["group"])] > D.RISK[d["max_risk"]]:
                    errs.append(f"{pid}: {p['group']} is above what {p['under']} allows")
                days = d["max_membership_days"]
        if not 1 <= p["max_seat_days"] <= max(days, 1) or p["max_seat_days"] > days:
            errs.append(f"{pid}: seats of {p['max_seat_days']} days, above the sponsor's {days}")
    by_pool = pools(doc)
    for x in doc.get("pool_deputies", []):
        p, did = by_pool.get(x["pool"]), x["deputy_id"]
        if p is None:
            errs.append(f"{did}: no pool {x['pool']}")
            continue
        if not D.same(doc, x["by"], p["manager"]):
            errs.append(f"{did}: only the pool's manager names deputies")
        if D.same(doc, x["anchor"], p["manager"]) or (
                pool_status(doc, p, now) != "ended" and not _revoked(doc, did, now)
                and organisation_of(doc, x["anchor"]) != p["organisation"]):
            errs.append(f"{did}: a deputy is another colleague of the pool's organisation; remove the deputy before "
                        "they move to another organisation")
        if len(deputies(doc, p["pool_id"], _ts(x["start"]))) > MAX_DEPUTIES:
            errs.append(f"{did}: a pool has at most {MAX_DEPUTIES} deputies")
    for c in doc.get("pool_confirmations", []):
        p = by_pool.get(c["pool"])
        if p is None:
            errs.append(f"{c['confirm_id']}: no pool {c['pool']}")
        elif role(doc, p, c["by"], _ts(c["at"])) not in ("manager", "deputy"):
            errs.append(f"{c['confirm_id']}: only the pool's manager or a deputy confirms its list")
    return errs


def known_ids(doc: dict) -> set[str]:
    return {p["pool_id"] for p in doc.get("seat_pools", [])} | {d["deputy_id"] for d in doc.get("pool_deputies", [])}
