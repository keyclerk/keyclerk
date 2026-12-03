# SPDX-License-Identifier: EUPL-1.2
"""Write tests/conformance/lifecycle.json (decision 0038 point 30): the external-user lifecycle model's reachable states
(tools/model_lifecycle.py, the rule as drafted), each mapped onto the engine's records, with the state and access the
model gives. tests/test_lifecycle_conformance.py derives each case with keyclerk.lifecycle.derive and compares.

States are keyed as point 30 says: the person's state, which bounds hold, and the times relative to the end and the
deadline, clipped, so no two states with different futures share a case; each case carries the path that first
reached it. The steps before an engagement exists (the lobby and the intake) are counted, not mapped. A tick is one
day from a fixed epoch. Deterministic: the file changes only when the model or the mapping does.

    python tools/gen_lifecycle_conformance.py
"""
from __future__ import annotations

import json
import sys
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
import model_lifecycle as M  # noqa: E402

OUT = ROOT / "tests" / "conformance" / "lifecycle.json"
EPOCH = datetime(2027, 1, 4, tzinfo=timezone.utc)
ENGINE_STATES = ("invited", "active", "recert", "expired", "suspended", "offboarded", "archived", "disabled")
BEFORE = ("none", "requested", "mail_ok", "sponsoring", "refused", "reactivation")    # no engagement record yet, or a
# reactivation, which is a proposal the desk shows from its pending changes, never a derived state

# Reviewed exceptions (point 30): where model and engine differ on purpose, by the condition that holds in the case.
# A case under a STATE_ONLY exception names its state differently but must agree on access, so its access is compared;
# a case under any other is a condition the engine does not model yet, and is listed, not compared.
STATE_ONLY = frozenset({"sponsor", "erase_held"})
EXCEPTIONS = {
    "sponsor": "a sponsor who left gives 'disabled' in the model and 'expired' in the engine: the sponsor's grace "
               "bound folds into the effective end",
    "coordinator": "the engine has no coordinator bound for an engagement yet (slice 1b: 'disabled' is not derived "
                   "on its own); the case is not compared",
    "lapsed": "the affiliation claim is a lease's proof (proofs[].binds_lease), not an engagement's; not compared",
    "erase_held": "an erasure asked while a misuse flag stands is held; the engine has no erasure yet (0028)",
    "factor": "the model's lift needs the person's second factor; the engine records it at acceptance and the broker "
              "asks it at every sign-in, but a lift is not a sign-in, so there is no 'factor lost' state",
}


def _iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def _day(tick: int) -> str:
    return _iso(EPOCH + timedelta(days=tick))


def key(s: M.S, accepted: bool) -> tuple:
    """Point 30's key: the person's state, the bounds that hold, the times relative to now, clipped."""
    def rel(x):
        return -9 if x < 0 else max(-1, min(3, x - s.t))
    return (s.ps, accepted, s.flag, s.sp or s.t <= s.sp_left + M.WAIT, s.org, s.leaver,
            s.coord or s.t <= s.coord_left + M.WAIT, s.lapsed >= 0, s.mfa, rel(s.end), rel(s.na), s.erase,
            s.review, s.silent)                                # an open review and who stayed silent change the future


def explore():
    """BFS over the drafted model, remembering each canonical state's first path and whether the person accepted."""
    m = M.Model(None)
    start = M.init()
    seen = {start: None}
    first: dict[tuple, tuple] = {}
    counts = {"before_engagement": 0, "mapped": 0}
    queue = deque([(start, (), False)])
    while queue:
        a, path, accepted = queue.popleft()
        k = key(a, accepted)
        if a.ps in BEFORE:
            counts["before_engagement"] += 1
        elif k not in first:
            first[k] = (a, path, accepted)
        for st in m.steps(a):
            if st.label in M.ADVERSARIAL:
                if a.env >= M.BUDGET:
                    continue
                st = st._replace(s=st.s._replace(env=a.env + 1))
            c = m.canon(st.s)
            if c in seen:
                continue
            seen[c] = True
            acc = accepted or st.label in ("accept invitation", "two admins reactivate")
            if st.s.ps in ("invited",) and st.label == "sponsor approves":
                acc = False
            queue.append((c, path + (st.label,), acc))
    counts["mapped"] = len(first)
    return first, counts


def records(s: M.S, accepted: bool) -> tuple[dict, list[str]]:
    """The engine's view of a model state: an engagement of person P, its details, and the records the model's facts
    stand for; and the reviewed exceptions that hold."""
    eid, person, sponsor, org = "E-1", "kc:" + "1" * 32, "kc:" + "2" * 32, "https://partner.example/realms/staff"
    if s.end >= 0:
        end = s.end
    elif s.ps == "expired" and accepted:                       # the model forgets an end once it passed
        end = max(0, s.t)
    elif s.ps == "suspended" and s.prior in ("expired", "reactivation", "disabled"):   # suspended over no access:
        end = max(0, s.t)                                      # the state under it keeps its end passed
    else:
        end = (s.na if s.na >= 0 else s.t) + M.LEASE
    details = {"engagement_id": eid, "salt": "0" * 32, "kind": "contractor", "organisation": org, "start": _day(0),
               "end": _day(end), "sponsor": sponsor, "by": sponsor, "approved_by": []}
    if s.ps == "invited":                                      # every engagement the sponsor approves is invited
        details["accept_by"] = _day((s.anchor if s.anchor >= 0 else s.na) + 1)
    elif accepted:
        details["accept_by"] = _day(1)                         # accepted on the first day, before its deadline
    else:
        details["accept_by"] = _day(max(0, s.t))               # never accepted: its deadline has passed
    doc = {"engagements": [{"engagement_id": eid, "person": person}], "activations": [], "suspensions": [],
           "admin_revocations": [], "persons": [{"person": person, "anchors": [person]},
                                                {"person": sponsor, "anchors": [sponsor]}],
           "connected_organisations": [{"issuer": org, "name": "Partner",
                                        **({} if s.org else {"agreement_end": _day(max(0, s.t))})}],
           "engagement_kinds": {"employee": {"internal": True, "sponsored": False, "may_sponsor": True,
                                             "end_required": False, "max_days": 0, "review_before_days": 0,
                                             "sponsor_grace_days": 0, "holds": ["memberships"]},
                                "contractor": {"internal": False, "sponsored": True, "may_sponsor": False,
                                               "end_required": True, "max_days": 0, "review_before_days": 1,
                                               "sponsor_grace_days": 0, "holds": ["leases"]}}}
    if accepted or s.ps in ("active", "recert"):
        doc["activations"].append({"activation_id": "AC-1", "engagement": eid, "anchor": person, "at": _day(0),
                                   "amr": ["mfa"]})
    if s.ps == "suspended" or s.flag:
        doc["suspensions"].append({"suspension_id": "S-1", "anchor": person, "at": _day(max(0, s.t)), "by": sponsor})
    if s.leaver or (s.ps == "suspended" and s.prior == "refused"):         # a refused invitation is ended (O3)
        doc["admin_revocations"].append({"id": eid, "at": _day(max(0, s.t)), "by": sponsor, "mode": "retire"})
    sponsor_engagement = {"engagement_id": "E-0", "salt": "1" * 32, "kind": "employee", "organisation": "home",
                          "start": _day(-30), "by": sponsor, "approved_by": []}
    if not (s.sp or s.t <= s.sp_left + M.WAIT):
        sponsor_engagement["end"] = _day(max(0, s.sp_left))
    doc["engagements"].append({"engagement_id": "E-0", "person": sponsor})
    side = {eid: details, "E-0": sponsor_engagement}
    from keyclerk import engagements as G
    for e in doc["engagements"]:
        e["digest"] = G.digest(side[e["engagement_id"]])          # what the log vouches for
    if s.ps == "archived":
        side.pop(eid)
    why = []
    if not (s.sp or s.t <= s.sp_left + M.WAIT):
        why.append("sponsor")
    if not s.coord:
        why.append("coordinator")
    if not s.mfa and s.ps == "disabled":
        why.append("factor")
    if s.lapsed >= 0:
        why.append("lapsed")
    if s.erase == 1 and s.flag:
        why.append("erase_held")
    return {"doc": doc, "details": side}, why


# --- transitions and counterexamples (point 30) ----------------------------------------------------------------------
# A step the engine judges becomes a change on the records of the state it starts from, with the engine's check that
# judges it: activation (engagements.activation_errors), lift (access_state.suspended after the lift), renewal
# (renewals.renewal_errors), details (engagements.detail_transition_errors), deputy (renewals.deputy_errors), guard
# (records.guard: history), access (lifecycle.derive after the step). The clock, the lobby and the environment's own
# events change no record a person signs: their states are cases above, their steps are counted here.
PERSON, SPONSOR, ADMIN, ADMIN2 = "kc:" + "1" * 32, "kc:" + "2" * 32, "kc:" + "3" * 32, "kc:" + "4" * 32
DEPUTY = "kc:" + "5" * 32
TRANSITION_EXCEPTIONS = {
    "flag_lift": "two administrators lift a misuse-flagged person's suspension: in the engine the flag is the "
                 "suspension (point 30's mapping), so the lift ends it; the model keeps the flag and lowers the person "
                 "to 'disabled'",
    "escalated": "a keep by the deputy: the engine lets the deputy renew only past half the review window and at "
                 "most review_before_days past the end (0043 point 3), finer than the model's one escalation step",
}
COUNTER_EXCEPTIONS = {
    "before_engagement": "the step happens before an engagement exists (the lobby and the intake): the lobby's own "
                         "conformance set covers it",
    "one_subject": "the engine keys a person by their anchors: a new invitation redeemed by the same person adds an "
                   "engagement to that person, never a second subject (N30 holds by construction)",
}
COUNTER_LATER = frozenset({"ErasureHold", "KillVisible"})      # point 30: kept, marked later, counted


def change_for(a: M.S, label: str, actors: tuple, b: M.S, base: dict):
    """The engine form of one model step from state a: (judge, change), or (None, reason) when the engine signs nothing
    for it. base is records(a)[0]."""
    at = _day(a.t)
    det = base["details"].get("E-1")
    if label == "accept invitation":
        return "activation", {"add": {"activations": [{"activation_id": "AC-2", "engagement": "E-1", "anchor": PERSON,
                                                      "at": at, "amr": ["mfa"] if a.mfa else ["pwd"]}]}}
    if label in ("two admins lift", "two admins lift (lower)", "person lifts"):
        return "lift", {"lift": {"at": at, "by": [PERSON] if label == "person lifts" else [ADMIN, ADMIN2]}}
    if label == "admin suspends":
        return "access", {"add": {"suspensions": [{"suspension_id": "S-2", "anchor": PERSON, "at": at, "by": ADMIN}]}}
    if label in ("review keeps", "same instant: keep and suspend", "renewal signed while suspended"):
        if det is None or b.end < 0:
            return None, "no end to renew"
        ren = {"renewal_id": "RN-1", "engagement": "E-1", "from": det["end"], "end": _day(b.end), "by": SPONSOR,
               "at": at, "as": "sponsor", "amr": ["pwd", "otp"]}
        ch = {"add": {"engagement_renewals": [ren]}, "details": {**det, "end": _day(b.end)}}
        if label == "same instant: keep and suspend":
            ch["add"]["suspensions"] = [{"suspension_id": "S-2", "anchor": PERSON, "at": at, "by": ADMIN}]
        return "renewal", ch
    if label == "sponsor resends invitation":
        if det is None:
            return None, "no invitation to resend"
        new = dict(det)
        if b.na > a.na >= 0:
            new["accept_by"] = _day(b.na + 1)
        return "details", {"details": new}
    if label == "reviewer silent: escalate":
        from keyclerk import engagements as G
        to = SPONSOR if actors and actors[0] == "sponsor" else DEPUTY
        dep = {"engagement_id": "E-5", "salt": "5" * 32, "kind": "employee", "organisation": "home", "start": _day(-30),
               "by": DEPUTY, "approved_by": []}
        return "deputy", {"add": {"sponsor_deputies": [{"deputy_id": "SD-1", "sponsor": SPONSOR, "deputy": to,
                                                         "by": SPONSOR, "at": at, "end": _day(a.t + 30)}],
                                  "engagements": [{"engagement_id": "E-5", "person": DEPUTY, "digest": G.digest(dep)}],
                                  "persons": [{"person": DEPUTY, "anchors": [DEPUTY]}]},
                          "more_details": {"E-5": dep}}
    if label == "grant moved to the second engagement":
        return "guard", {"moved": True}
    return None, "the clock or an event outside the records a person signs"


def transitions(first: dict) -> tuple[list, dict]:
    m = M.Model(None)
    out, counted = [], {}
    for idx, (_key, (s, path, accepted)) in enumerate(sorted(first.items(),
                                                              key=lambda kv: (len(kv[1][1]), kv[1][1]))):
        recs, why0 = records(s, accepted)       # the records of state case idx: named by its index, not repeated
        for st in m.steps(s):
            judge, ch = change_for(s, st.label, st.actors, st.s, recs)
            if judge is None:
                counted[st.label] = counted.get(st.label, 0) + 1
                continue
            why = list(why0)
            verdict = "allowed"
            if st.label.startswith("two admins lift") and s.flag:
                why.append("flag_lift")
            if st.label.startswith("two admins lift") and not s.mfa and "factor" not in why:
                why.append("factor")                              # the engine has no 'factor lost' state
            if st.label == "same instant: keep and suspend" and st.s.ps == "suspended":
                verdict = "refused"                               # N24: the suspension first, the keep refused
            if st.label == "review keeps":
                if st.actors[0] == "deputy":
                    why.append("escalated")
            out.append({"name": f"{st.label} from {s.ps} after: " + (", ".join(path[-3:]) or "start"),
                        "path": list(path), "step": st.label, "actors": list(st.actors), "at": _day(s.t),
                        "case": idx, "judge": judge, "change": ch,
                        "expect": {"verdict": verdict, "state": st.s.ps, "access": st.s.ps in M.ACCESS},
                        "exceptions": why})
    return out, dict(sorted(counted.items()))


def first_violations(bad: str, must: tuple) -> dict:
    """The first violating step of each property a broken variant must break, in the model's own breadth-first order,
    stopping once all are found (the full run is the model check's, tests/test_model_lifecycle.py)."""
    m = M.Model(bad)
    seen, queue, found = {M.init()}, deque([(M.init(), False)]), {}
    while queue and not all(p in found for p in must):
        a, accepted = queue.popleft()
        for st in m.steps(a):
            if st.label in M.ADVERSARIAL:
                if a.env >= M.BUDGET:
                    continue
                st = st._replace(s=st.s._replace(env=a.env + 1))
            for p in m.step_violations(a, st) + m.state_violations(st.s):
                found.setdefault(p, (a, st, accepted))
            c = m.canon(st.s)
            if c not in seen:
                seen.add(c)
                queue.append((c, accepted or st.label in ("accept invitation", "two admins reactivate")))
    return {p: found[p] for p in must if p in found}


def counterexamples() -> list:
    out = []
    for name, (bad, must) in M.CASES.items():
        if bad is None:
            continue
        for prop, (a, st, accepted) in sorted(first_violations(bad, must).items()):
            case = {"name": f"{prop}: {name}", "variant": bad, "property": prop, "step": st.label,
                    "actors": list(st.actors), "at": _day(a.t), "from": a.ps, "to": st.s.ps,
                    "to_access": st.s.ps in M.ACCESS}
            if prop in COUNTER_LATER:
                out.append({**case, "slice": "later"})
                continue
            if a.ps in BEFORE or (a.ps == "suspended" and a.prior in BEFORE) or st.label in ("resubmit", "new request"):
                out.append({**case, "exceptions": ["before_engagement"]})
                continue
            if prop == "OneSubject":
                out.append({**case, "exceptions": ["one_subject"]})
                continue
            recs, why = records(a, accepted)
            if st.s.lapsed >= 0 and "lapsed" not in why:
                why = [*why, "lapsed"]
            if a.ps == "refused":                                 # O3: a refused invitation is ended
                recs["doc"]["admin_revocations"].append({"id": "E-1", "at": _day(max(0, a.t)), "by": SPONSOR,
                                                         "mode": "retire"})
            judge, ch = change_for(a, st.label, st.actors, st.s, recs)
            if judge is None:                                     # the clock or the environment: the engine must not
                if a.end >= 0 and st.s.end > a.end and st.s.ps in M.ACCESS:   # give the access the broken model does
                    judge, ch = "details", {"details": {**recs["details"]["E-1"], "end": _day(st.s.end)}}
                else:
                    b_recs, _ = records(st.s, accepted)
                    judge, ch = "access", {"records": b_recs["doc"], "details": b_recs["details"], "at": _day(st.s.t)}
            out.append({**case, "records": recs["doc"], "details": recs["details"], "judge": judge, "change": ch,
                        "expect": {"verdict": "refused"}, "exceptions": why})
    return out


def build() -> dict:
    first, counts = explore()
    cases = []
    for _key, (s, path, accepted) in sorted(first.items(), key=lambda kv: (len(kv[1][1]), kv[1][1])):
        recs, why = records(s, accepted)
        cases.append({"name": f"{s.ps} after: " + (", ".join(path[-4:]) or "start"), "path": list(path),
                      "at": _day(s.t), "records": recs["doc"], "details": recs["details"],
                      "model": {"state": s.ps, "access": s.ps in M.ACCESS}, "exceptions": why})
    steps, counted = transitions(first)
    counter = counterexamples()
    return {"transitions": steps, "steps_counted": counted, "counterexamples": counter,
            "transition_exceptions": TRANSITION_EXCEPTIONS, "counter_exceptions": COUNTER_EXCEPTIONS,
            "note": "decision 0038 point 30: each case is a reachable state of the lifecycle model (the rule as "
                    "drafted), keyed on the person's state, the bounds that hold and the times relative to the end, "
                    "with the engine records it maps to. keyclerk.lifecycle.derive(records, details, engagement E-1, "
                    "at) must give the model's access. A case with an exception is a reviewed difference: under the "
                    "state_only ones its access is still compared, under the others it is listed, not compared. A "
                    "tick is one day from the epoch.",
            "state_only": sorted(STATE_ONLY), "epoch": _iso(EPOCH), "exceptions": EXCEPTIONS, "counts": {**counts, "cases": len(cases), "transitions": len(steps),
                                                                  "counterexamples": len(counter),
                                                                  "later": sum(1 for c in counter
                                                                               if c.get("slice") == "later")},
            "cases": cases}


def dumps(data: dict) -> str:
    """One case per line: the file stays small and its diffs readable (each case's records are written once)."""
    def one(v):
        return json.dumps(v, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    out = ["{"]
    keys = sorted(data)
    for i, k in enumerate(keys):
        end = "," if i < len(keys) - 1 else ""
        v = data[k]
        if isinstance(v, list):
            out.append(f" {one(k)}: [")
            out += [f"  {one(x)}" + ("," if j < len(v) - 1 else "") for j, x in enumerate(v)]
            out.append(" ]" + end)
        else:
            out.append(f" {one(k)}: {one(v)}{end}")
    return "\n".join(out) + "\n}\n"


def main() -> int:
    data = build()
    OUT.write_text(dumps(data), encoding="utf-8",
                   newline="\n")
    print(f"{OUT.relative_to(ROOT)} {data['counts']['cases']} cases, {data['counts']['transitions']} transitions, "
          f"{data['counts']['counterexamples']} counterexamples "
          f"({data['counts']['before_engagement']} states before an engagement, counted)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
