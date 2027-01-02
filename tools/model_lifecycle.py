# SPDX-License-Identifier: EUPL-1.2
"""Decision 0035: the external-user lifecycle, explored exhaustively in Python (the twin of docs/specs/Lifecycle.tla
once it is written). One external person of one partner organisation, with a coordinator, a sponsor and a deputy of the
deploying organisation, a checker, and two administrators; an adversarial environment that may end the organisation's
agreement, make the sponsor or the coordinator leave, let the affiliation claim lapse, raise a misuse flag, lose the
person's second factor, ask for erasure, let reviewers stay silent, fire events at the same instant, and fail the
downstream read-backs. Time is a bounded integer; every waiting state carries an absolute deadline.

Access is the person's state being one that grants access (active, or in recertification before the end). The
properties are 0035's invariants plus the organisation rules the adversarial review of 2026-11-28 added:

State properties (checked in every reachable state):
- N18 Expiry: no access at or after the effective end.
- N22 Deadlines: no waiting state past its deadline; the deadline never moves past its first anchor.
- N25 Offboarding: after a leaver report or the organisation's end, no account-holding state.
- ClaimCap (0035 point 8): after the affiliation claim lapsed, the end is at most the lapse plus the cap.
- ErasureHold (point 24): nothing is erased while a misuse flag stands.
- OrgBound (adversarial review O1): access only while the organisation's agreement holds, and never past its end.
- SponsorBound (0032 point 9): access only while the sponsor's engagement holds, or within the reassignment window.
- CoordinatorBound (adversarial review O2): access only while the organisation has a coordinator, or within a window.
- KillVisible (point 5): a downstream revocation unread past its SLA has raised an incident.
- OneSubject (N30, issue !2): renewal never creates a second subject for the same person.
- N59 (0038 point 4): a record keeps the engagement it was made under; a second engagement of the same person (0038
  point 31) never carries the first one's access.

Step properties (checked on every transition):
- N19 Guarded entry into access: second factor, end in the future, sponsor, agreement, coordinator, no flag.
- N20 No self-raise: a step the person makes raises access only by accepting an invitation someone else issued for
  that request, once (adversarial review R1: as drafted, N20 forbade activation itself).
- N21 Lift: a lift from suspension takes two administrators, never the person, and returns to the prior state or lower.
- N23 Silence: when a review stays unanswered past its deadline, access ends; escalation never goes back to the
  silent reviewer.
- N24 Precedence: a batch of same-instant events that includes a suspension leaves no access.
- N61 (0038 point 16): no change raises a suspended person's access, whatever it names.

    python tools/model_lifecycle.py           (the rule as drafted, then every broken variant)
"""
from __future__ import annotations

import argparse
import sys
from collections import deque
from typing import NamedTuple

T, LEASE, WAIT, CAP, SLA, ORG_END = 5, 2, 1, 1, 1, 4
BUDGET = 2                  # adversarial events per run: every pair of them, and each with the clock

ACCESS = frozenset({"active", "recert"})
WAITING = frozenset({"requested", "mail_ok", "sponsoring", "invited", "reactivation"})
ACCOUNT = frozenset({"invited", "active", "recert", "suspended", "disabled", "reactivation", "expired"})
RANK = {"active": 1, "recert": 1}          # access level; every other state grants none

ADVERSARIAL = frozenset({"lose factor", "misuse flagged", "coordinator reports leaver", "coordinator leaves",
                         "agreement ends", "sponsor leaves", "affiliation lapses"})

STATE_PROPS = ("N18", "N22", "N25", "OneSubject", "ErasureHold", "OrgBound", "SponsorBound", "CoordinatorBound",
               "KillVisible", "N59")
STEP_PROPS = ("N19", "N20", "N21", "N23", "N24", "ClaimCap", "N61")

# The rule as drafted in 0035, with the adversarial review's organisation rules (O1 to O3) folded in; each variant drops or bends
# one rule, and must break at least the properties named.
CASES = {
    "the rule as drafted, with the adversarial review's organisation rules": (None, ()),
    "expiry only from recertification (the walked fault)": ("ExpiryOnlyInRecert", ("N18",)),
    "activation without the second factor": ("NoFactorGuard", ("N19",)),
    "the person lifts their own suspension": ("SelfLift", ("N20", "N21")),
    "a lift returns to the prior state even after the end passed": ("LiftIgnoresEnd", ("N18", "N21")),
    "resubmitting resets the deadline": ("ResubmitResets", ("N22",)),
    "a silent review extends the lease": ("SilenceExtends", ("N23",)),
    "escalation goes back to the silent reviewer": ("EscalateToSilent", ("N23",)),
    "same-instant events in arrival order": ("ArrivalOrder", ("N24",)),
    "offboarding only from the active state": ("OffboardOnlyActive", ("N25",)),
    "a lapsed affiliation claim is ignored": ("ClaimIgnored", ("ClaimCap",)),
    "erasure ignores the misuse flag": ("EraseIgnoresFlag", ("ErasureHold",)),
    "the organisation's end does not reach its people (O1)": ("OrgNotCascaded", ("OrgBound", "N25")),
    "the sponsor's engagement is not a bound (0032 point 9)": ("NoSponsorRule", ("SponsorBound",)),
    "0035 as drafted: a coordinator's leaving changes nothing (O2)": ("NoCoordinatorRule", ("CoordinatorBound",)),
    "an invitation still accepted after a refusal (O3)": ("InvitationReplay", ("N20", "N25")),
    "a downstream read-back that never arrives raises nothing": ("SilentKill", ("KillVisible",)),
    "renewal by a new invitation: a second subject for one person (N30, issue !2 note 11)": ("RenewByNewInvitation",
                                                                                           ("OneSubject",)),
    "resending an invitation restarts its deadline (N31, issue !2 note 12)": ("ResendResets", ("N22",)),
    "a suspension stops a waiting state's deadline (O14)": ("SuspendStopsDeadline", ("N22",)),
    "offboarding leaves requests in flight (O15)": ("OffboardOnlyActive", ("N25",)),
    "a request accepted after the agreement ended or a leaver report (O15)": ("RequestAfterEnd", ("N25",)),
    "a grant moved between engagements (0038 point 31, L5)": ("GrantMoves", ("N59",)),
    "a raise accepted while suspended (0038 point 31)": ("RaiseWhileSuspended", ("N61",)),
}


class S(NamedTuple):
    t: int
    ps: str                 # the person's state
    end: int                # effective end, -1 before approval
    na: int                 # deadline of the waiting state, -1 when none
    anchor: int             # the first deadline set for this wait (N22), -1 when none
    prior: str              # state before a suspension
    mfa: bool
    flag: bool              # misuse flag (a negative claim)
    sp: bool                # sponsor's engagement active
    sp_left: int
    org: bool               # the organisation's agreement in force
    coord: bool             # the organisation has an active coordinator
    coord_left: int
    lapsed: int             # time the affiliation claim lapsed, -1
    leaver: bool            # the coordinator reported the person as a leaver
    review: int             # -1 no review open; else how many escalations so far
    silent: str             # who stayed silent last ("", "sponsor", "deputy")
    erase: int              # 0 none, 1 asked (held while flagged), 2 erased
    kill: int               # downstream layers whose removal is not yet read back
    kill_since: int
    incident: bool
    token: bool             # an invitation is outstanding and usable
    env: int                # adversarial events used so far
    dup: bool               # a second subject exists for this person (N30)
    e2: bool = False        # a second engagement of the same person (0038 point 31): another role, its own records
    on2: bool = False       # the access rests on the second engagement instead of the one it was made under (N59)


def init() -> S:
    return S(0, "none", -1, -1, -1, "", False, False, True, -1, True, True, -1, -1, False, -1, "", 0, 0, -1, False,
             False, 0, False)


class Step(NamedTuple):
    label: str
    actors: tuple           # who acts: "self", "sponsor", "deputy", "checker", "admin", "admin2", "coordinator", "env"
    s: S
    batch_suspend: bool = False


class Model:
    def __init__(self, bad: str | None = None):
        self.bad = bad

    # -- helpers ---------------------------------------------------------------------------------------------------
    def wait(self, s: S, ps: str, at: int, keep_anchor: bool = False) -> S:
        """Enter a waiting state with an absolute deadline; a resubmission keeps the first anchor (N22)."""
        anchor = s.anchor if keep_anchor and s.anchor >= 0 else at
        na = at if self.bad == "ResubmitResets" else anchor
        return s._replace(ps=ps, na=na, anchor=anchor)

    def leave_access(self, s: S, ps: str) -> S:
        """Leaving access starts the downstream revocation: three layers to read back (0035 point 5)."""
        keep = ps == "suspended" and s.ps in WAITING and self.bad != "SuspendStopsDeadline"
        out = s._replace(ps=ps, na=s.na if keep else -1, anchor=s.anchor if keep else -1, review=-1, silent="",
                         token=s.token if keep else False)
        if s.ps in ACCESS and ps not in ACCESS:
            out = out._replace(kill=3, kill_since=s.t)
        return out

    def may_enter(self, s: S) -> bool:
        guard = s.end > s.t and (s.sp or self.bad == "NoSponsorRule") and s.org and not s.flag and (s.coord or self.bad == "NoCoordinatorRule")             and (s.lapsed < 0 or self.bad == "ClaimIgnored")
        return guard if self.bad == "NoFactorGuard" else guard and s.mfa

    def offboard(self, s: S) -> S:
        """An offboarding event closes every account-holding state and every request in flight (adversarial review O15)."""
        if s.ps in ACCOUNT | WAITING | {"suspended"} and (s.ps in ACCESS or self.bad != "OffboardOnlyActive"):
            return self.leave_access(s, "offboarded")
        return s

    # -- the clock -------------------------------------------------------------------------------------------------
    def tick(self, s: S) -> S:
        s = s._replace(t=s.t + 1)
        t = s.t
        # downstream SLA
        if s.kill and t - s.kill_since > SLA and self.bad != "SilentKill":
            s = s._replace(incident=True)
        # windows after the sponsor or coordinator left
        if s.ps in ACCESS and not s.sp and t > s.sp_left + WAIT and self.bad != "NoSponsorRule":
            s = self.leave_access(s, "disabled")
        if (s.ps in ACCESS and not s.coord and t > s.coord_left + WAIT and self.bad != "NoCoordinatorRule"):
            s = self.leave_access(s, "disabled")
        # reviews: due one tick before the end; silence past the end ends access (N23)
        if s.ps == "active" and s.end - t == 1:
            s = s._replace(ps="recert", review=0, silent="")
        if s.ps in ACCESS and t >= s.end:
            if self.bad == "SilenceExtends" and s.ps == "recert":
                s = s._replace(end=t + LEASE)
            elif self.bad == "ExpiryOnlyInRecert" and s.ps != "recert":
                pass
            else:
                s = self.leave_access(s, "expired")
        # waiting states past their deadline end without access
        if s.ps in WAITING and t > s.na:
            s = s._replace(ps="refused" if s.ps != "invited" else "expired", na=-1, token=False)
        # erasure proceeds once nothing holds it
        if s.erase == 1 and s.ps in {"offboarded", "expired", "refused"} and (not s.flag or self.bad == "EraseIgnoresFlag"):
            s = s._replace(erase=2, ps="archived")
        return s

    # -- every step from a state -----------------------------------------------------------------------------------
    def steps(self, s: S):
        if s.ps == "archived":
            return
        ps = s.ps
        if s.t < T:
            yield Step("tick", ("env",), self.tick(s))
        # the person
        open_to = s.org and not s.leaver or self.bad == "RequestAfterEnd"     # O15: no request for an ended agreement or a leaver
        if ps == "none" and open_to:
            yield Step("request", ("self",), self.wait(s, "requested", s.t + WAIT))
        if ps == "refused" and s.t < T and open_to:
            if s.anchor >= s.t or self.bad == "ResubmitResets":
                yield Step("resubmit", ("self",), self.wait(s, "requested", s.t + WAIT, keep_anchor=True))
            else:
                yield Step("new request", ("self",), self.wait(s._replace(anchor=-1), "requested", s.t + WAIT))
        if ps == "requested":
            yield Step("verify mail", ("self",), s._replace(ps="mail_ok"))
        if ps in {"invited", "active", "recert"} and not s.mfa:
            yield Step("enrol factor", ("self",), s._replace(mfa=True))
        if (ps == "invited" and s.token) or (self.bad == "InvitationReplay" and ps == "refused" and s.end > s.t):
            if self.may_enter(s) or self.bad in {"NoFactorGuard", "InvitationReplay"}:
                if self.may_enter(s):
                    yield Step("accept invitation", ("self",), s._replace(ps="active", na=-1, token=False))
        if ps in {"disabled", "expired"} and s.t < T:
            yield Step("ask reactivation", ("self",), self.wait(s, "reactivation", s.t + WAIT))
        if ps == "expired" and s.t < T and s.org and not s.leaver:
            if self.bad == "RenewByNewInvitation":       # a new invitation makes a second subject while the old one waits
                yield Step("sponsor renews", ("sponsor",), self.wait(s._replace(dup=True, end=min(s.t + LEASE, ORG_END),
                                                                              token=True), "invited", s.t + WAIT))
            else:                                        # N30: the same subject, re-enabled through a reactivation
                yield Step("sponsor renews", ("sponsor",), self.wait(s, "reactivation", s.t + WAIT))
        if ps == "invited" and s.token and s.t <= s.na:
            resent = s._replace(na=s.t + WAIT) if self.bad == "ResendResets" else s
            yield Step("sponsor resends invitation", ("sponsor",), resent)
        if ps in ACCESS and s.mfa:
            yield Step("lose factor", ("env",), s._replace(mfa=False))
        if s.erase == 0 and ps != "none":
            yield Step("ask erasure", ("self",), s._replace(erase=1))
        # the deploying organisation
        if ps == "mail_ok":
            yield Step("checker passes", ("checker",), s._replace(ps="sponsoring"))
            yield Step("checker refuses", ("checker",), s._replace(ps="refused", na=-1))
        if ps == "sponsoring" and s.sp:
            end = min(s.t + LEASE, ORG_END)
            yield Step("sponsor approves", ("sponsor",), self.wait(s._replace(end=end, token=True), "invited", s.t + WAIT))
            refused = s._replace(ps="refused", na=-1)
            if self.bad == "InvitationReplay":
                refused = refused._replace(end=end)      # the invitation of an earlier approval stays usable
            yield Step("sponsor refuses", ("sponsor",), refused)
        if ps == "reactivation" and self.may_enter(s._replace(end=min(s.t + LEASE, ORG_END))):
            yield Step("two admins reactivate", ("admin", "admin2"),
                       s._replace(ps="active", end=min(s.t + LEASE, ORG_END), na=-1))
        if ps == "recert" and s.review >= 0:
            reviewer = "sponsor" if s.review == 0 else "deputy"
            if self.may_enter(s._replace(end=min(s.t + LEASE, ORG_END))):
                yield Step("review keeps", (reviewer,), s._replace(ps="active", end=min(s.t + LEASE, ORG_END),
                                                                 review=-1, silent=""))
            if s.review < 1:
                target = reviewer if self.bad == "EscalateToSilent" else "deputy"
                yield Step("reviewer silent: escalate", (target,), s._replace(review=s.review + 1, silent=reviewer))
        if ps in ACCOUNT | WAITING and ps != "suspended":
            yield Step("admin suspends", ("admin",), self.leave_access(s._replace(prior=ps), "suspended"))
        if ps == "suspended":
            back = s.prior
            if back in WAITING and s.t > s.anchor and self.bad != "SuspendStopsDeadline":
                back = "refused"
            ok = back not in ACCESS or self.may_enter(s) or self.bad == "LiftIgnoresEnd"
            if self.bad == "SelfLift":
                yield Step("person lifts", ("self",), s._replace(ps=back, prior=""))
            elif ok:
                lifted = s._replace(ps=back, prior="")
                if back == "refused":
                    lifted = lifted._replace(na=-1, token=False)
                yield Step("two admins lift", ("admin", "admin2"), lifted)
            else:
                yield Step("two admins lift (lower)", ("admin", "admin2"), s._replace(ps="disabled", prior=""))
        if not s.flag:
            yield Step("misuse flagged", ("admin",), self.leave_access(s._replace(flag=True, prior=ps), "suspended")
                       if ps in ACCOUNT and ps != "suspended" else s._replace(flag=True))
        # a batch at one instant: a review keep and a suspension together (N24)
        if ps == "recert":
            keep = s._replace(ps="active", end=min(s.t + LEASE, ORG_END), review=-1)
            susp = self.leave_access(s._replace(prior=ps), "suspended")
            out = keep if self.bad == "ArrivalOrder" else susp    # declared order: suspend first, most restrictive
            yield Step("same instant: keep and suspend", ("sponsor", "admin"), out, batch_suspend=True)
        # the partner organisation and the coordinator
        if not s.leaver and ps != "none":
            yield Step("coordinator reports leaver", ("coordinator",), self.offboard(s._replace(leaver=True)))
        if s.coord:
            yield Step("coordinator leaves", ("env",), s._replace(coord=False, coord_left=s.t))
        if s.org:
            ended = s._replace(org=False)
            yield Step("agreement ends", ("env",), ended if self.bad == "OrgNotCascaded" else self.offboard(ended))
        if s.sp:
            yield Step("sponsor leaves", ("env",), s._replace(sp=False, sp_left=s.t))
        if s.lapsed < 0 and ps != "none":
            lapsed = s._replace(lapsed=s.t)
            if self.bad != "ClaimIgnored" and lapsed.end >= 0:
                lapsed = lapsed._replace(end=min(lapsed.end, s.t + CAP))
                if ps == "active":
                    lapsed = lapsed._replace(ps="recert", review=0, silent="")
            yield Step("affiliation lapses", ("env",), lapsed)
        if s.kill:
            yield Step("downstream read-back", ("env",), s._replace(kill=s.kill - 1, kill_since=s.kill_since if s.kill > 1 else -1))
        # a second engagement of the same person (0038 point 31): its own records; the first one's stay where they are
        if not s.e2 and ps in ACCOUNT and s.org and not s.leaver:
            yield Step("sponsor opens a second engagement", ("sponsor",), s._replace(e2=True))
        if self.bad == "GrantMoves" and s.e2 and not s.on2 and ps in ACCESS | {"expired"}:
            yield Step("grant moved to the second engagement", ("sponsor",),
                       s._replace(on2=True, ps="active", end=min(s.t + LEASE, ORG_END)))
        if self.bad == "RaiseWhileSuspended" and ps == "suspended" and s.prior in ACCESS:
            yield Step("renewal signed while suspended", ("sponsor",), s._replace(end=min(s.t + LEASE, ORG_END) + 1))

    # -- properties -----------------------------------------------------------------------------------------------
    def state_violations(self, s: S) -> list[str]:
        v = []
        acc = s.ps in ACCESS
        if acc and s.t >= s.end:
            v.append("N18")
        if s.ps in WAITING and (s.t > s.na or (s.anchor >= 0 and s.na > s.anchor)):
            v.append("N22")
        elif s.ps in WAITING and s.anchor < 0:
            v.append("N22")
        if (s.leaver or not s.org) and s.ps in ACCOUNT:
            v.append("N25")
        if s.erase == 2 and s.flag:
            v.append("ErasureHold")
        if acc and (not s.org or s.end > ORG_END):
            v.append("OrgBound")
        if acc and not s.sp and s.t > s.sp_left + WAIT:
            v.append("SponsorBound")
        if acc and not s.coord and s.t > s.coord_left + WAIT:
            v.append("CoordinatorBound")
        if s.kill and s.t - s.kill_since > SLA and not s.incident:
            v.append("KillVisible")
        if s.dup:
            v.append("OneSubject")
        if s.on2:
            v.append("N59")
        return v

    def step_violations(self, a: S, st: Step) -> list[str]:
        b, v = st.s, []
        entered = a.ps not in ACCESS and b.ps in ACCESS
        if entered and not (b.mfa and b.end > b.t and b.sp and b.org and b.coord and not b.flag):
            v.append("N19")
        if "self" in st.actors and RANK.get(b.ps, 0) > RANK.get(a.ps, 0):
            if not (st.label == "accept invitation" and a.ps == "invited" and a.token):
                v.append("N20")
        if a.ps == "suspended" and b.ps in ACCESS | WAITING:
            if "self" in st.actors or len(set(st.actors)) < 2 or RANK.get(b.ps, 0) > RANK.get(a.prior, 0) \
                    or (b.ps in ACCESS and b.t >= b.end):
                v.append("N21")
        if st.label == "reviewer silent: escalate" and st.actors[0] == b.silent:
            v.append("N23")
        if st.label == "tick" and a.ps == "recert" and a.review >= 0 and b.t >= a.end and b.ps in ACCESS:
            v.append("N23")
        if b.lapsed >= 0 and b.ps in ACCESS and (b.end > a.end if a.lapsed >= 0 else b.end > b.t + CAP):
            v.append("ClaimCap")
        if st.batch_suspend and b.ps in ACCESS:
            v.append("N24")
        if a.ps == "suspended" and b.end > a.end >= 0:
            v.append("N61")
        return v

    def canon(self, s: S) -> S:
        """Forget what can no longer change the future, so equal futures are one state."""
        t = s.t
        if s.ps != "suspended":
            s = s._replace(prior="")
        if s.ps != "recert":
            s = s._replace(review=-1, silent="")
        if s.ps not in WAITING | {"refused", "suspended"}:
            s = s._replace(na=-1, anchor=-1)
        if s.ps not in ACCESS | {"invited", "suspended", "reactivation"} and not (
                self.bad == "InvitationReplay" and s.ps == "refused"):
            s = s._replace(end=-1)
        if s.sp or t > s.sp_left + WAIT:
            s = s._replace(sp_left=-9 if not s.sp else -1)
        if s.coord or t > s.coord_left + WAIT:
            s = s._replace(coord_left=-9 if not s.coord else -1)
        if s.lapsed >= 0:
            s = s._replace(lapsed=0)
        if s.kill == 0:
            s = s._replace(kill_since=-1)
        elif s.incident:
            s = s._replace(kill_since=-9)
        if s.ps == "archived":
            s = S(t, "archived", -1, -1, -1, "", False, s.flag, True, -1, True, True, -1, -1, False, -1, "", 2, s.kill,
                  s.kill_since, s.incident, False, s.env, s.dup, False, s.on2)
        return s

    def explore(self, limit: int = 3_000_000, until: tuple = ()):
        """Every reachable state, or, with `until`, only as far as the first step that has broken every property in it:
        enough to prove that a broken variant breaks what it names."""
        seen, queue, found = {init()}, deque([init()]), {}
        while queue and not (until and all(p in found for p in until)):
            a = queue.popleft()
            for st in self.steps(a):
                if st.label in ADVERSARIAL:
                    if a.env >= BUDGET:
                        continue
                    st = st._replace(s=st.s._replace(env=a.env + 1))
                for p in self.step_violations(a, st) + self.state_violations(st.s):
                    found.setdefault(p, (a, st.label, st.s))
                c = self.canon(st.s)
                if c not in seen:
                    if len(seen) >= limit:
                        raise RuntimeError("state limit reached")
                    seen.add(c)
                    queue.append(c)
        return len(seen), found


def broke_as_intended(bad: str | None, must_break: tuple, found: dict) -> bool:
    if bad is None:
        return not found
    return all(p in found for p in must_break)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--case", help="run one case by its variant name")
    ap.add_argument("--trace", action="store_true", help="print the first violating step of each property")
    a = ap.parse_args(argv)
    ok = True
    for name, (bad, must) in CASES.items():
        if a.case and a.case != (bad or "drafted"):
            continue
        n, found = Model(bad).explore()
        good = broke_as_intended(bad, must, found)
        ok &= good
        print(f"{'ok ' if good else 'BAD'} {n:>8} states  {name}: {', '.join(sorted(found)) or 'all properties hold'}")
        if a.trace or not good:
            for p, (s0, label, s1) in sorted(found.items()):
                print(f"      {p}: from {s0.ps} at t={s0.t} (end {s0.end}) by '{label}' to {s1.ps} at t={s1.t}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
