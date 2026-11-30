# SPDX-License-Identifier: EUPL-1.2
"""Two routes to one application: a seat from a partner's pool, or a direct seat from the application's owner team
(decision 0035 D5; decision 0037 section 6), checked exhaustively.

Two people work for one partner, whose account manager holds a pool of POOL seats for the application. Person "a" is
also a sole trader with an engagement of their own. The owner team may give either a direct seat, resting on the
partner's engagement or (for "a") on their own. The model explores every interleaving of the account manager, the
owner team, the home's root owner, the partner's leaver reports and the clock, and checks:

  N47 A direct seat has an end at most RENEW ahead; only its sponsor's act moves it, never the clock.
  N48 One person, one route per application, across classes and engagements.
  N49 A direct seat resting on the partner's engagement ends with the partner's leaver report.
  N50 When the owner team dissolves, the root owner holds the direct seats: keep, end or hand over, never extend.
  N51 Taking a person out of the pool leaves them without access by either route.
  N55 After an unassignment, no route for that person without the partner's new attestation.
  N56 Direct seats of the partner's people count against the partner's pool.
  N57 A leaver report on any of a person's engagements suspends all their routes in the application until reviewed.

Each broken variant drops one guard and must break its property; the honest model must break none.

    python tools/model_routes.py
"""
import sys
from collections import deque
from typing import NamedTuple

PEOPLE = ("a", "b")
POOL = 1
RENEW = 2
MAX_T = 4


class S(NamedTuple):
    t: int
    pool: frozenset        # people with a pool seat
    direct: frozenset      # (person, via) with via "partner" or "own"
    ends: tuple            # (end of a's direct seat, end of b's)
    sponsor: str           # of the direct seats: "team" or "root"
    team: bool
    engaged: frozenset     # people still engaged with the partner
    blocked: frozenset     # unassigned from the pool, waiting for the partner's new attestation
    review: frozenset      # leaver-reported elsewhere: all routes suspended until a review decides


def init() -> S:
    return S(0, frozenset(), frozenset(), (0, 0), "team", True, frozenset(PEOPLE), frozenset(), frozenset())


def holds(s: S, p: str) -> int:
    return (p in s.pool) + sum(1 for q, _ in s.direct if q == p)


def end_of(s: S, p: str) -> int:
    return s.ends[PEOPLE.index(p)]


def set_end(s: S, p: str, e: int) -> S:
    ends = list(s.ends)
    ends[PEOPLE.index(p)] = e
    return s._replace(ends=tuple(ends))


class Model:
    def __init__(self, bad: str | None = None):
        self.bad = bad

    def partner_used(self, s: S) -> int:
        n = len(s.pool)
        if self.bad != "DirectOutsidePool":
            n += sum(1 for _, via in s.direct if via == "partner")
        return n

    def may_add(self, s: S, p: str) -> bool:
        if p in s.review:
            return False
        if p in s.blocked and self.bad != "DirectAfterUnassign":
            return False
        return holds(s, p) == 0 or self.bad == "TwoRoutes"

    def steps(self, s: S):
        for p in PEOPLE:
            if p in s.engaged and p not in s.pool and p not in s.blocked and p not in s.review and \
                    (holds(s, p) == 0 or self.bad == "TwoRoutes") and self.partner_used(s) < POOL:
                yield f"manager assigns {p}", "manager", s._replace(pool=s.pool | {p}), "act"
            if p in s.pool:
                nxt = s._replace(pool=s.pool - {p}, blocked=s.blocked | {p})
                yield f"manager unassigns {p}", "manager", nxt, "act"
            if p in s.blocked and p in s.engaged:
                yield f"partner attests {p} again", "partner", s._replace(blocked=s.blocked - {p}), "act"
            vias = ["partner"] + (["own"] if p == "a" else [])
            for via in vias:
                if not s.team or (p, via) in s.direct or not self.may_add(s, p):
                    continue
                if via == "partner" and (p not in s.engaged or self.partner_used(s) >= POOL):
                    continue
                nxt = set_end(s._replace(direct=s.direct | {(p, via)}, sponsor="team"), p, s.t + RENEW)
                yield f"team grants {p} a direct seat via {via}", "team", nxt, "act"
            for (q, via) in s.direct:
                if q != p:
                    continue
                live = s.t < end_of(s, p)
                if live and s.sponsor == "team" and s.team and end_of(s, p) < s.t + RENEW and p not in s.review:
                    yield f"team renews {p}", "team", set_end(s, p, s.t + RENEW), "act"
                if live and s.sponsor == "root" and self.bad == "RootExtends" and end_of(s, p) < s.t + RENEW:
                    yield f"root extends {p}", "root", set_end(s, p, s.t + RENEW), "act"
                if live and self.bad == "OpenEnded" and end_of(s, p) < MAX_T + 3:
                    yield f"team sets no end for {p}", "team", set_end(s, p, MAX_T + 3), "act"
                yield f"{s.sponsor} ends {p}'s direct seat", s.sponsor, s._replace(direct=s.direct - {(q, via)}), "act"
            if p in s.engaged:
                nxt = s._replace(engaged=s.engaged - {p}, pool=s.pool - {p}, blocked=s.blocked - {p})
                if self.bad != "DirectOutsideTheEngagement":
                    nxt = nxt._replace(direct=frozenset(d for d in nxt.direct if d != (p, "partner")))
                if self.bad != "LeaverIgnoresOtherEngagement" and any(q == p for q, _ in nxt.direct):
                    nxt = nxt._replace(review=nxt.review | {p})
                yield f"partner reports {p} as a leaver", "partner", nxt, "act"
            if p in s.review:
                yield f"a review keeps {p}'s other route", "review", s._replace(review=s.review - {p}), "act"
                yield f"a review ends {p}'s other routes", "review", s._replace(
                    review=s.review - {p}, direct=frozenset(d for d in s.direct if d[0] != p)), "act"
        if s.direct and s.sponsor == "root" and not s.team:
            yield "root hands the seats to another team", "root", s._replace(sponsor="team", team=True), "act"
        if s.team:
            nxt = s._replace(team=False)
            if self.bad != "TeamDissolvesOrphans":
                nxt = nxt._replace(sponsor="root")
            yield "owner team dissolves", "team", nxt, "act"
        if s.t < MAX_T:
            nxt = s._replace(t=s.t + 1)
            for (p, via) in s.direct:
                if self.bad == "SilenceRenews" and end_of(nxt, p) <= nxt.t:
                    nxt = set_end(nxt, p, nxt.t + 1)
                if end_of(nxt, p) <= nxt.t:
                    nxt = nxt._replace(direct=nxt.direct - {(p, via)})
            yield "a tick passes", "clock", nxt, "clock"

    def violations(self, a: S, label: str, actor: str, b: S, kind: str) -> list[str]:
        v = []
        for p in PEOPLE:
            has = any(q == p for q, _ in b.direct)
            if has and end_of(b, p) - b.t > RENEW:
                v.append("N47")
            if kind == "clock" and has and end_of(b, p) > end_of(a, p):
                v.append("N47")
            if holds(b, p) > 1:
                v.append("N48")
            if (p, "partner") in b.direct and p not in b.engaged:
                v.append("N49")
            if actor == "root" and has and end_of(b, p) > end_of(a, p):
                v.append("N50")
            if label == f"manager unassigns {p}" and holds(b, p):
                v.append("N51")
            if p in a.blocked and holds(b, p) > holds(a, p):
                v.append("N55")
            if label == f"partner reports {p} as a leaver" and holds(b, p) and p not in b.review:
                v.append("N57")
        if len(b.pool) + sum(1 for _, via in b.direct if via == "partner") > POOL:
            v.append("N56")
        if b.direct and b.sponsor == "team" and not b.team:
            v.append("N50")
        return v

    def explore(self):
        seen, queue, found = {init()}, deque([init()]), {}
        while queue:
            a = queue.popleft()
            for label, actor, b, kind in self.steps(a):
                for n in self.violations(a, label, actor, b, kind):
                    found.setdefault(n, f"{label} at t={a.t}")
                if b not in seen:
                    seen.add(b)
                    queue.append(b)
        return len(seen), found


VARIANTS = {
    "a direct seat without an end": ("OpenEnded", ("N47",)),
    "the clock renews a direct seat": ("SilenceRenews", ("N47",)),
    "two routes for one person": ("TwoRoutes", ("N48",)),
    "a direct seat survives the partner's leaver report": ("DirectOutsideTheEngagement", ("N49",)),
    "the owner team dissolves and nobody holds the seats": ("TeamDissolvesOrphans", ("N50",)),
    "the root owner extends": ("RootExtends", ("N50",)),
    "a direct seat right after an unassignment": ("DirectAfterUnassign", ("N55",)),
    "direct seats outside the partner's pool": ("DirectOutsidePool", ("N56",)),
    "a leaver report ignores the person's other engagement": ("LeaverIgnoresOtherEngagement", ("N57",)),
}


def main() -> int:
    states, found = Model().explore()
    ok = not found
    print(f"honest model: {states} states, {'no violation' if ok else found}")
    for name, (bad, must) in VARIANTS.items():
        _, f = Model(bad).explore()
        broke = all(m in f for m in must)
        ok &= broke
        print(f"{'ok  ' if broke else 'MISS'} {name}: {', '.join(sorted(f)) or 'nothing broke'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
