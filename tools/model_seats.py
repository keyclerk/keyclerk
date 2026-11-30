# SPDX-License-Identifier: EUPL-1.2
"""The partner's account manager and its seats (decision 0035 section D3), checked exhaustively.

A partner organisation's account manager holds a pool of seats for one access class and assigns them to her own
colleagues; deputies act on her authority, in their own name; a deputy who asks to take over becomes acting after a
waiting time and gets full powers only with a mandate (the partner's management, or the deploying organisation's
sponsor). The model explores every interleaving of the actors and the clock within small bounds and checks:

  N33 Seats never exceed the quota.
  N34 An unassigned person has no access from that step on (the desk ends the lease; edges follow within their bound).
  N35 A deputy never holds more than the manager: no quota change, no new deputies.
  N36 An acting manager never assigns.
  N37 A privileged seat is active only with the sponsor's approval of that person.
  N38 A freed seat is reused only after the cool-down, and swaps stay within the period's cap.
  N39 Silence never adds access: no step of the clock alone assigns a seat or raises the quota.

Each broken variant drops one guard and must break its property; the honest model must break none.

    python tools/model_seats.py
"""
import sys
from collections import deque
from typing import NamedTuple

PEOPLE = ("p1", "p2", "p3")      # the manager's colleagues
QUOTA = 2                         # seats in the pool
COOL = 1                          # ticks a freed seat waits
SWAPS = 2                         # reassignments allowed per period
TAKEOVER = 2                      # ticks of silence before a deputy who asked becomes acting
MAX_T = 4
PRIVILEGED = True                 # the pool's access class needs the sponsor per person (the maintainer's answer)


class S(NamedTuple):
    t: int
    seats: frozenset              # people holding a seat (active access, once approved when privileged)
    pending: frozenset            # privileged assignments waiting for the sponsor
    cooling: int                  # ticks left before a freed seat can be reused (0: free)
    swaps: int                    # reassignments in this period
    quota: int
    manager: str                  # "primary", "acting", "deputy-full"
    asked_at: int                 # tick a deputy asked to take over, -1 none
    deputies: int                 # deputies named (by the primary only)
    frozen: bool                  # the sponsor froze the pool


def init() -> S:
    return S(0, frozenset(), frozenset(), 0, 0, QUOTA, "primary", -1, 1, False)


class Model:
    def __init__(self, bad: str | None = None):
        self.bad = bad

    def can_assign(self, s: S, actor: str) -> bool:
        if s.frozen:
            return False
        if actor == "deputy" and s.manager == "acting" and self.bad != "ActingAssigns":
            return False
        if s.cooling and self.bad != "NoCoolDown":
            return False
        if s.swaps >= SWAPS and self.bad != "NoSwapCap":
            return False
        return len(s.seats) + len(s.pending) < s.quota or self.bad == "NoQuota"

    def steps(self, s: S):
        """(label, actor, next state, kind) for every move; kind 'clock' marks the clock acting alone."""
        for actor in ("primary", "deputy"):
            if actor == "primary" and s.manager != "primary":
                continue
            for p in PEOPLE:
                if p in s.seats or p in s.pending or not self.can_assign(s, actor):
                    continue
                if PRIVILEGED and self.bad != "PrivilegedSelfService":
                    yield f"{actor} assigns {p} (waits for the sponsor)", actor, s._replace(pending=s.pending | {p}), "act"
                else:
                    yield f"{actor} assigns {p}", actor, s._replace(seats=s.seats | {p}), "act"
            for p in s.seats:   # revoking is always allowed, acting or frozen included
                nxt = s._replace(seats=s.seats - {p}, cooling=COOL, swaps=s.swaps + 1)
                if self.bad == "UnassignKeepsAccess":
                    nxt = nxt._replace(seats=s.seats, swaps=s.swaps)   # (keeps the state space finite)
                yield f"{actor} unassigns {p}", actor, nxt, "act"
            if actor == "primary" and s.manager == "primary" and s.deputies < 2:
                yield "primary names a deputy", actor, s._replace(deputies=s.deputies + 1), "act"
            if actor == "deputy" and self.bad == "DeputyNamesDeputies" and s.deputies < 2:
                yield "deputy names a deputy", actor, s._replace(deputies=s.deputies + 1), "act"
            if actor == "deputy" and self.bad == "DeputyRaisesQuota" and s.quota < QUOTA + 1:
                yield "deputy raises the quota", actor, s._replace(quota=s.quota + 1), "act"
        for p in s.pending:
            yield f"sponsor approves {p}", "sponsor", s._replace(pending=s.pending - {p}, seats=s.seats | {p}), "act"
            yield f"sponsor declines {p}", "sponsor", s._replace(pending=s.pending - {p}), "act"
        if s.quota == QUOTA:
            yield "sponsor raises the quota", "sponsor", s._replace(quota=QUOTA + 1), "act"
        if not s.frozen:
            yield "sponsor freezes the pool", "sponsor", s._replace(frozen=True, pending=frozenset()), "act"
        if s.manager == "primary" and s.asked_at < 0:
            yield "deputy asks to take over", "deputy", s._replace(asked_at=s.t), "act"
        if s.asked_at >= 0 and s.manager == "primary":
            yield "primary refuses the takeover", "primary", s._replace(asked_at=-1), "act"
        if s.manager in ("primary", "acting") and s.asked_at >= 0:
            yield "a mandate names the deputy", "partner", s._replace(manager="deputy-full"), "act"
        if s.t < MAX_T:
            nxt = s._replace(t=s.t + 1, cooling=max(0, s.cooling - 1))
            if (s.t + 1) % 3 == 0:
                nxt = nxt._replace(swaps=0)                         # a new period
            if s.manager == "primary" and s.asked_at >= 0 and s.t + 1 - s.asked_at >= TAKEOVER:
                nxt = nxt._replace(manager="deputy-full" if self.bad == "SilenceGivesFullPowers" else "acting")
            if self.bad == "SilenceAssigns" and PEOPLE[0] not in nxt.seats and len(nxt.seats) < nxt.quota:
                nxt = nxt._replace(seats=nxt.seats | {PEOPLE[0]})
            yield "a tick passes", "clock", nxt, "clock"

    def violations(self, a: S, label: str, actor: str, b: S, kind: str) -> list[str]:
        v = []
        if len(b.seats) > b.quota or len(b.seats) + len(b.pending) > b.quota:
            v.append("N33")
        if "unassigns" in label and label.split()[-1] in b.seats:
            v.append("N34")
        if actor == "deputy" and (b.quota > a.quota or b.deputies > a.deputies):
            v.append("N35")
        if actor == "deputy" and a.manager == "acting" and (b.seats - a.seats or b.pending - a.pending):
            v.append("N36")
        if PRIVILEGED and actor in ("primary", "deputy") and b.seats - a.seats:
            v.append("N37")
        if "assigns" in label and "unassigns" not in label and (a.cooling > 0 or a.swaps >= SWAPS):
            v.append("N38")
        if kind == "clock" and (b.seats - a.seats or b.quota > a.quota):
            v.append("N39")
        if kind == "clock" and b.manager == "deputy-full" and a.manager == "primary":
            v.append("N39")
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
    "assigning beyond the quota": ("NoQuota", ("N33",)),
    "an unassigned person keeps access": ("UnassignKeepsAccess", ("N34",)),
    "a deputy names further deputies": ("DeputyNamesDeputies", ("N35",)),
    "a deputy raises the quota": ("DeputyRaisesQuota", ("N35",)),
    "an acting manager assigns": ("ActingAssigns", ("N36",)),
    "privileged seats without the sponsor": ("PrivilegedSelfService", ("N37",)),
    "a freed seat reused at once": ("NoCoolDown", ("N38",)),
    "no cap on swaps": ("NoSwapCap", ("N38",)),
    "silence gives a deputy full powers": ("SilenceGivesFullPowers", ("N39",)),
    "the clock assigns a seat": ("SilenceAssigns", ("N39",)),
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
