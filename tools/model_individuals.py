# SPDX-License-Identifier: EUPL-1.2
"""A private individual on a visit, with a companion who depends on them (decision 0035 D4; decision 0037), checked
exhaustively.

A private person comes on a host's invitation, with no organisation behind them. The host is their sponsor; when the
host leaves, one of the place's front-office people holds the sponsorship and may hand it to a new host within a
grace period. Reception may have filed the request on the person's behalf. They may bring a companion who depends on
them. The model explores every interleaving of the hosts, two front-office people, the visitor, the companion, an
escort and the clock within small bounds and checks:

  N40 Access always has an end, at most RENEW ahead; only a sponsor's act moves it, never the clock.
  N41 The fallback holder keeps, ends or hands over, and never extends.
  N42 A companion never holds access the principal does not hold.
  N43 A relation never admits: a companion's access needs their own check at the door.
  N44 A dependent companion is never on site without the principal or an escort.
  N52 Presence ends with access: at the next tick after access ends nobody of the visit is on site; an escort shows a
      companion out, never keeps them in.
  N53 The first renewal after a handover needs a second key.
  N54 A sponsor's departure caps the end at the leave plus GRACE; a host whose leave is known cannot renew.
  N58 The front-office person who filed for the visitor never holds their sponsorship (0032 point 25).

Each broken variant drops one guard and must break its property; the honest model must break none.

    python tools/model_individuals.py
"""
import sys
from collections import deque
from typing import NamedTuple

RENEW = 2      # the longest a renewal reaches ahead (a visit window, or the recurring period)
GRACE = 1      # how long a departed sponsor's sponsorship lasts unless handed over
MAX_T = 5
FRONT = ("fo1", "fo2")


class S(NamedTuple):
    t: int
    end: int             # the tick access ends
    access: bool         # the principal's access
    sponsor: str         # "host", "fo1", "fo2" (the fallback holder), or "host2" (a host it was handed to)
    host_here: bool      # the first host still works here
    leave_known: bool    # the first host's leave date is known
    key_due: bool        # the next renewal needs a second key (after a handover)
    filer: str           # the front-office person who filed for the visitor, or ""
    checked: bool        # the companion's own check at the door
    comp: bool           # the companion's access
    p_in: bool
    c_in: bool
    escort: bool


def init() -> S:
    return S(0, RENEW, True, "host", True, False, False, "", False, False, False, False, False)


class Model:
    def __init__(self, bad: str | None = None):
        self.bad = bad

    def end_access(self, s: S) -> S:
        return s._replace(access=False, comp=False if self.bad != "CompanionOutlives" else s.comp)

    def steps(self, s: S):
        """(label, actor, next state, kind); kind 'clock' marks the clock acting alone."""
        live = s.access and s.t < s.end
        if s.t == 0 and not s.filer and s.sponsor == "host" and s.host_here:
            for fo in FRONT:
                yield f"{fo} files the request on the visitor's behalf", fo, s._replace(filer=fo), "act"
        # renewals: the first host (not once the leave is known), or the host it was handed to (second key first)
        if live and s.end < s.t + RENEW:
            if s.sponsor == "host" and s.host_here and (not s.leave_known or self.bad == "RenewBeforeLeaving"):
                yield "host renews", "host", s._replace(end=s.t + RENEW), "act"
            if s.sponsor == "host2" and (not s.key_due or self.bad == "HandoverRenewsAlone"):
                yield "new host renews", "host2", s._replace(end=s.t + RENEW, key_due=False), "act"
            if s.sponsor in FRONT and self.bad == "FrontExtends":
                yield "front office extends", s.sponsor, s._replace(end=s.t + RENEW), "act"
        if s.sponsor == "host2" and s.key_due:
            yield "a second key approves the next renewal", "second", s._replace(key_due=False), "act"
        if live and self.bad == "OpenEnded" and s.end < MAX_T + 3:
            yield "host sets no end", "host", s._replace(end=MAX_T + 3), "act"
        if s.host_here and not s.leave_known:
            yield "the host's leave date becomes known", "hr", s._replace(leave_known=True), "act"
        if s.host_here:
            for fo in FRONT:
                if fo == s.filer and self.bad != "FilerHolds":
                    continue
                nxt = s._replace(host_here=False)
                if self.bad != "HostLeaveOrphans":
                    nxt = nxt._replace(sponsor=fo if s.sponsor == "host" else s.sponsor)
                if s.sponsor == "host" and self.bad != "LeaveKeepsFullTerm":
                    nxt = nxt._replace(end=min(s.end, s.t + GRACE))
                yield f"host leaves, {fo} holds", "hr", nxt, "act"
        if s.sponsor in FRONT and s.access:
            yield f"{s.sponsor} hands the sponsorship to a new host", s.sponsor, s._replace(
                sponsor="host2", key_due=True), "act"
        if s.access:
            yield f"{s.sponsor} ends the access", s.sponsor, self.end_access(s), "act"
        if not s.checked:
            yield "companion is checked at the door", "front", s._replace(checked=True), "act"
        if not s.comp and live and (s.checked or self.bad == "RelationAdmits"):
            yield "companion admitted", "front", s._replace(comp=True), "act"
        if live and not s.p_in:
            yield "principal enters", "visitor", s._replace(p_in=True), "act"
        if s.p_in and (not s.c_in or s.escort or self.bad == "PrincipalLeavesCompanion"):
            yield "principal leaves", "visitor", s._replace(p_in=False), "act"
        if s.comp and not s.c_in and (s.p_in or s.escort or self.bad == "CompanionAlone"):
            yield "companion enters", "visitor", s._replace(c_in=True), "act"
        if s.c_in:
            yield "companion leaves", "visitor", s._replace(c_in=False), "act"
        if not s.escort:
            yield "an escort joins the companion", "front", s._replace(escort=True), "act"
        if s.escort and (s.p_in or not s.c_in):
            yield "the escort leaves", "front", s._replace(escort=False), "act"
        if s.t < MAX_T:
            nxt = s._replace(t=s.t + 1)
            if self.bad == "SilenceRenews" and nxt.access and nxt.end <= nxt.t:
                nxt = nxt._replace(end=nxt.t + 1)
            if nxt.end <= nxt.t and nxt.access:
                nxt = self.end_access(nxt)
            # presence follows access: whoever has none is shown out (an escort leads the companion out)
            if not nxt.access:
                nxt = nxt._replace(p_in=False)
            if not nxt.comp and not (self.bad == "EscortKeepsPresence" and nxt.escort):
                nxt = nxt._replace(c_in=False)
            yield "a tick passes", "clock", nxt, "clock"

    def violations(self, a: S, label: str, actor: str, b: S, kind: str) -> list[str]:
        v = []
        if b.access and b.end - b.t > RENEW:
            v.append("N40")
        if kind == "clock" and b.end > a.end:
            v.append("N40")
        if actor in FRONT and b.end > a.end:
            v.append("N41")
        if b.access and b.sponsor == "host" and not b.host_here:
            v.append("N41")
        if b.comp and not (b.access and b.t < b.end):
            v.append("N42")
        if b.comp and not a.comp and not b.checked:
            v.append("N43")
        if b.c_in and not (b.p_in or b.escort):
            v.append("N44")
        if kind == "clock" and ((b.p_in and not b.access) or (b.c_in and not b.comp)):
            v.append("N52")
        if label == "new host renews" and a.key_due:
            v.append("N53")
        if label == "host renews" and a.leave_known:
            v.append("N54")
        if a.host_here and not b.host_here and a.sponsor == "host" and b.access and b.end > a.t + GRACE:
            v.append("N54")
        if b.filer and b.sponsor == b.filer:
            v.append("N58")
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
    "access without an end": ("OpenEnded", ("N40",)),
    "the clock renews": ("SilenceRenews", ("N40",)),
    "the host leaves and nobody holds the sponsorship": ("HostLeaveOrphans", ("N41",)),
    "the front office extends": ("FrontExtends", ("N41",)),
    "a companion outlives the principal's access": ("CompanionOutlives", ("N42",)),
    "coming with someone admits": ("RelationAdmits", ("N43",)),
    "a dependent companion enters alone": ("CompanionAlone", ("N44",)),
    "the principal leaves the companion behind": ("PrincipalLeavesCompanion", ("N44",)),
    "an escort keeps a companion on site after the end": ("EscortKeepsPresence", ("N52",)),
    "the new host renews without a second key": ("HandoverRenewsAlone", ("N53",)),
    "a host renews once their leave is known": ("RenewBeforeLeaving", ("N54",)),
    "a departure keeps the full term": ("LeaveKeepsFullTerm", ("N54",)),
    "the filer holds the sponsorship": ("FilerHolds", ("N58",)),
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
