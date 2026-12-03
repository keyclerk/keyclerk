# 0039. Rolling leases under an edge's ceiling

- Status: accepted (2026-12-01), after its adversarial review (2026-11-30); for public #53. Conformance vectors come
  with the build, as #53 asks.
- Builds on 0014 (edges, bundles, the officer's ceiling), 0021 (the signer judges from records and its own clock), 0031
  (two edge nodes), edge protocol 1.4 section 5 (how the ceiling measures a lease), 1.6 (`dropped` reasons in the
  bundle) and 1.7 (an optional ceiling key, `unlock`).

## Context
An edge's officer signs a ceiling (`kc-edge-ceiling-v2`); `max_lease_hours` bounds the longest lease the edge takes. A
lease's `until` is its membership's end, so a membership of 30 days makes a lease of 30 days, and under a ceiling of a
day the lease is dropped.

A finding on 2026-11-30 makes this worse than #53 says. The edge measures a lease from its `from` to its `until`
(protocol 1.4, section 5; the `ceiling_hours` vectors), and a membership lease's `from` is the membership's start. The
desk measured from now to `until`, so in the membership's last hours it sent the lease, and a conforming edge refused
it. Under a ceiling shorter than a membership, that membership never reached the edge. The desk now measures as the edge
does and lists such a lease as dropped (fixed on the 0.32 branch, 2f1cbe9); the access still does not reach the edge.

The review found the same defect in derived leases (a group's member without a direct membership): their `from` is the
first time they were issued and their `until` is now plus the class's horizon at every cut, so their span grows until
the ceiling drops them, and their `until`, new every second, keeps the long poll from ever waiting.

A bundle is cut on every pull and every long-poll timeout, by the signer, with its own clock and its own replica of the
records; there is no renewal job, and none is needed. What this decision fixes is the window each lease carries.

## Decision
1. **The officer turns rolling on.** A ceiling may carry `rolling: true`, signed with the rest (an optional key, as
   `unlock` is). Without it the edge gets today's full windows, so `max_lease_hours` keeps the meaning the officer
   signed: no lease longer than that. With it, `max_lease_hours` bounds each window, and a membership longer than the
   ceiling reaches the edge one window at a time. An agent before 1.8 refuses a ceiling with an unknown key, so it
   fails closed; the officer adds `rolling` once every node of the edge runs 1.8. There is no version negotiation, and
   none is needed.
2. **The window is a pure function of the records and the clock.** Under a rolling ceiling a lease's window length `W`
   is the ceiling for a membership lease and min(class horizon, ceiling) for a derived lease; `step` = W / 2, and
   `tick` = the latest multiple of `step` since the epoch at or before cut time minus `edge.SKEW`:
   - a membership lease: `from` = max(membership start, `tick`), `until` = min(membership end, `from` + W);
   - a derived lease: `from` = `tick`, `until` = `from` + W.
   The window is the same in every cut between two ticks, so the digest does not change and the long poll waits; every
   signer node derives the same window without state; `lease_first_seen` goes for rolling edges. The span is never
   over the ceiling, measured as the edge measures it today.
3. **What an edge can count on.** Right after a served bundle every rolling lease has at least half its window less
   five minutes to run (the table is for membership leases, whose window is the ceiling). An edge that pulls keeps access; an edge cut off loses a lease at the earliest of its window's
   end, the class's horizon from the bundle's issue, and `max_offline_hours` (each up to the edge's skew late):

   | ceiling | step | access left after the last bundle, at least | at most |
   |---|---|---|---|
   | 2 h | 1 h | 55 min | 2 h |
   | 8 h | 4 h | 3 h 55 | 8 h |
   | 24 h | 12 h | 11 h 55 | 24 h |

   A desk or signer outage therefore ends access after about half the ceiling; an officer who wants a longer grace signs
   a longer ceiling. The edge should pull at least every quarter of the ceiling.
4. **The id stays; the window moves; the edge records each step.** `lease_id` is the same while the membership stands. A
   later bundle may carry the same id with a later window. An agent extends the bastion's assignment to the new
   `until` and keeps open sessions; this needs a new adapter ability, `extends_grants`. The signer derives windows
   from the records and the signed ceiling alone, so the officer's `rolling` is the switch; the desk raises a finding
   when a rolling edge's adapter does not report `extends_grants` (built: an edge's report is not a record). The edge records each window step per lease (the id, the old and
   new `until`, the bundle serial), not every pull; its report names the serial it applied, and the desk judges
   `lease_ended_early` against that bundle's window.
5. **The end still ends.** The window never passes the membership's end; a revocation, an `end_lease` and a membership's
   end take the lease out of the next bundle as today. A rolling lease carries `ends` (the membership's end; absent for
   a derived lease), an edge refuses a window past it, and a relay's `end_lease` is compared with `ends`, not with the
   current window. A window that ends unrenewed ends its sessions, as any lease end does.
6. **The leaver proof follows the window.** A removal is kept per lease and window, not per lease: a lease removed at a
   lapsed window and live again after a pull is open again, and its later removal is recorded.
7. **A node that takes over pulls first.** On a two-node edge (0031) a node that becomes active pulls before it applies a
   window end shorter than the one the bastion holds; a standby that cannot pull keeps the bastion's assignments until
   its own bundle's windows end.
8. **A stopped renewal is an incident.** The desk records `last_pull` only after it served a bundle, and raises
   `renewal_overdue` when a rolling edge's last served bundle is older than one step: the edge is not getting its
   windows and its leases end within the next. The edge view shows each lease's window and next tick (Q4).
9. **Edges that do not roll.** An edge without `rolling`, or whose adapter cannot extend, is unchanged: a membership
   longer than its ceiling stays dropped, and the `dropped` reason says what would fix it (a rolling ceiling, an agent
   on 1.8). `edge_cli ceiling` keeps its warning under a day for ceilings without `rolling`.
10. **Protocol.** Edge protocol 1.8: section 5 states the optional `rolling` key, the window rule of point 2, `ends`,
    renewal under the same id (point 4), the adapter ability, and the per-window leaver proof.

What rolling does not change: a replayed or held-back bundle is still bounded by the serial floor and its own windows;
an edge clock set back is judged on trusted time; a taken-over desk can stall the signer, which now ends access sooner;
a desk that withholds a revocation from the signer's replica keeps a lease renewing until its membership ends, as it
keeps it today; a stolen bundle key could always issue back-to-back windows.

## Conformance (to add with the build)
- A ceiling with `rolling` is accepted by a 1.8 verifier and refused by an older `check_ceiling`.
- `until` = `from` + ceiling is accepted; one second more is refused (`ceiling_hours`).
- The window is the same for two cuts inside one step and moves at the tick; `from` is never before the membership's
  start; `until` is never after `ends`.
- A derived lease rolls; its span never exceeds the ceiling.
- Same id with a later window is a renewal; same id with a shorter `until` (a shortened membership) applies.
- A lease whose window ended unrenewed is not live although the bundle is younger than the horizon.
- A removal at a lapsed window, then the same id live again, then a second removal: both are recorded.
- A node taking over with an older bundle does not shorten a bastion's assignment before it has pulled.

## Questions for the maintainer
- Q1. The renewal point. Answered 2026-11-30: half the ceiling (point 2's step). The review found the "at least an hour"
  floor only bites under two hours, where it made every lease always due; it is dropped.
- Q2. The skew allowance. Settled 2026-11-30: the edge's own tolerance, `edge.SKEW` (300 seconds), named once and applied
  once, in the tick.
- Q3. An edge on a protocol before 1.8. Answered 2026-11-30: it keeps today's full windows (point 9).
- Q4. Settled 2026-11-30: the desk's edge view shows each lease's window and next tick.
- Q5. Answered 2026-12-01: rolling is an officer opt-in in the ceiling (point 1).
- Q6. Answered 2026-12-01: the membership's end alone for now; an officer-signed total cap (for example
  `max_rolled_days`, as Kerberos' renew-till and Vault's max TTL) can come later as another optional ceiling key.

## Changelog
- 2026-12-01 Accepted: Q5 (officer opt-in) and Q6 (membership end only) answered by the maintainer.
- 2026-11-30 Revised after its adversarial review (docs/reviews, three reviewers): the officer opts in; the window is a
  pure function on a fixed grid (no renewal job exists); derived leases corrected; the malformed-bundle vector dropped;
  the leaver proof, the adapter ability, takeover and the overdue incident added; Q5 and Q6 opened.
- 2026-11-30 Q1 and Q3 answered by the maintainer (half the ceiling; old edges keep full windows).
- 2026-11-30 Draft, from #53 and the finding that the desk and the edge measured a lease differently.
