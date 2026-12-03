# 0038. People, engagements and the lease state machine: KeyClerk adopts slice 1 of 0032

- Status: draft (2026-11-29), reviewed, operator's decisions folded. For roadmap step 23 (0.31.0). The operator's
  order: this adoption record, then a review of it, then the build, one slice at a time. Slice 1 is built as 1a
  and 1b (section "The slices"). Proposed once the build of 1a confirms the record.
- Builds on 0032 (people, engagements, personae and claims; points 1 to 14, 19, 30 to 32, 44, A2, A8, A22; N2, N4,
  N10, N11, N14), 0035 (the external-user lifecycle; N18 to N31, D3 seat pools, N26, N53, N54), 0011 and 0011a
  (personas, the identity policy), 0008 (second keys), 0015 (the checking signer, high-risk changes), 0022 (the signed
  change log), 0028 (anchors, erasure and the side tables) and 0017 (state derived from records and the clock).
- Scope: KeyClerk's own records, derivations and checks for people and engagements, and the access state of
  externals and partner staff. 0032 says each project adopts it by its own record (0032 lines 5 to 6); this is
  KeyClerk's, for a first slice only. The edge, the platform model and the business side adopt it by their own.

## Context
1. **What 0032 asks of KeyClerk.** A person exists only through an engagement (point 4, Q1); an engagement is a
   person's relationship with an organisation over a time, with a kind, a source, a sponsor, a start, an end and a
   state (point 8); externals enter only through one (point 10); a grant names one engagement for its whole life
   (point 11); in the log an engagement is an id and a digest only (point 19); a lease's effective end is the
   earliest of every bound it rests on (point 30), recomputed by the signer (point 32); no cause in the log (point 44).
2. **What 0035 adds.** Twelve properties no state machine may break (N18 to N25, N28 to N31), checked by
   `tools/model_lifecycle.py` over about 100,000 states with 21 broken variants (0035 line 419). The walked fault was
   a stored state machine that passed the structural check and still kept a 90-day lease alive (0035 lines 23 to 25).
3. **What exists in the code today.**
   - Person records `{person, kind, anchors, unit, personas, owner, director, unit_since, organisation}`, kind one of
     tenant, external, agent, workload (keyclerk/schema/records.schema.json:554). No engagement record: in the engine
     the word appears only in a wallet registry comment (keyclerk/wallet_registry.py:8).
   - External access leases with sponsor, category, contract end, identity hash, approvals and proofs
     (records.schema.json:2807), records as code checked by `keyclerk.leases.check` (keyclerk/leases.py:47): the
     category cap and the earliest of request, category, contract and binding proof expiry (leases.py:59 to 67), a
     tenant sponsor who is not the person (leases.py:68 to 72), sponsor plus resource owner as approvers (leases.py:73
     to 80), one lease per identity at a time and totals in a window (leases.py:111 to 129). Their state comes from
     the dates alone (keyclerk/access_state.py:99).
   - Grants carry an optional `lease` (records.schema.json:2793); an external's grant must name one (leases.py:98).
   - Memberships (records.schema.json:416) have a derived status (keyclerk/delegation.py:738 to 760); a membership
     lapses when its delegation chain dies, after a grace for a retired link (delegation.py:359 to 365).
   - Seats are memberships under `pool:<id>` (keyclerk/seats.py:5 to 7, 109); a pool hangs off its sponsor's
     delegation (seats.py:144); identity.rego lets an external hold a seat and nothing else
     (keyclerk/policy/identity.rego:21 to 26).
   - Suspensions are matched by raw anchor: `s["anchor"] != anchor` and `anchor in lifters` (access_state.py:31 to
     42), so a person's other account is neither suspended nor barred from lifting. A suspended person keeps their
     powers, approvals and pool roles.
   - Causes in the log: ten `reason` fields in records.schema.json, among them suspensions (line 128), revocations
     (required, `minLength` 3, lines 42 and 56), admin revocations (line 544) and situations (line 713), and grants
     carry one. The SOAR's `suspend_person` writes a reason (keyclerk/desk.py:3298 to 3306); unassigning a seat
     writes "a leaver report" (desk.py:3060). Suspensions and revocations are log kinds (keyclerk/store/link.py:70).
   - Second keys trust the person's kind: `c.kind == "tenant"` (keyclerk/policy/second_key.rego:22, 62).
   - Sponsor rules live in Python: the full set in `leases.check` only; identity.rego has none. A pool sponsor
     (`seat_pools.by`) is checked against their delegation (seats.py:218 to 230) and by kind only, and a sponsor with
     no person record reads as tenant: `.get("kind", "tenant")` (seats.py:215). Point 13 closes that.
   - Connected organisations have no agreement end (records.schema.json:63).
   - Erasable side kinds: visits, events, badges, proof tokens, the genesis YAML and the anchor map
     (link.py:70 to 71). A proof token sits under the hash the log carries for it (keyclerk/store/__init__.py:27 to 28).

## Decision

### 1. Records
1. **Person.** The person record stays the anchor of a person (0028, keyclerk/anchors.py:1 to 12); its home is the
   deployment's `home` head field (link.py:73). `kind` stays as a label: for people, tenant or external is checked
   against the person's engagements and never grants anything (point 13).
2. **Engagement in the log**, a new log kind `engagements`: `{engagement_id, person, digest}`. `digest` is a salted,
   signed digest of the side record (point 3). Nothing else of the engagement is in the log (0032 point 19, Q1).
3. **Engagement in the side table**, a new side kind `engagement_details`, keyed by engagement id and erasable with
   the person: `{engagement_id, salt, kind, organisation, sponsor?, start, end?, accept_by?, source_ref?,
   contract_ref?, justification?, by, approved_by}`.
   - `kind` is one of the engagement kinds in the signed head (point 5). `organisation` is the home for staff, a
     connected organisation's issuer for partner staff and coordinators, or `individual` (0037). A natural-person
     organisation (0032 point 5) is a salted reference, never its company number.
   - `sponsor` is an anchor, required for every kind marked `sponsored`; `end` for every kind marked `end_required`.
   - `accept_by` is the invitation's absolute deadline (N22, N31), set once at the first approval.
4. **The signer checks the side record against the digest at signing** and judges the change on the side record it
   checked, as the desk's proof tokens are kept beside the hash the log carries (store/__init__.py:27 to 28). An
   erased or missing side record counts as an engagement that ended at the erasure: every bound resting on it folds
   to then, never to an unknown end.
5. **Engagement kinds are signed head data**, changed only as a high-risk change with a second key (0008, 0015), with
   per kind: `internal`, `sponsored`, `may_sponsor`, `end_required`, `max_days`, `review_before_days`,
   `sponsor_grace_days`, `holds` (which access records it may carry). Hard floors the engine enforces whatever the
   head says: a kind that is not internal is always `end_required` and never `may_sponsor`. The example configuration
   ships employee, contractor, partner_staff, coordinator and visitor. Contacts stay out of the head.
6. **Immutable fields** (C1). `person`, `kind`, `organisation` and `start` never change. `end` and `accept_by` only
   move earlier, except by a renewal the lease's approvers sign (point 21). `sponsor` changes only by a handover
   signed before the departing sponsor's grace ends (point 11); the first renewal after it needs a second key (N53).
   A conversion or rehire is a new engagement, and ends the old one in the same revision (M4).
7. **One engagement for life** (0032 point 11, N59). Memberships whose member is an anchor, grants, leases,
   delegations, seat pools (for the manager) and pool deputies name an `engagement`, set once. The signer refuses an
   engagement that is not the record's person's own (`D.person_of`, delegation.py:70), one whose kind does not `hold`
   that record type or is not active at the record's start, and any revision that changes or adds the field on an
   existing record. Group includes and rules name none.
8. **Every reason leaves the log** (H2, 0032 point 44). Each `reason` field moves to a note (keyclerk/notes.py,
   side kind `notes`), keyed by the record's id, with a salted digest that is always present in the log, so a
   record with a reason cannot be told from one without. What remains on the log is a code from a closed,
   neutral set (`ended`, `suspended`,
   `revoked`, `no_longer_needed`, `protective`). A for-cause marker is a side record of its own (0032 point 12), under
   its own retention. Revocations' required `reason` becomes the code. The SOAR is still named as `by`: the workload
   that acted is evidence the log must keep.
9. **Suspensions per person, and a suspended person holds nothing** (H1). A suspension of any of a person's anchors
   suspends the person (`D.same`, delegation.py:87); no anchor of the suspended person, nor of the suspender, counts
   as a lifter. While suspended, a person uses no power, gives no approval or second key, sponsors nothing and acts
   in no pool role. A suspension may name one engagement instead (a source's "inactive", 0032 A22).
10. **A minimal erasure hold** (H3). Until 0035 G is built, erasure of a person is refused while any suspension of
    that person is unlifted.
11. **Agreements and sponsor handovers.** Connected organisations gain `agreement_end`, a bound on every engagement,
    lease and seat of that organisation (N27). When a sponsor's engagement ends, what they sponsor keeps access for the
    shorter of the kind's `sponsor_grace_days` and the delegation's `retire_grace_days` (Q4), unless handed over in
    that time; a handover is a signed change of `sponsor` by an approver of the engagement.

### 2. One effective end
12. **`effective_end(doc, record, at)`** in a new module `keyclerk/lifecycle.py` is the only place an end is computed.
    It is the earliest of: the record's own end; its engagement's end, early end or erasure; the category's cap from
    its start (leases.py:59); the contract end; every binding proof's expiry (leases.py:65); the sponsor's engagement
    end plus the grace of point 11, unless handed over; the organisation's `agreement_end`; the coordinator's window
    after the pool's manager leaves (N26); the pool's end and its confirmation deadline (seats.py:98 to 106); the
    membership's review deadline (delegation.py:673); the delegation chain's end (delegation.py:341); and, for a
    record made while `engagement_rule` is warn without an engagement, the enforce date (point 24). A bound the kind
    requires and the record lacks counts as now, never as no bound (M1). The shortest cap wins (N28).
13. **Who may approve, key or sponsor** (Q2, H5). Approvers, second keys and sponsors hold an active engagement of an
    internal kind at signing, read from the engagements, never from `kind`; second_key.rego's `c.kind == "tenant"`
    (second_key.rego:22, 62) becomes that fact. The sponsor of an engagement proposes and never counts as an approver
    or a second key for that engagement's records (operator, 2026-11-29); today's lease rule, where the sponsor is one
    of the approvers (leases.py:79-80), changes with it, and the migration's impact list names the leases-as-code that
    relied on the sponsor's approval.
14. **The signer recomputes the end** before it signs (0032 point 32) and refuses a record that adds or lengthens
    access with an own end later than its effective end (N60). Reductions are never refused for what they do to
    other records (H4): shortening `agreement_end`, ending a sponsor's or an employee's engagement, a suspension or a
    revocation is judged only on itself, and the records it shortens fold. The edge receives the folded end as
    today's lease end, with no wire change (0032 point 31); the bound-set hash waits for slice 2.

### 3. The invariants as engine rules
15. **The before/after test** (C2). For a revision R, for each person or engagement under an unlifted suspension:
    access computed as if the suspension were absent, after R, must not exceed the same computed before R. The same
    test runs for the author of R over everything the author holds in any role. It catches what a field match would
    miss: a pool confirmation, an `agreement_end` extension, a sponsor's renewal, a revived delegation chain, a phase
    or configuration edit, a deputy confirming a pool that holds their own seat.
16. **New invariants**, continuing 0035's N58, enforced from 0.31.0 whatever `engagement_rule` says (Q5):
    - **N59** Every membership of a person, grant, lease, seat and delegation names one engagement of that person, set
      once and never changed.
    - **N60** No record that adds or lengthens access is signed with an own end later than its effective end; the
      desk, the signer and the derivation use one function.
    - **N61** No revision raises, for any suspended person or engagement, the access computed as if the suspension
      were absent (point 15).
    - Also always enforced: no reason in the log (point 8), suspensions per person (point 9).
17. **The twelve of 0035**, as rules over derived state (slice 1b):
    - **N18 Expiry from every access state.** Access requires `at < effective_end`; no state skips the clock.
    - **N19 Guarded entry.** An activation, a review keep, a renewal and a lift that lands in access each hold only
      if, at that instant: the effective end is in the future, the sponsor's engagement is active, the agreement
      holds, the pool's manager holds an active coordinator engagement, no suspension holds, and the sign-in shows a
      second factor (`amr`, 0035 N32), recorded on the activation.
    - **N20 No self-raise.** By the before/after test over the author (point 15): a change by the person raises their
      access only as the activation of an invitation someone else approved, once, before `accept_by`.
    - **N21 Back to where it was, or lower.** State is derived; with N61, what the records give after a lift is never
      above what they gave before the suspension.
    - **N22 Absolute deadlines.** `accept_by` and review and reactivation deadlines are set once and only move
      earlier; a lift after `accept_by` lands in expired.
    - **N23 Silence fails closed.** An unanswered review ends access at the effective end; escalation goes once to a
      named deputy, never to the silent reviewer.
    - **N24 Precedence and the second actor.** Access is a conjunction, so any deny wins whatever the order in a
      revision. The state shown follows offboarded, suspended, disabled, expired, recert, active. Lifts take two
      people of other persons; escalation a different person; nobody approves their own engagement (0032 N10).
    - **N25 Offboarding from every account state.** An early end, a leaver report or the agreement's end closes every
      state but archived, voids an outstanding invitation, and refuses new engagements for that person in that
      organisation (for an ended agreement, for anyone of it) until a sponsor's new proposal is approved.
    - **N28 The shortest cap wins.** Point 12, as derivation, never only a check.
    - **N29 A phase end is an event.** Phases come later (point 27); until then no lease carries a phase.
    - **N30 Renewal is one subject.** A new end on the same engagement and anchor; a second person record or a second
      lease for one `identity_hash` at a time is refused (leases.py:112 to 120).
    - **N31 A resend never restarts the clock.** Resending writes nothing to `accept_by`; a reinvite is a new
      invitation record with its own deadline, never an edit.

### 4. The lease state machine, derived and never stored (slice 1b)
18. **No state field.** The state of an external's lease is a pure function of the records and the clock
    (access_state.py:2 to 3); a stored state is what failed in the walk (Context 2). The states are the model's
    (tools/model_lifecycle.py:45 to 48) from the moment an engagement exists; the steps before it happen in the lobby
    (0036) or the desk's intake and keep N22 there.

| State | Derived when | Access |
|---|---|---|
| proposed | engagement and lease signed, approvals not complete | no |
| invited | approvals complete, no activation, `at < accept_by` | no |
| active | an activation record, inside the effective end, no deny | yes |
| recert | active, and `at >= effective_end - review_before_days`, or a binding proof lapsed | yes, until the end |
| expired | `at >= effective_end`, or `at >= accept_by` without activation | no |
| disabled | the coordinator's window passed (N26), or the pool is unconfirmed | no |
| suspended | a suspension of the person or the engagement holds | no |
| reactivation | a renewal or lift is proposed and not yet decided | no |
| offboarded | the engagement ended early, a leaver report, or the agreement ended | no |
| archived | erased under 0028 | no |

19. **Transitions.** Every one is a signed change judged by the existing rules and points 13 to 15; the clock makes
    only those that remove access.

| From | To | By | Record and rule |
|---|---|---|---|
| (none) | proposed | a sponsor; a coordinator for their own people (0035 D) | `engagements`, `leases`; point 20 |
| proposed | invited | resource owner, officer above Internal; never the sponsor | `approved_by` (leases.py:73 to 85) |
| invited | active | the person only, once, before `accept_by` | `activations`; guard N19 |
| active | recert | the clock | none |
| recert | active | the sponsor, or once their deputy (N23) | `review_decisions`; N19; end by point 12 |
| any access state | expired | the clock | none (N18) |
| any account state | suspended | an administrator; the SOAR (desk.py:3274) | `suspensions` |
| suspended | derived | two people of other persons, not the suspender | `lifted` (point 9) |
| expired | reactivation | the person asks, or the sponsor proposes | a proposal; no access (N20) |
| reactivation | active | the lease's approvers, as for a new lease | new end, same engagement (N30) |
| any but archived | offboarded | sponsor, administrator, leaver report, agreement end | `admin_revocations` |
| offboarded, expired | archived | erasure under 0028, never under a hold (point 10) | 0028's journal |

An activation is `{activation_id, engagement, anchor, at, amr}`. An early end is an `admin_revocations` record whose
id is the engagement id, as seats revoke by id (seats.py:53). Note that the leases rule today names the sponsor among
the approvers (leases.py:79 to 80); point 13 replaces it: the sponsor proposes, the resource owner approves.

### 5. How the desk's concepts map
20. **The sponsor rule moves into Rego**, a new entry point `sponsor` in identity.rego deciding from facts code
    gathers (identity.rego:1 to 2): the sponsor holds an active, unsponsored engagement of a `may_sponsor` kind and
    is not suspended; is not the person; is not the resource owner (leases.py:77); is not sponsored by the person (a
    mutual pair is refused); and holds no engagement in the engagement's organisation unless that organisation is the
    home (L1: today only externals carry an organisation, so the old wording never fired). It is called for leases,
    engagements, seat pools (`seat_pools.by`) and seats (L3), not only from leases.py.
21. **Renewals.** A renewal is the only change that moves an `end` or `accept_by` later. The lease's approvers sign
    it (point 13); after a sponsor handover the first renewal needs a second key (N53).
22. **Memberships, delegations, seats.** A person's membership names an engagement (point 7). A delegation names the
    delegate's; its end retires the delegation, and what was made under it keeps the grace of point 11, then lapses
    (delegation.py:359 to 365). A seat names the holder's partner_staff engagement, a pool its manager's coordinator
    engagement; unassigning a seat is the leaver report (0035 12g); the pool still hangs off the sponsor's delegation
    (seats.py:144). The sponsor's deputy (0035 point 21) has no record yet (L2): until it has one, escalation of a
    review goes to the root, and that is listed as a residual.
23. **suspend_person** keeps its meaning (the person and every engagement), without a logged reason. A for-cause end
    is an engagement end plus a person suspension plus the side marker of point 8.
24. **The rollout** (Q5). `engagement_rule` (off, warn, enforce, as `persona_rule`: identity.rego:8 to 9, 49;
    delegation.py:91, 182) covers one thing: a record that names no engagement. Under warn such a record is accepted,
    with the enforce date as its effective end, and listed in the impact list. The field stays optional in the schema
    until 0.32.0; the upgrade to 0.32.0 is refused until the migration is confirmed. N59 to N61, the fold, per-person
    suspensions and reasons out of the log are enforced from 0.31.0.
25. **Visits** are unchanged in slice 1 (keyclerk/visits.py:4 to 7); visitor engagements and the visit threshold
    (0032 point 10) are slice 3. **Workloads and agents** name no engagement until slice 2 (A3); until then a leaver's
    owned workloads and agents are listed on the leaver's case and in the impact list (L4, a residual).
26. **Migration of an existing deployment** (Q3, H6), derived, then confirmed one by one:
    - only people with a live membership, delegation or approver role get an engagement; leavers get none;
    - a tenant person gets an employee engagement in the home; an external one per chain of renewed leases, per
      `identity_hash` and organisation, with the chain's sponsor, first start and last end; a seat holder a
      partner_staff engagement, a pool manager a coordinator engagement, in the pool's organisation;
    - a lease whose anchor has no person record gets a person record proposed with it; a lease with no `issuer` gets
      organisation `individual` for visitors and contractors, and is refused for partners (leases.py:88 to 91);
    - every migrated engagement starts unconfirmed: it holds what it held, but its person sponsors, approves and keys
      nothing until a confirmer (an approver other than the person) confirms it, one engagement at a time;
    - each ends at its next review, at most 12 months after the migration, staggered over those months;
    - the impact list shows, per person, what the migration lets them keep and what enforce would drop.

### 6. The slices
27. **1a** (0.31.0, first): the records of section 1, immutability, `effective_end`, N59 to N61 and the before/after
    test, per-person suspensions, reasons out of the log, the minimal erasure hold, the sponsor rule in Rego, the
    second-key fact, the migration. **1b** (0.31.0, after 1a): activations, the derived lease state machine of
    section 4, the twelve rules of point 17, and the conformance set (point 30). **Phases** (0035 N29) come later, as
    shorten-only records whose reinvite is a new invitation record (M2).
28. **Out of slice 1**, and where it goes:
    - slice 2 (step 23): personae as pairwise keys (0032 points 15 to 17); organisations as subjects (point 5, 0035
      D2); commissions for agents, workloads and devices (A3, A5); clocks per person across engagements (point 13);
      the bound-set hash in the bundle (point 32); rolling leases that fit the edge's ceiling (#53);
    - slice 3 (step 23): visitor engagements and the visit threshold (point 10); the approver's view across
      engagements (point 14); the sponsor's re-attestation (point 9);
    - later, by their own records: claims (points 18 to 29), levels per kind (A6), offline time rules (points 35 to
      42), wallets (step 26, 0034), pseudonymous people (A27 to A33), downstream targets (0035 B), the full erasure
      hold (0035 G).
29. **Caps across a rehire** (M4). Caps on days per person (leases.py:121 to 129) count per (person, organisation)
    across engagements separated by a gap shorter than 30 days (0032 Q7), so a new engagement does not reset them.

## Validation
30. **The conformance set** (slice 1b). `tools/gen_lifecycle_conformance.py` writes
    `tests/conformance/lifecycle.json`, as the edge, log and lobby sets are written (tools/gen_lobby_conformance.py);
    deterministic, a tick is one day from a fixed epoch.
    - **States.** It explores the drafted rule (model_lifecycle.py:366) and keys each state on the person's state,
      which bounds hold, and the times relative to the end and the deadlines, clipped to the model's bounds (M3), so
      no two states with different futures share a case. Each case carries its full path from the initial state.
    - **Transitions.** Each step from a kept state becomes a case: the change, its actors, the expected verdict.
    - **Counterexamples.** The first violating step of each broken variant (model_lifecycle.py:405) becomes a
      must-refuse case naming its property.
    - **Mappings.** A field mapping (`end` to the lease end; `na` to `accept_by`; `mfa` to the activation's `amr`;
      `flag` to an unlifted suspension; `sp` to the sponsor's engagement; `org` to `agreement_end`; `coord` to the
      manager's coordinator engagement; `lapsed` to a binding proof's expiry; `leaver` to an `admin_revocations`;
      `dup` to a second lease for one `identity_hash`) and an actor mapping. Every mismatch between model and engine
      is a reviewed exception in the file, among them: a sponsor who leaves gives "disabled" in the model and
      "expired" in the engine (the grace bound folds the end); a reactivation is two administrators in the model and
      the lease's approvers in the engine.
    - **Counts.** The steps before an engagement exists (lobby and intake) are counted, so their cases cannot vanish;
      ErasureHold and KillVisible cases are kept, marked `"slice": "later"`, and their count is checked.
    - **Hand-written multi-party cases**, which the one-person model cannot reach: a sponsor who is also an
      approver, a pool manager who holds a seat, two sponsors, an actor who is suspended, a conversion.
    - `tests/test_lifecycle_conformance.py` runs `keyclerk.lifecycle.derive` and `judge` on every case; a step the
      model allows and the engine refuses fails too, unless listed as a reviewed exception.
31. **The model grows first.** Before the engine code: a second engagement for the same person, and the variants "a
    grant moved between engagements" (0032 line 405, L5, breaks N59) and "a raise accepted while suspended" (breaks
    N61), each with its property, as the test requires (tests/test_model_lifecycle.py:22 to 24).
32. **Tests per rule** (1a): each refusal of points 4, 6 to 9, 12 to 15 and 20 a failing test first; every reason
    absent from the log; a suspended person's other anchor suspended and unable to lift or approve; a protective
    reduction accepted though it shortens other records; the migration on the fixtures, confirmed and refused.
33. **Done when** (roadmap row 23): a joiner is onboarded before arrival with each step a governed change, and the
    conformance set shows that no reachable state keeps access alive by accident.

## Consequences
- Log kinds: `engagements` (1a), `activations` (1b). Side kinds: `engagement_details`, `reasons`, the for-cause
  marker. Head: `engagement_kinds`; `agreement_end` on connected organisations. `engagement` on memberships of a
  person, grants, leases, delegations, seat pools and deputies, optional until 0.32.0.
- Every `reason` in records.schema.json becomes a code plus a side record; existing logs keep their past reasons
  until erasure under 0028 reaches them (a residual of history, not of new changes).
- Desk actions: `propose_engagement`, `confirm_engagement`, `end_engagement`, `hand_over_sponsor`, `renew_lease`,
  `suspend_engagement`, and in 1b `accept_invitation`. The SOAR's protective set (desk.py:3274) gains
  `end_engagement`.
- second_key.rego and the lease rule (leases.py:79 to 80) change meaning: the sponsor no longer approves their own.
- The signer reads the side table at signing and checks it against the digest; its full check (keyclerk/fullcheck.py)
  covers points 4 to 15. The edge sees no change.

## Decisions (operator, 2026-11-29)
- Q1 The log keeps only an engagement's id and a signed, salted digest; every attribute is in an erasable side record
  the signer checks against the digest at signing; an erased record counts as ended (0028's erased proof token is the
  precedent). Every reason field moves out of the log too. Points 2 to 4, 8.
- Q2 `kind` stays on the person as a label checked against the engagements, never as authority: approvers, second
  keys and sponsors hold an active internal engagement at signing; second_key.rego stops trusting `kind == tenant`.
  Points 1, 13.
- Q3 Migrate only people with a live membership, delegation or role; unconfirmed until confirmed one by one; each
  ends at its next review, at most 12 months, staggered; one engagement per chain of renewed leases; the impact list
  shows what the migration grants; leavers get none; lease anchors without a person and leases without an issuer
  handled. Point 26.
- Q4 The shorter of the kind's `sponsor_grace_days` and the delegation's `retire_grace_days`; the first renewal after
  a handover needs a second key (N53). Points 6, 11, 21.
- Q5 From 0.31.0 always enforced: N59, N60, N61 and reasons out of the log. `engagement_rule` warn covers only a
  record without an engagement, which gets the enforce date as its effective end; the field stays optional until
  0.32.0, whose upgrade is refused until the migration is confirmed. Points 16, 24.
- The slice cut: 1a, 1b, phases later. Point 27.
- Q6 (operator, 2026-11-30) The migration leaves existing records as they are: it makes engagements only, and records
  made before it keep naming none, under warn's rules with the enforce date as their bound (point 24); N59 keeps no
  exception. Weighed against one migration change that adds `engagement` to existing records once.
- Q7 (operator, 2026-11-30) A confirmation is its own log record, `engagement_confirmations` {confirm_id, engagement,
  by, at}, never deleted or changed, as a pool's confirmation; the details stay immutable and carry `migrated: true`.
  Weighed against confirmed_by fields in the details (they would change after creation, and an erasure would take the
  evidence of who confirmed with it).

## Review (2026-11-29)
- **C1** Engagements are mutable: person, kind, organisation, dates and sponsor could be rewritten. Answer: Point 6:
  immutable fields, shorten-only ends, renewal by the approvers, sponsor by handover only.
- **C2** N61 caught only changes naming the suspended person. Answer: Point 15: the before/after test per suspension and
  over the author; N61, N20 restated.
- **H1** Suspensions match the raw anchor; a suspended person keeps powers. Answer: Point 9: per person (`D.same`); a
  suspended person holds no power, approval or pool role.
- **H2** Reasons stay in the log (revocations, admin revocations, grants, situations, "a leaver report"). Answer: Point
  8: side kind with an always-present digest, a neutral code set, a side for-cause marker.
- **H3** Causes were erasable before any hold existed. Answer: Point 10: erasure refused while a suspension is unlifted.
- **H4** N60 and the kind check would refuse protective reductions. Answer: Point 14: only records that add or lengthen
  access are judged; reductions never refused.
- **H5** The sponsor counted as approver or key; approvers judged by kind. Answer: Point 13: sponsor never approves or
  keys; internal engagement at signing.
- **H6** Migration launders access through bulk-confirmed defaults. Answer: Point 26 (Q3).
- **H7** The rollout left the core rules switchable. Answer: Points 16, 24 (Q5).
- **M1** Missing bounds read as infinite; engagement kinds unsigned. Answer: Points 5, 12: signed head, hard floors, a
  missing required bound is now; more bounds in the fold.
- **M2** Phases editable; a reinvite edited the old invitation. Answer: Points 17 (N31), 27: new invitation record,
  shorten-only, phases later.
- **M3** Conformance gave false confidence. Answer: Point 30: clipped relative times, full paths, actor mapping,
  reviewed exceptions, counts, multi-party cases.
- **M4** Rehire and conversion reset clocks. Answer: Points 6, 29: the old engagement ends in the same revision; caps
  per (person, organisation).
- **M5** Log fields could re-identify an erased person. Answer: Points 2, 3, 5 (Q1): id and digest only; natural persons
  salted; contacts out of the head.
- **L1** The sponsor-organisation rule never fired. Answer: Point 20: restated on the sponsor's own engagements.
- **L2** The sponsor's deputy has no record. Answer: Point 22: escalation to the root until a deputy record exists;
  listed as a residual.
- **L3** The sponsor rule was called from leases only. Answer: Point 20: called for engagements, pools and seats too.
- **L4** Workloads stay on a leaver until slice 2. Answer: Point 25: listed on the leaver's case and the impact list; a
  residual.

**Residuals, stated.** One revision that both ends an engagement and suspends the person still lets a reader of the
log infer more than a plain end; the side marker keeps the cause off the log, not the coincidence (H2). Past reasons
stay in existing logs until erasure reaches them. The sponsor's deputy (L2) and owned workloads (L4) wait for their
slices. The SOAR remains named as `by`.

## Build notes (slice 1a)
- Suspensions per person and no power while suspended: built (#20).
- Reasons out of the log: keyclerk/notes.py keeps the why as a note outside the signed records (a file per note on
  the signed-YAML store, the `notes` side table on the change log), and the record carries `reason_code` and the
  note's salted digest. Moved: suspensions, admin revocations (every end, the seat's included), situations. Grants and
  revocations are records-as-code, authored by people with a required `reason`: theirs move with the migration, as a
  format change deployers are told of. Legacy records keep their `reason`; the views read it as before.
- The minimal erasure hold: neither the desk nor the signer erases a person today (anchors are only added; 0028's
  person erasure is not built), so there is nothing to hold yet. The rule stands as a precondition of that build:
  person erasure refuses while any suspension of the person is unlifted, and erases notes only with the person.

- Engagement records (step 1) and their rules (step 2): built. The kind, holds and active-at-start checks need the
  details, and reach the signer with the hand-over (step 3).
- The hand-over (step 3): built for the change log. The desk sends each engagement's details with the change
  (`details` beside `tokens` and `rows`); the signer checks them against the digest (`engagements.handover_errors`),
  lets an existing engagement's details only shorten, keeps them in its side table, and judges the records the change
  adds on them (`engagements.held_errors`: kind known, holds the record, active at its start, sponsor and end where
  the kind needs them). The desk runs the same check before it proposes. Since this step the desk also judges N60 and
  N61 on its scoped path, where it skipped them before.
- The signer's own N60 and N61 (points 14 and 16): built, with the desk's functions (`lifecycle.n60_errors`,
  `lifecycle.n61_errors`). The signer reads the whole records only when it has something to judge: N60 when a change
  adds a record that rests on an engagement and has an end, N61 while anyone is suspended (a cost per change for as
  long as a suspension is unlifted). Not yet: a desk that lost its store fetching the details back from the signer;
  the signed-YAML store's signer, which never sees details.
- The sponsor rule (point 20): built as identity.rego's `sponsor` entry point, facts from
  `engagements.sponsor_facts`. The desk and the signer judge every engagement a change adds by it and by its kind
  (`engagements.new_engagement_errors`: known kind, sponsor where sponsored, end where required, within `max_days`,
  end after start). It is judged at the engagement's start. Not yet called for leases, seat pools and seats: records
  without an engagement keep today's rules during warn (point 24), and those that name one are judged through their
  engagement. Engagement details name people by internal anchor, as the log does (0028).
- The migration (point 26): built. `engagements.migration_plan` derives, changing nothing: an employee engagement in
  the home per tenant person with a live membership, delegation or approver role; a coordinator per pool manager and
  partner_staff per seat holder, in the pool's organisation with the pool's sponsor; one engagement per chain of live
  leases of one identity and organisation (`individual` for a visitor's or contractor's lease without an issuer; a
  partner's lease without one is listed as refused; a lease anchor without a person is listed as needing one). None
  for a leaver or someone who holds an engagement; each ends at the latest twelve months on, staggered from one month
  over the year. The root makes them in batches of 100 (`migrate_engagements`); each is unconfirmed: it sponsors
  nothing and no new record rests on it (Q6, Q7), so the migrated flag grants nothing and the sponsor rule and the
  kind's cap are not judged on it. `confirm_engagement`: once, by someone other than its person, who is the root or
  holds a confirmed internal engagement; the desk and the signer judge it (`engagements.confirm_errors`).
  `GET /engagements/migration` shows the plan, what needs a person record or an issuer, and what waits for
  confirmation. Not yet: a desk page for it; the impact list's "what enforce would drop", which needs enforce
  (0.32.0).
- One effective end: keyclerk/lifecycle.py folds the record's own end, a lease's caps, contract end and proofs, the
  engagement (erased details end now), the kind's cap, a missing required end (now), the sponsor's end and grace, the
  agreement end, a seat's pool end and confirmation, and the delegation chain. Not yet: the review deadline and the
  warn-phase enforce date. N60 judges the records a change adds that rest on an engagement; records without one are
  in the warn phase (Q5) and keep today's rules, where the engine ends a membership when its chain dies. The builders
  will clamp a proposed end to the effective end, so nobody is refused for choosing a later date.

- Review of the build (2026-11-30, docs/reviews/2026-11-30-0310-review.md): R1 to R5 (high) fixed; until point
  19's proposal flow exists, only the root makes an engagement (signer, from the change's entry), its start at most
  seven days before signing; a migrated one ends within twelve months; `engagement_kinds` are fixed once an engagement
  exists; confirmers are the root or a named approver (point 26's wording), with their own proof. Open: N61's cost and
  reach beyond group membership (R9), erased details at the signer (R14). Done in 0.32.0: N61 scoped to a change
  that can reach a group's members (R13), `end_engagement` (R16), details staged until the log vouches (R18).

## Build notes (slice 1b, 0.32.0)
- The model grew first (point 31): a second engagement of the same person, and the variants "a grant moved between
  engagements" (breaks N59) and "a raise accepted while suspended" (breaks N61); the rule as drafted holds all.
- Activations: the log kind `activations` `{activation_id, engagement, anchor, at, amr, acr?}` and the desk action
  `accept_invitation`. An invitation is an engagement whose details carry `accept_by`; until its own person accepts
  it, once, before `accept_by` (N20, N22), every record resting on it has no access (the bound "invitation not
  accepted"; N60 does not count it, so the records are made before the acceptance). The acceptance holds only if the
  engagement's effective end is ahead, no suspension holds and the sign-in shows a second factor (an RFC 8176 `amr`
  or the passkey `acr`), at the desk and at the signer (`engagements.activation_errors`, N19). An engagement
  without `accept_by` (employees, migrated ones) needs no acceptance.
- The state (section 4): `lifecycle.derive` gives archived, offboarded, suspended, expired, recert, active or invited
  from the records and the clock, every reason that holds, and the state by N24's precedence; the person page shows
  it, and the invited person accepts there. "proposed" and "reactivation" are unsigned changes, shown from the
  pending list.
- The conformance set (point 30), states only: `tools/gen_lifecycle_conformance.py` writes
  `tests/conformance/lifecycle.json`, the drafted model's reachable states keyed as point 30 says, each mapped onto
  engine records (a tick is a day); `tests/test_lifecycle_conformance.py` derives each and compares access. Of 1066
  cases 404 are compared; the others hold a condition the engine does not model yet (a coordinator, the affiliation
  claim, a lost second factor at a lift), each a reviewed exception with its reason; the states before an engagement
  are counted. Since 2026-12-03 the case key also holds an open review and who stayed silent (two states with
  different futures shared a case before: 1082 cases now).
- Transitions and counterexamples (2026-12-03): each step from a kept state that a person signs becomes a change the
  engine judges with its own check (an activation, a lift, a renewal, a details change, a deputy, the history guard,
  or the access derived after it); 1248 transitions, of which 258 are compared and agree, the rest under a reviewed
  exception (a misuse flag the engine keeps as the suspension itself, so a lift ends it; a deputy's finer escalation
  window; the state exceptions above); the clock's and the environment's steps are counted. Each broken variant's
  first violating step is a must-refuse case (27, found by the model's own breadth-first order, stopping once its
  properties broke); all compared ones are refused; ErasureHold and KillVisible are kept as `slice: later`.
- Hand-written multi-party cases: a second sponsor renews, a suspended reviewer renews, a sponsor approves their own
  invitation, a conversion changes the kind: all refused; a pool manager's own seat is refused by the self-add rule
  (tests/test_seats.py).
- Since: "disabled" as a state of its own (a coordinator's engagement whose pools in its organisation, or a
  partner_staff engagement whose seats, all wait for the list's confirmation past its grace, N26); N25 at
  redemption (an invitation proposed before the person's earlier engagement in that organisation ended, or was
  ended early, is refused: the sponsor proposes a new one).
- Since: N23 and L2, by decision 0043 (engagement renewal, and the sponsor's deputy).
- Since: the proposal flow of point 19 and a lobby request accepted into an engagement (#21), by decision 0042.

## Changelog
- 2026-11-29 Drafted for roadmap step 23 from 0032, 0035 and the code as it stands.
- 2026-11-29 Review (C1, C2, H1 to H7, M1 to M5, L1 to L4) answered; the operator's decisions on Q1 to Q5 and the
  slice cut (1a, 1b, phases later) folded in.
- 2026-11-30 The hand-over, the signer's N60 and N61, the sponsor rule, the migration (Q6, Q7) and the review's fixes.
