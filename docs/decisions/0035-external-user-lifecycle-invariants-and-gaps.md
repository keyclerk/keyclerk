# 0035. The external-user lifecycle: invariants no state machine may break, and the gaps one adoption walk found

- Status: draft (2026-11-28), from the maintainer's issues !2 to !9 on the private repository (2026-11-27). Model-checked
  at small bounds and reviewed adversarially the same day (section "Validation and adversarial review"); the prior-art and framework review and
  the TLA+ specification at larger bounds come before it is proposed.
- Builds on 0032 (people, engagements, claims, the fold, A8 to A13, N1 to N17), 0017 (the access timeline), 0018
  (operations interfaces, Shared Signals), 0020 (reviews, orphans), 0023 (what a gateway declares), 0028 (erasure and
  retention), 0003 (Keycloak through SCIM), 0005 (the desk) and 0010 (person-first invitations).
- Scope: the engine's own lifecycle rules and the properties any engagement kind configured by a deployment must keep.
  Nothing here is a product choice for a particular deployment.

## Context
1. **The walk.** One adoption scenario was walked end to end: an organisation gives external people (partners,
   contractors, press, researchers) time-limited access to a SaaS application that trusts the organisation's Keycloak
   broker; staff sign in through their own IdP federated behind the broker; the SaaS keeps its own login layer, its
   own sessions and its own user profiles. It was modelled as a state machine of 16 states (request, invited, active,
   recertification, expired, suspended, disabled, archived, anonymised and the steps between), reviewed adversarially, and
   simulated from the requester's side and the approver's side.
2. **What held.** Most of what the scenario needs is already decided: engagements with a sponsor and an end (0032
   points 8, 9), the fold that ends a lease when what it rests on ends (N4), the subject's own lifecycle (A8), causes
   and notices (A9, A10), proofing as an erasable record (A12), archiving that reaches every account downstream (A13),
   reviews and orphans (0020), lifting a suspension by two people (0018), nothing approved by silence (0023).
3. **What did not.** The walked machine passed the usual structural check (every state reachable, every state has an
   exit) and still kept access alive in eight ways. A 90-day lease never reached the recertification states, the only
   ones with an expiry exit, so it never ended. That class of fault is not a missing feature: it is a missing property.
   The rest of the gaps are on the edges of the model: systems behind the broker, evidence that changes during a lease,
   lost second factors, erasure during an investigation, the external organisation's own knowledge of joiners and
   leavers, and the requester's and approver's experience.

## Decision

### A. Lifecycle invariants (issue !2): properties, checked, with one broken variant each
KeyClerk derives access from records and the clock (0017); it does not run a deployer's state machine. So these are
stated as properties of the derived access state, which any engagement kind, review policy or plugin state must keep.
They continue 0032's numbering.

- **N18 Expiry from every access-holding state.** Whatever state a person, engagement or lease is in, derived access is
  absent once the clock passes the effective end (N4). No state is exempt because it is "waiting" for a review.
- **N19 Guarded entry into full access.** A change that brings a person into full access holds only when, at that
  moment: the required second factor is enrolled at the broker, the effective end is in the future, the sponsor's
  engagement is active (N11), and no negative claim (a misuse flag, a for-cause suspension) is in force (N5).
- **N20 No self-raise.** A change the subject makes never raises their access, except accepting an invitation someone
  else issued for that request, once, before its deadline (adversarial review R1: the issue's wording forbade activation itself).
  A request to lift a suspension or to reactivate lands in a state without access until someone else decides (extends
  N10).
- **N21 Back to where it was, or lower.** A suspension records the state it came from; lifting it returns there or
  lower, never higher, and takes two people (0018 point 6 already requires the two).
- **N22 Absolute deadlines.** Every waiting state carries a `not_after` anchored to a fixed date: the lease end, the
  first disablement, or the publication of the terms being accepted. Resubmitting never moves it, so grace periods
  cannot be chained; after it has passed, a resubmission is a new request. A suspension does not stop it: lifted after
  the deadline, the wait lands in refused (adversarial review O14).
- **N23 Silence fails closed.** An unanswered review ends access or caps the effective end at a short horizon; it never
  extends it. Escalation goes to a named deputy, never back to the person who stayed silent (0023's "nothing is
  approved by silence", applied to reviews and recertification).
- **N24 Declared precedence.** Changes that take effect at the same instant fold in a declared order, most restrictive
  first: suspend, disable, expire, then the rest. The signed change log is serial (0022), so "concurrent" means the
  same revision or the same effective instant.
- **N25 Offboarding from every account-holding state.** Every offboarding reason (an engagement's end, a leaver
  report, a compromise, a legal order, dormancy, the end of the organisation's agreement) closes every state that holds an
  account and every request or invitation in flight, not only the active one; after it, no request for that person or
  that organisation is accepted until a new engagement exists (extends A13; adversarial review O1, O15).
- **N26 No organisation without a coordinator.** An organisation whose last coordinator leaves has a window, set by the
  kind, to name one; past it, its people's access ends or their ends are capped (adversarial review O2). Nobody else reports its
  leavers.
- **N27 The agreement is a bound.** A lease of an external person rests on their organisation's agreement (N4): the
  agreement's end is a ceiling on every lease of its people, and ending it early folds them (adversarial review O1).

From the issues' follow-up notes (2026-11-27):
- **N28 The shortest applicable cap wins.** Every cap that applies to a grant (the category's, the organisation's, a
  pilot or phase cap, the sponsor's own end, the agreement's end, N27) is evaluated together and the minimum wins, as
  configuration, never only in a plan document. Fixture: a pilot grant asked for 180 days under a 90-day pilot cap is
  refused or capped.
- **N29 A phase end is a lifecycle event.** When a pilot or phase ends, every lease created under it has a declared
  outcome: expire at the phase's end, move to recertification under the next policy, or a fresh invitation to the same
  subject (N30). A phase without a declared outcome cannot start.
- **N30 Renewal never creates a second identity.** Renewal re-enables the existing subject with a new end; it never
  issues an invitation that makes a second broker account while the old one waits for deletion (Keycloak Organizations:
  invite an existing user by id, or add an existing realm user as a member). Fixture: two active or pending leases for
  one person are a finding. Model property OneSubject.
- **N31 A resend never restarts the clock.** An invitation's deadline counts from its first sending; resending it keeps
  that deadline (N22 applied to invitations). Model variant "resending an invitation restarts its deadline".
- **N32 No external lease without a second factor at that sign-in.** The desk grants or renews an external person's
  lease only on a sign-in whose token shows a second factor: one of the home's own (passkey or TOTP, named by the
  broker's `amr` claim) or, where the organisation's record carries a signed partner-MFA trust (point 9a), the
  partner's own. Enrolment (N19) is not enough: a sign-in that skipped the factor gets no lease, so a broker
  misconfiguration fails closed. Every lease records which factor counted. The model gains a per-sign-in factor
  state and the variant "a lease granted on a password-only sign-in" together with the desk check (0.30).

How it is checked: `tools/model_lifecycle.py` explores the lifecycle exhaustively on every test run
(`tests/test_model_lifecycle.py`), with one broken variant per property that must fail; the walked fault is the first
(expiry only from recertification). A TLA+ specification `docs/specs/Lifecycle.tla` checked by TLC at larger bounds
follows, as for 0031 and 0032. A
conformance fixture set gives a deployment a failing case per invariant for its own engagement kinds and review
settings. `keyclerk check` runs the property checks over a configuration and a timeline.

### B. Systems behind the broker (issue !3): a downstream target declares what it can do
4. **A downstream target is a plugin of the reconciler** (0002) that declares its capabilities, the way an edge
   declares what its gateway can do (0023): how it deprovisions (deactivate or delete), how a session is ended (OpenID
   Shared Signals CAEP session-revoked, an API call, or only short sessions), and how a removal is read back.
5. **Revocation is per layer, and unread is undone.** Ending a lease sends one action per layer (broker, the target's
   login layer, the application); each needs its read-back. Until every read-back succeeds the lease shows as "kill
   pending" in the timeline and on the operations metrics (0018), with an SLA per target.
6. **Reconciliation is a process.** A full reconciliation over every layer runs at least daily. An account found in a
   target with no lease behind it is an incident (0020 orphans, raised as one), not a cleanup item. A missed
   reconciliation heartbeat pauses new grants to that target; removals continue. The reconciler keeps its single
   writer and its cap on mass removal.
6a. **The declared capability answers, per target, before go-live** (issue !3 notes): what the target keys a profile
    on (the broker's stable subject, never the e-mail address, or a recycled address joins a new person to an old
    profile); whether authorization is re-derived from the claims at every sign-in or copied once and kept (then a
    downgrade never reaches the application); how it deprovisions, with a third class beside SCIM and a vendor API:
    manual, by the vendor on a ticket, with its own SLA and read-back; whether local sign-in is disabled for external
    users, with one documented break-glass exception; whether it exports its accounts with their sign-in method; and
    which derived data (automatic labels, recognised names, inferred places) each role can see, and whether it can be
    hidden from externals.
6b. **Side-door accounts are closed first.** An account made directly in the target bypasses everything the broker
    enforces. Reconciliation classifies every account in the target as federated or local; a local account without a
    break-glass record is an incident (point 6). Where a target cannot export its accounts, a weekly export compared by
    hand is the written phase-one control.
7. **No outbound provisioning is assumed from Keycloak:** it has no native outbound SCIM, and the community extensions
   neither retry nor reconcile. A target speaks SCIM 2.0 or its vendor's API through the plugin.

### C. Evidence that changes during a lease, and second-factor recovery (issue !7)
8. **A lapsed or changed affiliation is a claim event.** When the claim an engagement rests on lapses, is replaced or
   names a new organisation, the fold applies (N4). An engagement kind may declare, instead of an end at once, a move to
   recertification with the effective end capped at a short horizon (for example the lapse plus 30 days); it may never
   let the lease run on to its original end. A partner coordinator's leaver report (D) is the same event.
9. **Recovery of a lost second factor.** Recovery codes first. Without them the person proves who they are again
   against their proofing record (A12) at the same or a higher level; two people other than the person approve (N10);
   every session ends (back-channel logout, 0007). The new factor is enrolled by the person in a fresh session after
   the approval; no administrator ever sets or enrols a factor on someone's behalf. The recovery paths are those of
   NIST SP 800-63B-4: two recovery codes obtained through different methods, a recovery code with an authenticator
   still bound to the account, or repeated proofing; knowledge questions never count. Recovery codes are issued at
   enrolment. The helpdesk executes the process and never decides identity; a call-back goes to the number registered
   before the loss. For an external person repeated proofing is a fresh invitation to the same subject (N30),
   confirmed by the sponsor (issue !7 note).
9a. **The second factor at sign-in, and when a partner's own counts** (operator question 2026-11-28; Keycloak 26.8
   documentation and source read the same day). Default: the home's own factor after every sign-in, also behind a
   partner's single sign-on; trusting a partner's MFA is an opt-in per organisation.
   - *Keycloak does the enforcing, by configuration.* Each partner sign-in has a Post Login Flow that runs after it;
     ours requires a passkey or TOTP. Configure OTP and WebAuthn Register are required actions at activation. The
     passkey and OTP executions carry reference values, and the client's Authentication Method Reference mapper puts
     them in `amr`; that is what N32 reads.
   - *A partner's MFA claim, OIDC.* The Claim to Role mapper matches a value inside a list claim, and with sync mode
     force it grants or removes the role at every sign-in: `amr` containing `mfa` gives the role "partner MFA this
     sign-in", and a condition on that role (negated) skips our factor in the Post Login Flow. The Claim to User
     Session Note mapper copies the partner's `amr` into the session, and a User Session Note protocol mapper hands it
     to the desk as `partner_amr`, so the desk sees the claim itself rather than a role. The role is user-wide, not per
     session, which is why N32 reads `partner_amr` and not the role.
   - *A partner's MFA claim, SAML: not trusted.* Keycloak sends a requested AuthnContext (for example the REFEDS MFA
     profile, `https://refeds.org/profile/mfa`) but no code reads the AuthnContextClassRef that comes back, and no
     mapper exposes it. Until a small custom mapper reads it, SAML partners always get our factor.
   - *What partners send.* Microsoft Entra documents `amr` (`mfa`, `pwd`, `rsa` and others) in access tokens; its ID
     token reference does not list it, and the broker reads the ID token, so an Entra partner usually reaches us without
     the claim. Google's sign-in security bundle returns `amr` (`mfa`, `hwk`, `swk`, `pwd`, `sms`, `tel`) only when
     the app enables "authentication strength claims", and only when the information is available. Any partner may omit
     the claim or send `pwd` alone while its own policy forced MFA; the absence of the claim never counts as MFA.
   - *The trust record.* The sponsor turns partner-MFA trust on for one organisation as a signed change of that
     organisation (D2), after a test sign-in shows the claim arriving, with an end date bounded by the partner
     agreement. Without the claim at a given sign-in our factor is asked; nothing ever falls back to a password alone.
     Prior art: Ory Kratos's upstream MFA carry-over reads the provider's `acr` and `amr` against per-provider allowlists
     to set the session's assurance level, and likewise never asks the provider to perform MFA.
   - *Ours, not Keycloak's:* the desk's refusal (N32), the signed trust record and its end, the record of which factor
     counted, and recovery (point 9).

### D. The partner coordinator (issue !4)
10. **A coordinator is an engagement kind of an organisation,** one or more per external organisation, without any
    approval right. A coordinator can propose requests for the organisation's own people and follow their status,
    attest employment or affiliation (a claim whose level comes from that channel, N7), and report leavers, which is an
    offboarding event from every account-holding state (N25).
11. **A coordinator cannot** approve anything, see another organisation, or be the sponsor, checker or approver of the
    people they coordinate (N10, N11 extended). Their own engagement is reviewed more often than an ordinary
    external's (a kind setting, for example every 90 days), and their actions are signed changes like anyone's.
11a. **A coordinator holds no Keycloak realm-management role,** `manage-users` included (issue !4 note: a delegated
    administrator holding only `manage-users` could map a composite role containing `manage-realm` onto their own
    account; reported as a Keycloak 26.8.1 advisory, to verify against the published advisory and the pinned version).
    Their scope, their own organisation's people, is enforced by the desk acting through the single reconciler, never by
    broker admin rights; per-organisation admin rights in Keycloak are evaluated against that advisory before anyone
    relies on them.
11b. **A coordinator never reads a code to an inbound caller:** they call the number registered for that person.
    A coordinator's departure voids every invitation they handed out that is still pending, and the organisation
    names a successor in writing before new invitations go out (N26).
11c. **Before any portal exists the route is written down:** the coordinator is appointed in writing by its own
    organisation's management, its lease is granted by the sponsor, and it submits names to the sponsor through an
    agreed channel (signed mail, or a form the sponsor enters); the sponsor issues the invitations.
12. Freelancers without an organisation take the individual path. Keycloak Organizations gives one organisation per
    partner with invitation links; per-organisation administration must be measured on the version 0003 pins before
    anything relies on it.

### D2. The organisation's own lifecycle (adversarial review O5 to O7)
12a. **An organisation is onboarded before any of its people:** proposed by a sponsor of the deploying organisation;
    verified (its registry number checked, an agreement with an end date signed, the mandate of its first coordinator
    shown by a registry extract or a signed letter); active; suspended (every person of it suspended, N21 for the lift);
    ended (N25, N27). A mail domain may be declared and checked by possession; it never decides affiliation alone.
12b. **The first coordinator is never self-attested:** the deploying organisation sponsors and checks the coordinator's
    engagement at the stricter proofing level, with the mandate as evidence.
12c. **A leaver report passes the reconciler's cap on mass removal:** under the cap it applies at once (fail closed);
    above it the removals wait for an administrator and the sponsors are told, so one coordinator cannot remove a whole
    organisation by mistake or in a dispute.
12d. **The second channel never belongs to the requester:** when the coordinator requested the access, the sponsor
    delivers the activation code (point 15), so one external actor with a mailbox cannot take over an account.

### D3. The partner's account manager and its seats (maintainer, 2026-11-28)
The maintainer's case: an app admin has agreed access to a media archive by mail with one person at a media channel,
who has five colleagues the admin does not know and who come and go. Rather than collecting addresses and doing every
rotation by hand, the admin invites her and makes her responsible for her own people. This extends D (the coordinator)
and 15b (the invitation package): the package becomes a standing pool of seats she manages herself.

12e. **A seat pool per access class.** The sponsor gives the partner's account manager (a coordinator, D) a pool of
    seats for one access class, with the agreement's end as its bound (N27): for example six seats for five colleagues
    and a margin. A seat is held by one named person, who activates personally (possession, their own second factor,
    N32; one subject per person, N30). Seats are never shared logins and never accounts without a person.
12f. **Self-service by class** (maintainer's answer). For a low-risk class (reading an archive) she assigns a seat
    herself; for a privileged class (write, delete, administration) each assignment waits for the sponsor's approval
    of that person, the second key.
12g. **Unassigning is a leaver report** (N25), at once: the lease ends in the desk and Keycloak, open sessions end by
    back-channel logout, edges follow at their next pull and an offline edge at its ceiling; she is shown these bounds.
    Revoking is always allowed, also to an acting manager and in a frozen pool.
    Amended 2026-11-29 (what the live walks found): open sessions do not end at once. The reconciler can end them only
    when the broker lets its writer manage users, which a deployment may withhold (managing users also allows resetting
    passwords); until the broker ends sessions itself on a group removal, a removed person's broker session runs until
    it expires. The desk reads powers per request, so the seat opens nothing there at once. Shown to her as such, never
    as "at once".
12h. **A freed seat cools down** (maintainer's answer): it can be given to someone else after 24 hours, with a cap on
    reassignments per month, so one seat cannot serve many people in turn; the sponsor can lift the cool-down for an
    urgent case. Every assignment and unassignment reaches the sponsor in a digest.
12i. **Deputies act on her authority, in their own name** (maintainer's answer): "Piet, deputy of Anna". Only she
    names deputies (one level, no deputies of deputies); deputies cannot change the pool's size; a deputy's own access
    is a seat.
12j. **Succession only in the safe direction** (maintainer's answer). A deputy may ask to take over; if she does not
    answer within 30 days the deputy becomes acting manager: they can unassign and keep the list current, but cannot
    assign anyone new. Full powers need a mandate: the partner's management in writing (12a) or the sponsor's approval.
    The deploying organisation owes no quick answer, and its silence never adds access (N23).
12k. **The list is confirmed** every 90 days by the manager; an unconfirmed list caps every seat's access at a short
    horizon (N23), so a colleague she forgot does not keep access.
12l. **More seats** are a request from her coordinator view to the sponsor, with a deadline and bounded by the
    agreement; no answer is no change.
12m. **She manages from the coordinator view behind the broker** (0036 Q10), signed in with her second factor; never
    through the lobby, which has no accounts (a mailbox alone must never be able to assign or revoke). She sees her
    own people and their states, nothing of other organisations or of the deploying organisation's records (N11).
12n. **When she is compromised** the sponsor freezes her role and the whole pool in one action (assignments stop,
    revocations still work), and her changes of the last days are listed for review.
12o. **The agreement names her duties**: keeping the list current, reporting leavers within a set number of days, and
    the confirmation every 90 days.
12p. **A seat is the one membership an external holds** (2026-11-28, with the first build; for the maintainer's
    review). Decision 0011's identity rule says externals come through leases only; a seat is its one exception,
    because the pool already does what a lease does for that person: a tenant sponsor, an end, a bounded size, a
    confirmation every 90 days and an end at once on a leaver report. A seat is given directly in the pool's group and
    never reaches further through an include. The pool hangs off the sponsor's own delegation, so the seats follow it
    when it ends.

Built (the MVP, 2026-11-28, `keyclerk/seats.py`, `tests/test_seats.py`): records `seat_pools`, `pool_deputies` and
`pool_confirmations`, and seats as memberships under `pool:<id>`; points 12e to 12i and 12k; the actions
`create_pool`, `assign_seat`, `unassign_seat`, `name_deputy`, `remove_deputy` and `confirm_pool`; `GET /seats`; and the
"Your seats" view, the only one an external sees in the desk. A change that touches a pool or a seat is judged in full
on the change log (scope reason `seats`), not by reach. Not built yet: the acting manager (12j), more seats on request
(12l), the freeze (12n), the sponsor's digest (12h), direct seats in the manager's view (D5), and the routes model's
N55 to N57 in the desk.

Invariants, continuing N32, checked exhaustively by `tools/model_seats.py` (`tests/test_model_seats.py`), each with a
broken variant that must fail:
- **N33** Seats never exceed the pool's size, pending approvals included.
- **N34** An unassigned person has no access from that step on.
- **N35** A deputy never holds more than the manager: no change of the pool's size, no new deputies.
- **N36** An acting manager never assigns.
- **N37** A seat of a privileged class is active only with the sponsor's approval of that person.
- **N38** A freed seat is reused only after its cool-down, and reassignments stay within the period's cap.
- **N39** Silence never adds access: the clock alone never assigns a seat, raises the pool's size, or gives a deputy
  full powers.

### D4. Private individuals (maintainer, 2026-11-28; decision 0037)
A person with no organisation behind them has nobody to vouch for them or report their leaving; the host and the end
do that work. Invariants, continuing N39; N40 to N44 are checked exhaustively by `tools/model_individuals.py`
(`tests/test_model_individuals.py`), each with a broken variant that must fail:
- **N40** An individual's access always has an end, at most the policy's longest ahead; only the sponsor's act moves it,
  never the clock.
- **N41** When the host leaves, the place's front office holds the sponsorship: it keeps, ends or hands it to a new
  host, and never extends it itself.
- **N42** A dependent companion never holds access their principal does not hold.
- **N43** A relation never admits: coming with someone needs one's own check at the door.
- **N44** A dependent companion is never on site without their principal or an escort.
- **N45** A free-mail address is never a risk signal by itself; the mail-domain signal needs a delegation.
- **N46** Filing for someone else needs the person present, their evidence checked there, the filer named, and stays
  within the filer's daily cap.

### D5. A pool or a single seat, for virtual access too (maintainer, 2026-11-28)
"An app owner can give 20 seats to an external org account manager, but it can also give a single seat directly to a
single external contractor." An application's owner team (0036 point 50) has two routes to one access class: a pool
for a partner's account manager (D3), or a **direct seat** for one named person, where the team itself is the sponsor
and nobody coordinates. A direct seat is the virtual twin of a private visitor (D4): the sponsor and the end do the
work a coordinator would.
- A direct seat is a grant on one engagement (0032 point 11): for a partner's person, that partner's engagement, so the
  partner's leaver report ends it; for a freelancer with no partner (a sole trader, 0032 point 5), their own engagement.
- The partner's account manager sees the direct seats her people hold, read-only: she is the one who knows when they
  leave, and her leaver report covers them.
- Direct seats count against the application's cap for that class, with the pool seats, so a pool's size cannot be
  stepped around one seat at a time.
- A privileged class needs a second key per direct seat, as per pool seat (N37), and its sessions run in hours
  (0010 section 2).
- A contractor's own subcontractor gets a seat of their own; working with a seat holder gives nothing (0037 R1).
- Moving a person between routes ends the old seat in the same step as the new one begins.

Invariants, continuing N46; N47 to N51 are checked exhaustively by `tools/model_routes.py`
(`tests/test_model_routes.py`), each with a broken variant that must fail:
- **N47** A direct seat has an end at most the class's longest ahead; only its sponsor's act moves it, never the clock.
- **N48** One person, one route per application, across its classes and the person's engagements: never a pool seat
  and a direct seat at once (restated after the adversarial review: per class let a read seat and a write seat combine).
- **N49** A direct seat for a partner's person rests on that partner's engagement: the leaver report ends it.
- **N50** When the owner team dissolves, the home's root owner holds its direct seats: keep, end or hand them to
  another team, never extend.
- **N51** Taking a person out of a pool leaves them without access by either route (N34 holds across routes).

After the prior-art review and the adversarial review of 0037 (same day), continuing N51; checked by the same two models (N52 to
N54 and N58 in `tools/model_individuals.py`, N55 to N57 in `tools/model_routes.py`, now with two people, two
engagements and a pool of one):
- **N52** Presence ends with access: at the end, everyone of the visit is shown out; an escort leads a companion out,
  never keeps them in.
- **N53** The first renewal after a handover needs a second key; the receiver is neither the fallback holder nor in the
  departed sponsor's reporting line.
- **N54** A sponsor's departure caps what they sponsored at the leave plus a grace period (default 14 days) unless it is
  handed over in that time; a sponsor whose leave date is known cannot renew.
- **N55** After an unassignment, no route for that person in that application until the partner attests them again.
- **N56** Direct seats of a partner's people count against that partner's pool, and the pool's cool-down, cap on
  reassignments and 90-day confirmation (12h, 12k) apply to them.
- **N57** A leaver report or a for-cause end on any engagement opens a review of all the person's routes in the
  application at once; nothing is renewed or added until it decides (extends 0032 point 12).
- **N58** The front-office person who filed for someone, checked their evidence or issued their badge never holds
  their sponsorship (0032 point 25); the fallback holder counts as a sponsor for separation of roles.

### E. The requester's journey (issue !5)
13. **A public entry page per access kind,** reached by a short link or a QR code, says what the access gives, what is
    needed, how long it takes, who decides, and the privacy notice. A QR code leads to that page, never to a login
    form.
14. **Mail possession is checked before a request exists** (a code to the address), so a typo cannot lose a request
    silently.
15. **Activation a mail scanner or a shared mailbox cannot take over:** a single-use, short-lived invitation plus a
    one-time code on a second channel (read out by the sponsor or the coordinator), then e-mail verification and
    passkey or TOTP enrolment as required actions (0007, 0010). National eID and the wallet come later (0034).
15a. **Mail scanners open links before people do:** gateways that rewrite or detonate links burn single-use tokens.
    The link only opens a page where a button, or the out-of-band code, completes the step; scanner clicks are never
    counted as use. Tested against a link-rewriting gateway before any partner rollout.
15b. **An invitation package instead of empty accounts** (issue !5 note): a batch of N single-use, short-lived
    invitations for one organisation and one access category, with a package end, approved by the sponsor (count,
    category, validity, the latest lease end an invitation can grant). The coordinator assigns each to a named person;
    each redemption runs the normal journey and becomes a personal lease with its own sponsor of record and end.
    Unused invitations expire with the package and never become accounts. The package and each redemption are signed
    records: a lease on the right to create leases, bounded in count and time. Pre-created accounts without a named
    person are never offered.
16. **Proofing keeps the outcome, not the document:** the evidence type, its authority and the level reached (A12), and
    at most a keyed hash of the document number under the home's own key in the erasable side table; never in a claim,
    the log or a bundle (N9 stands).
17. **A status page by reference number** shows the state, what blocks it, the next deadline and who acts next, all
    derived from the timeline (0017). Internal remarks and a withheld suspension reason stay hidden (A10's closed set).
18. **Restart rules per state:** missing evidence means resubmitting without waiting; a refusal on purpose carries a
    waiting period set by the kind; a changed affiliation is a new request.
19. A deployment's sending domain (SPF, DKIM, DMARC), bounce handling and legal texts per language are the deployer's;
    the deployer guide lists them. Amended 2026-11-30 (0036 register L3/H9): one sending domain per party, the lobby's
    for its code mails and the home's for everything after, and the lobby names the home's in advance.

### F. The approver's side (issue !6)
20. **Work queues per role** (checker, sponsor, administrator, auditor) on the desk (0005), by state and age, with an SLA
    per step set by configuration, and a daily digest for people who never open the desk.
21. **A deputy is named per role before go-live;** a role without a deputy is a check error. Escalation follows N23. A
    queue stalled by the organisation's own absent checker never refuses a requester for that silence: it escalates.
21a. **A sponsor is a person plus a deputy, or a group** (issue !6 note). Reassigning sponsorship is part of the
    sponsor's own offboarding; until that is wired to the organisation's leavers, a monthly check that every sponsor is
    still there, with a named owner. Escalation follows a coverage calendar, not only a deputy: holidays and closures
    are known before invitations with short deadlines and phone-delivered codes go out.
21b. **The download log has a named reader:** a daily count per person against a fixed limit to start, with more
    weight near a person's end date and off-hours (MITRE ATT&CK detection strategy DET0500 for the pattern); a log
    nobody reads is not a control.
22. **A case view** answers "where is this person, and why" from the timeline: state, history, the blocking item, the
    next deadline, the owner of the next action.
23. **Dashboards and reports** are metrics and read models (0018): expiring in 30 days, without a sponsor, suspended,
    reviews due, reconciliation orphans; lead time per step, open items by state, approvals against refusals, dormant
    accounts, review completion, and days of access after the need ended.

### G. Erasure during an investigation, and a repeat marker (issue !8)
24. **Erasure is held while a for-cause flag stands** (a suspension for cause, a misuse flag), with the legal basis for
    the hold recorded by the deployment's controller (GDPR art. 17(3)(e) and art. 18). The hold has a review date; when
    the flag ends, erasure proceeds under 0028.
25. **A repeat marker is off by default.** After erasure, a keyed hash of identifying attributes may stop a refused or
    flagged person from reapplying unseen (A13's re-enrolment class). It is personal data: its own legal basis, its own
    retention, set by the controller.
26. **Retention per data element is the deployer's,** in the retention schedule 0028 already gives them: identity
    fields, contact details, the motivation, the proofing outcome, the document-number hash, terms acceptances with
    their version, second-factor credentials, broker and application audit logs, download logs, sponsor attestations,
    review decisions. The deployer guide flags download logs as revealing what a person looked for, with a shorter
    suggested default (six months) than the audit log's.

## Public issues that pull requests can solve
The public engine repository takes issues with a "What", a "Done when" and a "Background" naming the decision record,
in public wording (no internal process words, ids or address-like strings; the leak gate checks exports, not issue
text, so the wording is checked by hand). The private issues stay the design record. Proposed split, for the
maintainer's go per issue:

| Private | Public issue (proposed title) | Why public, and what a PR can do | Milestone |
|---|---|---|---|
| !2 | Lifecycle invariants: no state may keep access alive by accident | well bounded and testable: the TLA+ spec with its broken variants, the Python twin, the conformance fixtures, the `keyclerk check` properties; a contributor can add one invariant or one variant per PR | 0.30.0, beside #45 |
| !7 | When the evidence behind a lease changes, and recovering a lost second factor | the claim-event rule is code in the fold and the kind settings; recovery is a desk flow with tests | 0.30.0 |
| !8 | Erasure held during an investigation, and an optional repeat marker | small and testable on 0028's erasure journal; the marker ships off | 0.30.0 |
| !3 | Downstream targets: deprovisioning per layer with read-back and daily reconciliation | the plugin interface plus one reference target (a SCIM 2.0 test server) is a natural PR series; CAEP session-revoked as a second | 0.31.0, beside the external sign-in bindings |
| !4 | Partner coordinators: an external organisation reports its joiners and leavers | rules and checks are testable; needs the Keycloak Organizations measurement first | 0.31.0 |
| !6 | The approver's side: queues, deputies, escalation, a case view | desk and read-model work, splits into one PR per queue or view | 0.32.0 |
| !5 | The requester's journey: entry page, mail check, activation, status page | desk front end; partly deployer content (texts, sending domain), which stays in the deployer guide | 0.32.0 |

Not public: the scenario walk itself (!9) and its simulations, which describe one adoption; the public issues carry
only the generic rules. Public #45 (people, engagements and sponsors) gains a line pointing to the lifecycle
invariants, since they are checked on the same model.

## Validation and adversarial review (2026-11-28)

### What was checked
`tools/model_lifecycle.py` explores the external-user lifecycle exhaustively at small bounds: one external person of
one partner organisation; a coordinator, a sponsor and a deputy, a checker and two administrators; an environment that
may end the organisation's agreement, make the sponsor or the coordinator leave, let the affiliation claim lapse, raise
a misuse flag, lose the second factor, ask for erasure, keep reviewers silent, fire a review keep and a suspension at
the same instant, and withhold the downstream read-backs. Every reachable state is checked against N18, N22, N25 and
the organisation rules; every transition against N19, N20, N21, N23, N24 and the claim cap. The rule as drafted must
hold everything; each broken variant must break the properties it names (the walked fault, expiry only from
recertification, is the first). At the bounds of the tool (a horizon of 5 ticks, a lease of 2, a waiting deadline of 1, one escalation, two adversarial events per run, every interleaving of them with the clock and the people's steps) the rule holds every property over about 100,000 distinct states, and all 21 broken variants break what they name.

### Findings
| # | Finding | Answer |
|---|---|---|
| R1 | N20 as written ("no transition triggered by the user may raise the access level") forbids the person accepting their own invitation, the one step that must be theirs. | N20 restated: a step the person makes raises access only by accepting an invitation someone else issued for that request, once, before its deadline. The model checks the restated rule. |
| O1 | The partner organisation's agreement is not a bound in 0032 or 0035: an agreement that ends leaves its people's leases running to their own ends. | The agreement is a bound a lease rests on (N4): its end folds every lease of the organisation's people, and ending it is an offboarding event from every account-holding state (N25). Property OrgBound. |
| O2 | An organisation whose coordinator leaves has nobody who reports leavers, yet its people keep access as if someone did. | N26: an organisation without an active coordinator has a window (a kind setting) to name one; past it, its people's access ends (or their ends are capped, by the kind). Property CoordinatorBound; the variant "a coordinator's leaving changes nothing" is 0035 as drafted and fails it. |
| O3 | An invitation issued for an approval stays usable after the request is refused, withdrawn or replaced. | An invitation is bound to its request's state: refusal, withdrawal, a new request or the deadline voids it. Variant "an invitation still accepted after a refusal" fails N19 and N20. |
| O4 | The coordinator as the second channel for the activation code (point 15) and as the requester for the same person makes one external actor enough to take over an account: request with a mailbox they control, read out the code. | The second channel never belongs to the person who requested; when the coordinator requested, the sponsor (deploying organisation) delivers the code. |
| O5 | The first coordinator of a new organisation cannot be attested by the organisation itself (no coordinator exists yet). | A coordinator's engagement is sponsored and checked by the deploying organisation, with proofing at the stricter level and evidence of the organisation's mandate (a registry extract, a signed letter); never self-attested. |
| O6 | A coordinator can report every person of the organisation as a leaver at once (by mistake or in a dispute). | Leaver reports pass the reconciler's cap on mass removal: above it, the removals wait for an administrator and the sponsors are told; under it they apply at once (fail closed). |
| O7 | The organisation itself has no lifecycle in 0032 or 0035: how it is onboarded (identity, agreement, mandate, mail domain) and offboarded. | An organisation lifecycle: proposed, verified (registry number checked, agreement with an end date signed, mandate of the first coordinator), active, suspended (all its people suspended, N21 for the lift), ended (O1). A mail domain may be declared and checked by possession, but never decides affiliation alone. |
| O8 | A suspension lifted after the lease end would return the person to "active" past the end. | N21 is checked with the end: a lift returns to the prior state only when that state is still allowed now (N19); otherwise lower. Variant "a lift returns to the prior state even after the end passed" fails N18 and N21. |
| O9 | A downstream read-back that never arrives keeps the lease in "kill pending" forever, unnoticed. | Past the target's SLA an incident is raised and new grants to that target pause (point 6). Property KillVisible. |
| O10 | Escalation of a silent review could loop through deputies without end. | Escalation is bounded: one deputy step, then N23 ends access at the deadline. The model allows one escalation and checks that access never outlives the deadline. |
| O11 | An erasure hold for cause could last for ever. | The hold carries a review date set by the controller (point 24); the model treats the flag as the only hold, so a lifted flag lets erasure proceed. |
| O12 | The status page by reference number (point 17) could be enumerated. | The reference is unguessable and opens only after the mail-possession check for the same address; the page shows no name. |
| O14 | Suspending a pending request dropped its deadline in the first model: lifted later, the request waited without one. | N22 keeps the first anchor through a suspension; a lift after it lands in refused. Variant "a suspension stops a waiting state's deadline". |
| O15 | A leaver report or the agreement's end did not close a request still in flight, and a new request was still accepted, so an administrator's later step could create an account for a leaver. | N25 closes requests and invitations too, and refuses new ones for the person or the organisation. Variants "offboarding leaves requests in flight" and "a request accepted after the agreement ended or a leaver report". |
| O13 | A changed affiliation that the reviewer simply "keeps" would carry the old claim on. | After a lapse no step may raise the end (ClaimCap as a step property); only a new claim, or a new request, brings access back. |

### Still open after the model
- The bounds are small (a horizon of 5 ticks, a lease of 2, one escalation, one person); the TLA+ specification at
  larger bounds is the next step, with TLC.
- Downstream targets are modelled as a count of unread layers, not as three systems with their own sessions.
- Collusion between the coordinator and a sponsor is outside the model: N10 and N11 keep them distinct persons, and
  the evidence ladder (0032) decides how much a coordinator's attestation weighs.

## Questions for the maintainer
- Q1 (!3) A downstream target as a reconciler plugin with declared capabilities, the 0023 pattern? Recommended: yes;
  the alternative, a fixed SCIM client in the core, breaks 0002.
- Q2 (!7) On a lapsed affiliation claim, the default: end at once (the fold as it is) or recertification with a 30-day
  cap? Recommended: end at once by default; a kind may choose the capped recertification.
- Q3 (!8) The repeat marker shipped off by default, behind the controller's recorded basis? Recommended: yes.
- Q4 (!5) A keyed hash of the document number in the erasable side table, never elsewhere? Recommended: yes, as an
  option of the kind; without it, re-enrolment recognition rests on the A13 fact hash alone.
- Q5 The roadmap placement in the table above (0.30.0: !2, !7, !8; 0.31.0: !3, !4; 0.32.0: !5, !6)?
- Q6 Which public issues to open, and when: now (so contributors see them before 0.30.0) or with the milestone?
- Q7 (N26) Past the window without a coordinator: end the people's access, or cap their ends? Recommended: cap at the
  window's end plus the review horizon, so a coordinator change does not lock everyone out at once.
- Q9 (11a) Verify the reported Keycloak advisory (`manage-users` to `manage-realm` through a composite role) on the
  pinned version before 0.30 builds anything on Keycloak Organizations' delegated administration.
- Q8 (12c) The cap for leaver reports: the reconciler's existing cap on mass removal, or a smaller one per
  organisation? Recommended: the existing cap, counted per organisation.

## Next steps
1. The prior-art and framework review: ISO/IEC 24760-1 lifecycle, NIST SP 800-63A-4 (proofing, recovery) and 800-63B
   (authenticator recovery), SCIM 2.0, OpenID SSF and CAEP, Keycloak Organizations on the pinned version, GDPR art. 17
   and 18.
2. An adversarial review of points A to G and of the invariants' wording.
3. `docs/specs/Lifecycle.tla` with its broken variants, and the Python twin, before any code.
4. The maintainer's answers to Q1 to Q6; then proposed, the roadmap rows, and the public issues on the maintainer's go.

## Changelog
- 2026-11-28 Draft, from private issues !2 to !9 (the adoption walk of 2026-11-27).
- 2026-11-28 Model-checked (`tools/model_lifecycle.py`) and reviewed adversarially: N20 restated, N22 and N25 sharpened (O14, O15),
  N26 and N27 added, section D2 (the organisation's own lifecycle), findings R1 and O1 to O15, Q7 and Q8.
- 2026-11-28 The issues' follow-up notes folded in (the first draft read only the issue descriptions): N28 to N31,
  points 6a, 6b, 9 (recovery paths), 11a to 11c, 15a, 15b, 21a, 21b, Q9; N30 and N31 in the model (variants "renewal
  by a new invitation" and "resending an invitation restarts its deadline").
- 2026-11-28 N32 and point 9a: a second factor at every external sign-in, the home's own by default; a partner's
  MFA claim trusted per organisation only, through Keycloak's Post Login Flow, Claim to Role and Claim to User
  Session Note mappers (OIDC); SAML partners always get our factor until the returned AuthnContext is read.
- 2026-11-28 D3 (points 12e to 12o) and N33 to N39: the partner's account manager and her seat pool, from the
  maintainer's case and answers (self-service by class, succession in the safe direction, deputies in their own
  name, a cool-down on freed seats); checked by tools/model_seats.py.
- 2026-11-28 D4 and N40 to N46: private individuals (decision 0037); N40 to N44 checked by tools/model_individuals.py.
- 2026-11-28 D5 and N47 to N51: a pool or a direct seat per application and class (maintainer); checked by
  tools/model_routes.py.
- 2026-11-28 N48 restated per application; N52 to N58 from the adversarial review of 0037; both models extended.
