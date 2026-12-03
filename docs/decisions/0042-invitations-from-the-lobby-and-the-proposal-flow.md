# 0042. Invitations from the lobby, and the proposal flow

- Status: accepted (2026-12-02), after its adversarial review the same day. For 0.32.0: the
  roadmap's "a lobby request accepted into an engagement end to end" (#21, #45 slice 1b).
- Builds on 0035 (points 15, 15a, 15b: single-use invitation, a code on a second channel, the activation page),
  0036 (the lobby; point 8: activation at the home; points 9 and 11: what a lobby request and a lobby compromise can
  do), 0038 (engagements; section 4; slice 1b's acceptance; point 19: the sponsor proposes, the resource owner
  approves; point 20: the sponsor rule), 0040 point 1 (the signer believes the proposer about low-risk records), and
  the maintainer's answers of 2026-12-02 (an invitation redeemed at the home; point 19 now; the second-channel code
  required).

## Context
A lobby request is a verified address and a few words; nobody at the home is behind it yet. An engagement names a
person by anchor, and the signer lets only the root make one (engagements.py, "until the proposal flow exists"). So an
accepted access request ends in a decider marking "access set up" by hand. Slice 1b gave the engine invitations
(`accept_by`, `activations`), but only for a person who already has an anchor.

## Decision (proposed)
1. **An invitation is a signed record before it is a person.** `invitations {invitation_id, request, details,
   token_digest, code_digest, code_until, by, at}`. `details` is the digest of the engagement details it will make
   (kind, organisation, start, end, sponsor, accept_by), kept staged in the erasable details store, so nothing is
   copied; `request` is a salted digest of the lobby reference, never the address (the address stays in the erasable
   `lobby_requests` side table). The engagement is born at redemption: until then "proposed" and "invited" are the
   invitation's states, and the person page and the lobby status read them from it (0038 section 4's states, kept on
   the record that exists).
2. **The sponsor proposes, the resource owner approves (point 19).** A decider who accepts an access request names a
   sponsor; the sponsor proposes the invitation (`invite`); its approval is a separate signed step,
   `invitation_approvals {invitation, by, at}`, by a manager of the members of the entry's group active then (the
   application's resource owner, 0036 point 50), never the sponsor or the proposer. Both carry the actor's own proof
   (as approvals.py asks for elevated records), so a desk that is taken over cannot invite in someone's name. The
   sponsor rule (point 20) is judged at proposal, at approval and at redemption. `accept_by` is set once at approval,
   at most 14 days later, and never moves later (N22).
3. **Strong secrets, kept apart.** At approval the signer makes the token (128 random bits) and the code (8
   characters of base32, 40 bits, valid 72 hours from approval, `code_until`). It keeps their HMAC-SHA-256 under a key
   only the signer holds, so the digests in the log, a backup or a replica cannot be brute-forced. The token goes to
   the requester as a link to the home's activation page through the lobby (the status page, by reference, and a mail
   from the home's named sending domain, 0036 point 51); the code is shown once to the sponsor, who passes it on by
   phone or in person. Neither is ever written to a log, a status text after redemption, or a URL the page loads
   (`Referrer-Policy: no-referrer`). A new code is a new approval step and never moves `accept_by` (N31).
4. **The lobby is trusted with the link, not with the binding.** Holding the token is half of it: whoever reads the
   requester's status page or mail holds it. 0036 point 11 is restated: a compromised lobby can also hold invitation
   links; it can never redeem one, because the binding below needs the code and the person's own verified address.
5. **Redemption binds the person.** The link opens a page that changes nothing (0035 point 15a). The person signs in
   at the home's broker through the invitation's organisation (its issuer, checked on every redemption), types the
   code and presses Accept. The sign-in's verified address must be the request's address; a broker that sends no
   verified address is refused, unless the sponsor confirms the person on a call and enters the code for them
   (recorded as the sponsor's confirmation on the redemption). Self-registration at the home's broker redeems only an
   invitation of an individual kind that says so. Wrong codes are counted per invitation and signed-in person in a
   side table, never in the log: five void the invitation for that person; a rate limit applies before the signer.
6. **One signed change makes the engagement.** It puts the engagement (person: the signed-in anchor; details: the
   staged ones, with `start` = the later of their start and the redemption, `end` unchanged), its activation (naming
   the invitation, with the sign-in's `amr`, slice 1b) and `invitation_redemptions {invitation, engagement, at}`.
   The signer's `redemption_errors` checks: the invitation approved and not redeemed, not voided, not past `accept_by`
   or `code_until`; the token and code match their HMACs; the issuer; the person not suspended and signing in with a
   second factor (N19); the sponsor rule; no live engagement of that person, or of an anchor with the same
   `identity_hash`, in that organisation (N30); one engagement per invitation. The signer's root-only rule becomes
   "the root, or the redemption of an approved invitation".
7. **Ends and the lobby.** An invitation not redeemed by `accept_by`, or whose sponsor is suspended or leaves, or whose
   organisation's agreement ends, is void (derived, as slice 1b derives states). The lobby request follows the signed
   records, with the desk as actor: accepted to "an invitation is being prepared", approval to "accept your invitation
   by <date>", redemption to approved (the lobby learns "redeemed", never by whom), void to refused with a neutral
   reason. Each failed redemption is an audit event; a voided invitation's `lobby_requests` row is minimised after
   `keep_closed_days`.
8. **Not in this decision.** Pre-created accounts (never, 0035 point 15b); invitation packages for coordinators
   (15b, later); a person's renewal (N30: a renewal is its own change on the same engagement).

## Considered options
- The engagement made at approval with no person: section 4's states on the engagement itself, but the schema and
  every check assume a person; rejected.
- The code alone when the broker sends no address (the first draft): both reviews found it the weakest option
  (Entra and Keycloak bind redemption to the invited address); replaced by the sponsor's confirmation.
- A mail the home sends itself: the home has no mailer; the lobby already mails from the home's named domain.

## Adversarial review (2026-12-02, two reviewers: attacker and operations; prior art and engine)
What changed the draft: the signer's root-only and seven-day backdate rules would refuse the redemption (A1); nothing
kept the sponsor from approving their own proposal (A2, P6); a short code with plain SHA-256 is brute-forced offline
(A3, X2); a signed wrong-code counter lets anyone void invitations (A4, P5); the lobby holds the token (A5, X5); the
address check failed open (A6, X1); self-registration redeemed anything (A7); a taken-over desk could invite (A8);
replay and one engagement per invitation (A9); the invitation copied the details (P3); N30 by organisation and
identity hash (P4); the invited state lived nowhere (P1, P2). Sources: Entra B2B redemption, NIST SP 800-63B-4
(out-of-band secrets: length, single use, salted hashing, attempt limits), OWASP's forgot-password guidance, Keycloak
organisation membership invitations.

## Questions for the maintainer
- Q1. Answered 2026-12-02: a broker that sends no verified address is refused unless the sponsor confirms the person
  on a call and enters the code, recorded on the redemption.
- Q2. Answered 2026-12-02: a manager of the entry group's members approves, never the sponsor or the proposer.
- Q3. Answered 2026-12-02: the code lives 72 hours from approval; a new code is a new approval step.

## Built (2026-12-02, 0.32.0)
- Records `invitations`, `invitation_approvals` and `invitation_redemptions`; the rules in `keyclerk/invitations.py`
  (`proposal_errors`, `approval_errors`, `redemption_errors`, `state`), judged at the desk and again at the signer,
  which alone holds the HMAC key (`invitation-key` beside its state), fills an approval's two HMACs from the secrets
  the desk hands it and checks a redemption's link and code against them. Invitations and their approvals carry
  their actor's own proof (`approvals.needs_proposal_proof`). The signer's root-only rule for engagements now allows
  the redemption of an approved invitation.
- The desk (`keyclerk/desk_invitations.py`): `invite`, `approve_invitation`, `redeem_invitation` (a person the records
  do not know yet brings a pseudonymous person record), `confirm_redemption`; the sponsor's code once
  (`GET /invitations/{id}/code`); wrong codes per invitation and person, the code shown once and the people waiting
  for their sponsor in erasable side tables; the session keeps the sign-in's verified address. The lobby request
  shows the link and closes as approved on redemption. The web app: an Invite, Approve and Show-the-code box on an
  accepted access request, and the activation page (`#/invite/<invitation>.<token>`: the token stays in the
  fragment, the page changes nothing until Accept).
- Only on the change log's desk: the signed-YAML store has no signer to hold the key, so it refuses invitations.
- Since: the issuer check of point 5 (a connected organisation names its identity provider's alias at the broker,
  `broker_alias`; a session note mapper puts the alias the person came through in the ID token, the acceptance
  records it as `idp`, and both the desk and the signer compare them; without the alias the redemption is refused,
  and an individual's invitation has nothing to check); a rate limit before the signer (per signed-in person and per
  invitation, in memory, after the five-wrong-codes check); `cancel_invitation` (its sponsor, a manager of the
  entry's group or the root, signed as an end under the invitation's id, checked by the signer); the void state of
  point 7, derived (the sponsor no longer passes the sponsor rule, the organisation's agreement ended or it is no
  longer connected), and each lobby poll closes the request of an expired, cancelled or void invitation as refused
  with a neutral reason.
- Since, too: the home's own mailer (`lobby.mail`: its address at the entries' `sends_from`, a smarthost with
  STARTTLS). After the lobby takes an approval's status, the home mails the requester the link (never the code);
  status changes are mailed only to a requester who asked for it on the form (0036 point 49), saying only that there
  is news and where to read it. A failed mail is noted, not retried: the status page holds the same. Self-registration
  (point 5): an account made at the home's broker (no identity provider) redeems only an individual's invitation
  proposed with `self_registration`.

## Changelog
- 2026-12-02 Built: the home's mail and self-registration.
- 2026-12-02 Built: the issuer check, the rate limit, cancelling, void and the lobby follow-up.
- 2026-12-02 Accepted: Q1 (the sponsor confirms), Q2 (entry group managers), Q3 (72 hours).
- 2026-12-02 Revised after its adversarial review: address binding required, strong secrets under the signer's HMAC,
  wrong codes per person off the log, approval as its own step with proofs, details not copied, N30 widened, the
  states read from the invitation, the signer's root-only rule opened for redemptions.
- 2026-12-02 Draft, from the maintainer's answers on #21 (invitation redeemed, point 19 now, the code required).
