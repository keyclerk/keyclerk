# 0043. Engagement renewal, and the sponsor's deputy

- Status: accepted (2026-12-02), after its adversarial review the same day. For 0.32.0: #45 slice 1b's last
  property, N23 ("silence fails closed; escalation goes once to a named deputy, never to the silent reviewer"), and
  0038's residual L2 (the sponsor's deputy has no record).
- Builds on 0035 (point 21: a deputy named per role; N23), 0038 (point 6: an end only moves earlier except by a
  renewal; point 12: the shortest cap wins; point 21: renewals; point 22: until a deputy record exists, escalation goes
  to the root; N19: guarded entry; N20: no access from a proposal; N30: renewal is one subject), and the maintainer's
  answer of 2026-12-02 (renewal and a deputy record in 0.32.0).

## Context
An external's engagement enters "recert" `review_before_days` before its effective end; nothing takes it back to
"active": no change may move an engagement's end later (engagements.detail_transition_errors), so a person whose
work goes on needs a new engagement and a new invitation. N23 wants the sponsor to review, and when the sponsor stays
silent, one escalation to a named deputy, never back to the sponsor. No record names a sponsor's deputy.

## Decision
1. **A renewal is a review that keeps the person, signed by its reviewer.** `engagement_renewals {renewal_id,
   engagement, from, end, by, at, as, amr, acr?}`, with `as` one of sponsor, deputy, root. The same change moves the
   engagement's details `end` to the renewal's `end`; it is the only change that moves an end later (0038 point 6), and the
   signer refuses a later end without a renewal of that engagement and that end in the same change. Like a review keep
   (0.29 R3), it is the reviewer's own word: it carries the reviewer's proposal proof and the sign-in's `amr`, which
   must show a second factor (N19).
2. **What a renewal may do.** Only an engagement in "active" or "recert", accepted if it was an invitation (an
   expired one comes back by a new proposal, N20; `accept_by` never moves, N22); `from` is the end it replaces, the
   new end later; no later than any other bound of the engagement, as `lifecycle.bounds` computes them (point 12: the
   kind's `max_days` from the start is the whole tenure, so a longer one is a new engagement; the organisation's
   agreement; the sponsor's own end and grace: a departing sponsor hands over first); never by the engagement's own
   person; never while the person, the engagement or the reviewer is suspended, ended early, or behind an unconfirmed
   pool; never for an engagement without a sponsor (an internal one is the root's). A renewal change changes nothing
   but that end (details otherwise unchanged, one renewal per engagement and change). What rests on the engagement
   without an end of its own was approved "for as long as the engagement", and keeps going with it.
3. **Who reviews, and the escalation (N23).** The sponsor, any time in "active" or "recert". Once half of the review
   window before the engagement's own `end` (never the effective end, which a shortened bound would pull earlier) has
   passed, the sponsor's deputy may renew instead: the earliest-named one live then and named before the review
   window opened (a deputy named inside the window cannot be the escalation). A sponsor with no such deputy escalates
   to the root (0038 point 22's fallback, now the exception). An escalated renewal runs at most `review_before_days`
   past the end it renews, and happens once in a row: the next renewal is the sponsor's, or none, and silence then
   ends access (N23 fails closed). The escalation never goes back to the sponsor. The judge's own clock decides, never
   the time the desk writes, and `as` must be the role the records give.
4. **The sponsor's deputy is a record the sponsor signs.** `sponsor_deputies {deputy_id, sponsor, deputy, by, at,
   end}`: `by` is the sponsor; the deputy is another person who passes the sponsor rule now (an internal engagement
   that may sponsor, 0038 point 20); one level (a sponsor names deputies; a deputy names none for this role); `end`
   required, within 366 days and no later than the sponsor's own engagement end. The sponsor or the root ends it (an
   end under its id). A deputy acts in their own name ("Piet, deputy of Anna", 0035 12i).
5. **What it does not do.** No renewal by the clock; no deputy for pools here (0035 12i has its own); no change to
   leases, which renew by their own approvers (0038 point 21); a sponsor handover's second key on the first renewal
   (N53) waits for the handover action.

## Adversarial review (2026-12-02), answered
- The cap read two ways: `max_days` is the whole tenure from the start; a longer one is a new engagement (point 2).
- A forged or replayed renewal: the reviewer's proposal proof binds the renewal (approvals.needs_proposal_proof);
  `from` must equal the end the log vouches for; a renewal id is new; the signer judges on its own clock and checks
  `as`.
- A renewal bundled with a sponsor change: the details change only in `end`; a sponsor never changes in details.
- The deputy window opened by the sponsor or early: the deputy must predate the review window, and the escalation
  point comes from the engagement's own end.
- "Once" undefined: once in a row, at most the review window long; then the sponsor, or the access ends.
- Suspensions: of the person, the engagement and the reviewer, all refuse.
- Records without an end of their own: stated as intended (point 2).
- Caps restated in prose: one function, `lifecycle.bounds`.
- Self-review: compared over every anchor of the person (delegation.same).
- Erasure: `by`, `sponsor` and `deputy` are actor fields, re-keyed and pseudonymised like the others.
- Over-engineering: the renewal record stays, as the reviewer's signed word and the audit line; `as` is checked,
  not believed.

## Built (2026-12-02)
- `keyclerk/renewals.py` (the checks, for the desk and the signer alike), `keyclerk/desk_renewals.py`
  (`renew_engagement`, `name_sponsor_deputy`, `end_sponsor_deputy`), the records and their schema, the signer's
  engagement holds, the handover rule (a later end only with a renewal naming it), the person page's Renew button.
- Found on the way: judging a candidate promoted the staged details it named over the ones the log vouches for, so a
  refused change could leave the wrong details behind; candidates are now judged through a read-only view.
- Since (2026-12-03): the web app's Engagement reviews page (`GET /me/reviews`): the renewals due for you now, as the
  sponsor or once escalated as the deputy or the root, each with its Renew and how far an escalated one may go; your
  deputies, named and ended there; the sponsors whose deputy you are. Home lists the renewals due under "Needs you".
  A deputy renews from that page without seeing the person's page.

## Considered
- Renewal as an approval pair (proposer and approver, like an invitation): a renewal only keeps what was approved,
  within the same caps, which is what a review keep does with one reviewer; a second key would make silence (N23)
  more likely, not less.
- Escalation straight to the root (0038 point 22 as it stood): the root does not know the external's work; a named
  deputy does.
