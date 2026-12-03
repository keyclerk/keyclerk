# 0040. Where partners reach the desk

- Status: draft (2026-11-30), revised after its adversarial review the same day; not decided. From the maintainer's
  question in the decision round the same day: prior art, a proper model and an adversarial review of declaring the
  desk, and whether it means at least one highly available desk in the DMZ beside the broker and the lobby. Answers P1
  and W1 of the lobby register (0036, the register's open findings), which were deferred to this record.
- Builds on 0035 D3 (a partner's coordinator manages a seat pool), 0036 point 4 (declared public endpoints), 0015 and
  0021 (the checking signer judges every change), and the V2 answer of 2026-11-30 (each home declares its broker's
  back-channel logout endpoint as public).

## Context
A partner's coordinator manages their organisation's seat pool at the desk (0035 D3), so externals reach the desk from
the internet. Until now the lobby and the broker were a home's only surfaces before access (0036 A3); the register
flags the desk as a third (P1). The wallet verifier (0034) is the same question: a connection from outside into a home
(W1).

## Placements modelled
`docs/specs/desk-placements.yaml` states each placement as facts: zone, who opens a connection to each part, whether its
code runs before a sign-in, what it holds, what it forwards to, what it may call at the signer, which sign-ins it
trusts, and how many partners one instance serves. `tools/model_desk_placement.py` derives the properties under the
signer as it is today and with per-change actor proofs built; `tests/test_model_desk_placement.py` pins them.

| | none (0.31) | proxy | proxy, partner process | DMZ desk, push | DMZ desk, pull |
|---|---|---|---|---|---|
| Shape | partners use the lobby; insiders key seats | a proxy in the DMZ in front of the desk | a proxy in front of a partner-only desk process in the home | a partner desk in the DMZ proposes into the signer | a partner desk in the DMZ; the home pulls its proposals and pushes its projection, as with the lobby |
| A compromise reads | nothing of the home | every record, all personal data, the admin actions, the signer credential | partners' data | partners' data | partners' data |
| Admin actions in reach | no | yes (every change is one route, `POST /changes`) | no | no | no |
| Acts at the signer as | nobody | any actor today; the partner with proofs | any actor today; the partner with proofs | any actor today; the partner with proofs | any actor today; the partner with proofs |
| One partner reaches another | n/a | yes | yes, unless one instance per partner | yes, unless one instance per partner | yes, unless one instance per partner |
| Opened into the home | nothing | DMZ to desk | DMZ to partner process | DMZ to signer | nothing |
| Proposals reach the signer | no | directly | directly | directly | paced by the home |
| Partners when the home is down | n/a | stopped | stopped | stopped | can file; queued |
| Signs in as anyone with the broker's keys | the desk | the desk | both desks | both desks | both desks |

What the review and the model show:
1. **The decisive weakness is not the placement.** The signer believes the proposer about who acted on low-risk
   records, seats among them (signer.py checks an entry's actor for shape only; approvals.py asks a proposer's own
   proof for elevated and privileged records, delegations and root-made records). Every internet-facing placement
   therefore lets a compromise act as any coordinator until the signer verifies a per-change actor proof and binds the
   actor's organisation to the pool.
2. **A path allow-list does not narrow writes**: every change is `POST /changes` with the action in the body. A proxy
   variant needs a partner route that the desk itself limits to partner actions.
3. **One instance for every partner reaches across them**, in every exposed placement.
4. **The broker is already the crown jewel**: whoever holds its realm keys signs in as anyone wherever it is trusted,
   today included. No placement changes that; it bounds what any of them can promise.
5. **Only the pull variant opens nothing into the home**, paces the signer by the home, and keeps partners filing while
   the home is down. It is the lobby's own pattern (0036: the home pulls; the lobby never reaches in).

On the maintainer's question: no placement needs a highly available desk in the DMZ. The pull variant even decouples
the two: the DMZ part takes partners' proposals while the home is away, and the home judges them when it pulls.

## Prior art (2026-11-30; two lean research passes, primary sources where marked)
- Microsoft Entra ID Governance (primary): external users of connected organisations request access packages in the
  same portal as internal users, scoped by policy; a partner's sponsor can be an approver; the host's policy enforces
  approval, expiry and review. Evidence for scoped self-service on a shared application, not for a separate partner
  deployment.
- CISA BOD 23-02 (primary): an internet-exposed management interface is taken off the internet or put behind a policy
  enforcement point separate from it. Its scope is network devices at US federal agencies; an analogy here, and its
  remedy describes a proxy.
- Google IAP (primary): whoever reaches the backend's port bypasses the proxy. The desk runs its own sign-in, so a
  bypass still meets it; the lesson is to keep the backend unreachable except through the proxy.
- CQRS (Microsoft architecture pattern, primary): a projection serves reads, only the write side changes data, at the
  cost of stale reads. A consistency pattern; its security use here is data minimisation in the DMZ.
- Okta's 2023 support-system breach (primary root cause): a service account's credentials in a personal browser
  profile; session tokens from uploaded HAR files took over five customers' sessions; admin sessions were then bound
  to network location. A cross-cutting lesson (bind sessions, chosen per audience), not an argument for a placement.
- Keycloak's reverse-proxy and hostname guides (primary): expose `/realms/`, `/resources/` and `/.well-known/`, never
  `/admin/` or the management port; `hostname-admin` does not keep the admin API off the public hostname. It works for
  Keycloak because its admin and user paths are disjoint; the desk's are not (point 2 above).
- Outbound-only connectors (from the review, to check against sources): application-proxy connectors and vendor-access
  portals dial out from the protected network; nothing dials in. The pull variant is this pattern.
- To add with sources before the decision: NIST SP 800-207 (enforcement and decision points), OWASP API Security Top
  10 2023 (API1, API5), OWASP ASVS access control, delegated partner administration in IGA products, which tends to be
  scoped roles on the shared application. KeyClerk's preference for a separate partner desk rests on its own threat
  model (the signer as the only judge), not on product prior art.

## What any exposed placement needs first (from the review)
1. A partner channel at the signer: its own role and credential, puts of seat records only, no reads (D2).
2. A per-change actor proof verified by the signer, the actor's organisation bound to the pool, times stamped by the
   signer's clock (D1, D3, D4), with signer-issued single-use nonces and client-bound proofs (D8).
3. Transport authentication before any signer code runs, a small request limit, a concurrency cap, per-partner and
   per-actor quotas (D5, D6).
4. A projection per organisation, pushed and signed by the home, with pseudonymous ids; one instance and credential per
   organisation, or the blast radius stated as every partner (D10, D11).
5. Fixed answers to partners; details to the home's audit log (D9).

## Recommendation (revised, not decided)
Keep `none` in 0.31 and 0.32. Build the signer-side pieces (1 to 3 above) first: they are needed whatever the
placement, and they also harden the internal desk's path. Then build toward the pull variant (`dmz_desk_pull`): it
opens nothing into the home, the home paces the signer, and partners keep working while the home is away. The proxy in
front of the whole desk is ruled out while every change shares one route.

## Questions for the maintainer
- Q1. Build the signer's partner channel and actor proofs now, ahead of any placement (recommended), or wait until a
  deployment asks for partner self-service?
- Q2. Toward the pull variant (recommended), or a partner-only process in the home behind a proxy (cheaper, but it
  opens a path into the home)?
- Q3. One partner desk per organisation (smallest blast radius, more to run) or one for all partners with the blast
  radius stated?
- Q4. W1: does the wallet verifier follow the same pattern (a DMZ part the home pulls from), or is it a declared public
  endpoint of the home?

## Changelog
- 2026-11-30 Revised after its adversarial review (docs/reviews, three reviewers): two more placements, the
  signer's actor check as the decisive weakness, the pull variant recommended, prior art corrected.
- 2026-11-30 Draft: three placements modelled, prior art from two research passes; adversarial review next.
