# Roadmap

The order of work. Which issues belong to a version is its GitHub milestone; this page gives the order and the
direction. It changes in the pull request that adds or moves an issue. Versions after the next one may move.

## Done
- 0.32.1: least privilege in the broker, first part: private_key_jwt for the reconciler's writer and reader, and
  the split writer, whose writer can create, rename or delete no group (both measured on Keycloak 26.8.2).
- 0.32.0: the external lifecycle end to end: a lobby request accepted into an invitation and an engagement through
  the organisation's own sign-in (#21); activations, the derived state and the twelve rules with their conformance
  set of states, transitions and counterexamples (#45 slice 1b); engagement renewal and the sponsor's deputy, with an
  engagement reviews page; rolling leases (#53, edge protocol 1.8); bindings and the active node of a two-node edge
  (edge protocol 1.9); every desk action checked over HTTP.
- 0.31.4: the release image is reproducible again (0.31.3 has no image).
- 0.31.3: the desk judges a lease against an edge's ceiling as the edge does (#53); the edges view shows the
  site key and the active node; an image build checks its compiled policies.
- 0.31.2 (0.31.0 and 0.31.1 were tagged but never released): people and the desk's first UX pass: engagements with their details checked by the checking signer, one
  effective end shown on every holder view with its reason, the sponsor rule as policy, N59 to N61 judged by the
  signer, the migration to engagements with confirmations (#45 slice 1a); the lobby and the desk's intake of its
  requests (#21, #27); partner seat pools; sign-out that ends the partner organisation's session (#22); the desk's
  first UX pass; a high-availability edge's second node and site key through the API (#29); an adversarial review of
  all of it, its high findings fixed.
- 0.30.0: phoned unlock on the wire (edge protocol 1.7): only where the officer's sealed ceiling allows it, a receipt
  the person reads back, the edge's report of each grant and the policy's unlock limits in the bundle; the approval
  page describes edge enrolments and rotations record by record; a high-availability edge's spare and site key (with
  its pin) through the desk's changes; clearer desk pages for edge officers and `edge_cli enrol-change`.
- 0.29.1: a security fix: a phoned unlock binds only one of the person's enrolled FIDO hardware keys, for a target
  they hold a lease for at that edge; the conformance families `ssh_fingerprint` and `unlock_binding`.
- 0.29.0: trust: every granting key in the checking signer with a sealed identity map; the records key rotated
  and recovered after a compromise; a key custodian under the signer that refuses to fork or rewrite the change
  log, with a TPM or PKCS#11 backend; access reviews with a grace period for people who move; the groundwork for
  EU digital identity wallets; signed, reproducible release images; edge protocol 1.6 (#37 to #44, #49 to #52).
- 0.28.0: high availability for edges and the core signer: an edge's two nodes, each on record with how it became
  active; a core standby that takes over by itself, refereed by a witness that accepts one history only; an edge's
  trusted time; edge protocol 1.5.
- 0.27.0: backup and restore with a measured drill, restore safety, signed snapshots, a witness for the change log,
  SIEM and SOAR interfaces, approvals that name their sign-in level, edge protocol 1.4 (#26 to #31).
- 0.26.x: the desk on the signed change log, hardening after a review, the first release on PyPI.
- 0.25.0: the signed change log on SQLite as the source of truth (decision 0022).
- 0.24.0: flattened groups per revision, a timeline per person, health, readiness and Prometheus metrics.
- 0.23.0 and earlier: one signing mode, policy modules by hash, the checking signer, offline edges.
- Edge protocol 1.0 to 1.9 (github.com/keyclerk/edge-protocol).

## Next: 0.32.x
KeyClerk stays governance for Keycloak, built so that it can also serve beside another identity provider. For one
release train the edge protocol stays at 1.9, the record kinds stay as they are, and the API only grows.
1. A quickstart: one compose stack (Keycloak, desk, signer, lobby) and a scripted walk of invite, approve, accept,
   renew, backup, restore and upgrade, run against the published image before each release.
2. The rest of the desk's UX review: the full consequence list when a sponsor ends, the root's overview of every pool
   and lease, a proposer's reason, and the list confirmation.
3. Seams for another identity provider: endpoints from OIDC discovery, the anchor and roles claims set by
   configuration, approval proofs as claims that must hold, and a records-only mode without broker writes.
4. Least privilege in the broker: KeyClerk's groups under one parent group or a reserved prefix, so the writer holds
   membership rights on those only; private_key_jwt for the writer and reader clients; a conformance vector for a
   visit lease outside the offline horizon. Released in 0.32.1: private_key_jwt (`--key-file`, `keyclerk.clientkey`) and the split
   writer (`--maker-client`), both measured on Keycloak 26.8.2. A parent group cannot confine the writer on 26.8.2;
   it waits for group permissions that extend to children (keycloak/keycloak#43865).

Work that needs a new edge protocol version or new record kinds waits for 0.33.0 (its milestone holds the issues).

Receiving credentials from EU digital identity wallets (#46) and a proximity reader at the desk (#47) wait until
Belgium publishes its wallet.

## Later
- 0.33.0: session constraints in the lease and external sign-in bindings; holder bounds and separation-of-duty
  exceptions; many targets, nested KeyClerks, and any IGA (such as midPoint) as a parent above KeyClerk.
- 0.34.0: governance analytics (impact diffs, dormancy, orphans, outliers, leaver proof).
- 0.35.0: an identity visibility API, Shared Signals, and an LDAP directory connector.
