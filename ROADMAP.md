# Roadmap

The order of work. Which issues belong to a version is its GitHub milestone; this page gives the order and the
direction. It changes in the pull request that adds or moves an issue. Versions after the next one may move.

## Done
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
- Edge protocol 1.0 to 1.7 (github.com/keyclerk/edge-protocol).

## Next: 0.31.0, people
1. #45 People, engagements and sponsors, identified or pseudonymous.
2. #53 Rolling leases: a lease that fits the edge's ceiling instead of being left out of the bundle.

Receiving credentials from EU digital identity wallets (#46) and a proximity reader at the desk (#47) wait until
Belgium publishes its wallet.

## Later
- 0.31.0: session constraints in the lease and external sign-in bindings; holder bounds and separation-of-duty
  exceptions; many targets, nested KeyClerks, and any IGA (such as midPoint) as a parent above KeyClerk.
- 0.32.0: governance analytics (impact diffs, dormancy, orphans, outliers, leaver proof).
- 0.33.0: an identity visibility API, Shared Signals, and an LDAP directory connector.
