# 0041. Node fencing, and a person's sign-in bound by the officer

- Status: accepted (2026-12-01), after its adversarial review the same day. For 0.32.0, edge protocol 1.9.
- Builds on 0014 (edges, bundles, person keys, the ceiling, the ended notice), 0021 (the signer judges from records and
  its own clock), 0039 (rolling leases, 1.8), the edge interface sections 5, 7.3 (activation), 11 (the lifecycle) and
  15 (the site key), and 0040's finding that the signer believes the proposer about who acted on low-risk records.

## Context
Two findings from an edge implementation's security testing (2026-12-01), on KeyClerk's side of the protocol.

1. **A takeover fences nothing.** On a two-node edge the desk records which node is active (7.3), but no bundle says
   so, and the desk takes any node's report of an election as the new active node (desk.py `_activation`; only a
   break-glass promotion carries proof). A node that was active and comes back still holds a valid bundle and enforces
   beside the node that replaced it. The ended notice (`kc-edge-ended-v2`) already names enrolment keys and an agent
   checks its own key in it, but the desk sends one only when the whole edge ends: a node sent for repair keeps its key
   and its secrets.
2. **The ceiling bounds who, not how they sign in.** The officer's ceiling names a person by anchor and bounds roles,
   targets, classes and hours. What the edge installs for that person comes from elsewhere, and nothing the officer
   signed checks it:
   - the bastion `username`, from the reconciler's identity map (`broker_state/usernames.json`), outside the log;
   - the person key (`key_id`, the SSH key of a visit lease), from `person_keys` records, which a person proposes and
     which need no second key today (`enrol_person_key`);
   - the email, not in the lease at all: the edge asks for it and gets a signed `kc-edge-email-v1` answer.
   Whoever controls the identity map, or a desk the signer believes about a person key, hands a named person's access
   to someone else, and every check the edge makes still passes.

## Decision (proposed)
1. **The bundle names the active node.** On an edge with two nodes the bundle carries `active {node_key, since}`, the
   enrolment key id of the node the desk recorded as active and when. Absent, nothing is fenced (1.8 behaviour). A node
   whose key is not named takes no new lease and creates nothing; assignments it already applied run to their own
   window end (0039 point 7) and it reports `standby`. `active` is content: a failover wakes every long poll.
2. **The desk moves `active` only on evidence.** A node's report of its election is recorded, but the desk names it
   active only when the recorded active node is silent (no pull for 15 minutes, `NODE_SILENT_SECONDS`) or ended, or
   the election is a verified break-glass promotion. Otherwise it keeps the old node and raises `activation_conflict`
   once per claim; the officer settles it by ending the node that is wrong (point 3), after which the other's
   election is accepted. A break-glass promotion stays as today (a site-key statement with `not_after`); the site key
   remains its trust root, and `rotate_edge` is the way out of a lost one. A taken-over desk could still name the
   wrong node and so stop leases at the edge; it can stop them today by withholding bundles.
3. **Fencing is cooperative; ending is not.** `active` stops an honest node. A node that is compromised, or cut off and
   never pulls, enforces its last bundle until its windows end, bounded by `max_offline_hours`. So a node leaves only
   through `end_edge_node`: a new record kind and desk action, proposed by the officer and completed by the security
   officer, as a rotation is. That node's signed requests are answered `410` with a `kc-edge-ended-v2` naming its key
   only; it stops and wipes (11). It is the required step before a node goes for repair. Ending the active node names
   no active node until the other reports its election, which the desk then accepts (the old one is ended). A key
   rotated out by `rotate_edge` is refused, not ended: nothing is wiped. The notice cannot reach an offline node.
4. **The officer may bind each person's sign-in.** A ceiling may carry an optional `bindings` member (beside `unlock`
   and `rolling`): `{anchor: {username?, keys?: [key ids]}}`. `persons` stays a list of anchors, so `ceiling.rego` and
   the unlock rules do not change. The anchor is the one `persons` names (an alias is resolved at the desk; the edge
   compares strings). An edge refuses a lease or a visit lease whose username differs from a bound `username`, or whose
   person key is not in a bound `keys` (`refused_by_ceiling`); it refuses a `kc-edge-email-v1` answer for a bound
   person only when the binding states an email, which 1.9 does not. A person without a binding is bound by nothing.
5. **Rotation without lockout, where it can be.** `keys` is a list so the officer can bind the next key before a
   routine rotation; the desk lists, on the edge's page, every bound person whose facts differ from the binding, with
   the facts to sign. A key replaced after loss or compromise fails closed: the person waits for the officer's
   signature, and the desk says so. The officer compares key fingerprints out of band (from `edge_cli`, on the
   officer's own machine), not from the desk's page alone, which is the thing under suspicion.
6. **What it depends on.** Point 4 is the edge's line; the signer still needs its own: a person key enrolled with a
   second key and per-change actor proofs (0040's signer pieces), and the identity map treated as a second trust root
   beside the reconciler's key. Until then the binding is what stops a substituted key or name at a bound edge.
7. **Protocol.** Edge protocol 1.9: `active` in the bundle, `standby` in the report (section 7.1 and the desk's report
   check), the per-node ended notice, `bindings` in the ceiling. An agent before 1.9 refuses a ceiling with `bindings`
   (an unknown key), so it fails closed, and it never reads `active`, so it is not fenced: the officer adds bindings
   and relies on fencing once every node runs 1.9.

## Considered options
- Object entries in `persons`: refused by 1.8 too, but `ceiling.rego` compares anchors as strings and would need a new
  policy module at every edge. A separate member keeps the policy as it is (protocol review P3).
- A person's own signature over their facts (the passkey signing their key and name): binds without the officer, but
  needs a WebAuthn verifier at every edge and does not cover the bastion username. Later.
- Fencing by the site's witness alone (the edge's business): the old node that never hears the vote is the case.

## Conformance (to add with the build)
- A node not named in `active` applies an end and refuses a new lease; the node named applies both; no `active`
  fences nothing.
- Split brain: two nodes reporting elections on consecutive pulls; the desk keeps the first unless it is silent,
  ended, or the second is a verified break-glass.
- An ended notice naming one node's key ends that node and not the other; ending the active node names none.
- A bound username or key refuses a lease and a visit lease with another; a bound `keys` of two accepts either.
- A 1.8 `check_ceiling` refuses `bindings`.

## Adversarial review (2026-12-01, two reviewers: protocol and agent semantics, attacker and operations)
What changed the draft: the username is not in the records but in the reconciler's map, and the email is not in the
lease (A1, A2); fencing only stops an honest node, so ending is the real revocation and is required before repair (A3,
P1); the desk took any node's word for an election, so a compromised standby could fence the real one (A4); object
persons would break `ceiling.rego` (P3); a lost-key rotation locks out under a binding (A6, P5); the officer must not
sign from the suspected desk's view (A7); person keys need no second key today (A8). Carried: the per-node ended
notice needs a record kind and a per-node seal (P4, A10); a rotated-out key is not ended (P4); `active` wakes long
polls (P2); the old point 2 added nothing to break-glass (P6, A5).

## Questions for the maintainer
- Q1. Answered 2026-12-01: bindings are opt-in per person; an unbound person is bound by nothing.
- Q2. Answered 2026-12-01: a node not named active takes no new lease; the ones it applied run to their window end.
- Q3. Answered 2026-12-01: `end_edge_node` is proposed by the officer and completed by the security officer.

## Built (2026-12-01, 0.32.0)
Points 1 to 7: `active` in the bundle and `standby` in the verifier and the report (`edge.verify_bundle`,
`Desk._active_named`), the activation rule (`Desk._activation`, `NODE_SILENT_SECONDS`), the record kind
`edge_node_ends` with `end_edge_node` and the per-node ended notice, `bindings` and `person_key_fingerprint`
(`edge.check_ceiling`, `edge.binding_refusal`), the edges page's `needs_new_ceiling` and `ended_nodes`, `edge_cli
fingerprint`, `--bind-user`, `--bind-key` and `end-node-change`, 14 conformance vectors, `tests/test_node_fencing.py`.
Not yet: an e-mail binding (the address is not in the lease), and a person's own signature over their facts.

## Changelog
- 2026-12-01 Accepted: Q1 (opt-in), Q2 (applied leases run out), Q3 (two officers) answered by the maintainer.
- 2026-12-01 Revised after its adversarial review: username and email sources corrected, fencing called cooperative,
  the desk's activation rule, `bindings` as its own member, rotation and the officer's independent view.
- 2026-12-01 Draft, from an edge implementation's security findings on takeover fencing and identity binding.
