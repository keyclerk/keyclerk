# The KeyClerk edge interface

What an edge agent (any implementation) needs to work with a KeyClerk desk: the trust it pins, the requests it
signs, the bundles it verifies, and the calls it makes. Decision 0014 with amendments 0014a to 0014d says why; this
page says how. The reference implementation is `keyclerk/edge.py` (formats, signatures, the verifier) and
`keyclerk/relay.py` (envelopes); `python -m keyclerk.edge_cli` exposes both from a terminal, and
`tests/conformance/edge.json` holds vectors any implementation must reproduce.

## 1. Trust, pinned on site
An edge pins three keys at installation, from people, never from the desk:

| Pin | From | Used for |
|---|---|---|
| `bundle_key` | the desk's operator reads `key_id` from `GET /api/v1/edge-key` aloud; the installer compares it before pinning | bundles, acknowledgements, escrow status |
| `officer_key` | the edge's officer, from their hardware key | the ceiling inside every bundle |
| `release_key` (optional) | the deployment's release owner | the policy release manifest |

The edge also keeps its own floors: the highest bundle serial applied, the newest signed time seen, and the highest
ceiling serial held. Losing them is a reinstall, not a reset.

**Trusted time (version 1.5).** Every end an edge enforces (a lease, a visit lease, a class horizon, a certificate's
expiry) is judged at its trusted time, never at its wall clock alone. At each verified bundle the edge records its
trusted time at that moment (never its raw wall clock, so a clock set back while a bundle arrives cannot pull the
record back), its boot clock (time since boot, counting suspend, as CLOCK_BOOTTIME) and the boot's id. Its trusted time
is then the wall clock, unless the time recorded at that bundle plus the boot clock since it is more than 5 minutes
later, and then that later moment: a wall clock set back or held still cannot keep anything alive. With the 5-minute
skew allowed here and in a bundle's issue time, an end can be acted on up to 10 minutes late, never more. The edge also
wakes at least once an hour and records a new anchor each time: the later of the wall clock and the anchor plus the
boot clock since (never the trusted time itself, which keeps the wall clock within the skew and would let a lag grow
by the skew at each wake). So a boot clock frozen while the wall clock is honest (a paused virtual machine) loses
nothing, and a wall clock set back while the boot clock runs gains nothing; both tampered at once is beyond what an
edge can see, and is a limit of the deployment. The family `ratchet` in section 13 holds the cases. After a reboot, the
recorded boot clock no longer counts: nothing is live until the desk's time answer arrives (below), and a bundle never
re-anchors the edge, however new its serial: a bundle held back and delivered with the wall clock set to its signing
time would make old time current. A verified bundle's reductions (its floors, revocations and ends) are stored at once
all the same, before anything is live again. (A tpm clock, where the edge has one, may stand in for the boot clock
across the reboot.) The earlier of the two readings, the wall clock or the anchor plus the boot clock since, judges a
widening and never an end, with one difference: for a start the anchor is the start anchor, verified time only (the
newest verified bundle's issue time, or the desk's time answer, with the boot clock at its arrival), never the
ratchet's anchor, which a wall clock set forward would raise at the next wake. A lease's or visit lease's start is
judged on that earlier reading (`now_start` in the edge policy's admit, section 6), its end and horizon on the trusted
time (`now`), so a wall clock set forward opens nothing early, however many wakes pass. The family `start_time` in
section 13 holds the cases. The family `trusted_time` in section 13 holds the cases. Edge protocol 1.4 stated only "the
later of the clock and the newest signed time", which a clock held at the newest signed time defeats while the edge is
cut off.

**After a reboot (version 1.5)** no positive grant becomes live on the edge's own word about time. The edge asks the desk
for its time with a signed request (`GET /api/v1/edge/time`) and gets `kc-edge-time-v1` `{edge, nonce, issued}`, sealed
by the bundle key and echoing that request's nonce. It accepts the answer only for this edge, for that nonce, and when it
arrives within 30 seconds of the request on the boot clock; its trusted time is then anchored at `issued`, and only from
then is a verified bundle live again. Until then only reductions apply (a revocation, an end, the ended notice). The
nonce is kept in memory for the boot, never in the edge's state. The family `time` in section 13 holds the cases.

## 2. Enrolment
1. The edge makes its enrolment key (`python -m keyclerk.edge_cli keygen edge.key`) and its phoned-unlock key: P-256,
   inside its TPM where it has one, else `unlock-keygen unlock.key`.
2. The officer and the edge sign one statement over the same bytes (amendment 0014d):
   `statement --edge E --officer ANCHOR --officer-key OFFICER_HEX --enrolment-key EDGE_HEX --unlock-key B64
   [--tpm tpm.json] > st.json`, then `cosign st.json --key officer.key > st1.json` and
   `cosign st1.json --key edge.key > st2.json`. `cosign` and `show` print what the statement says before it is signed.
   The statement (`kc-edge-officer-v2`, purpose `enrolment`) names the edge, the officer, the officer's key and each
   node: `{enrolment_key, unlock_key, tpm}` (the TPM commitment of decision 0016, or null). One node, or two for the
   HA profile.
3. The root proposes `enrol_edge` with the multi-signed `statement`, the same values outside it, the targets
   (`target`, `role`, `entitlement`, optional `max_session_hours`) and the escrow `custodians` (two or more people);
   the security officer's key completes it. The engine checks the statement's signatures over its bytes and that it
   says exactly what the record holds. The officer is never the root, the security officer or a member of a privileged
   group, and this is checked again at every ceiling and every bundle. An edge id that was ended is never enrolled
   again: a reinstalled machine gets a new id.
4. The officer seals a ceiling (`ceiling ... > c.json`, then `seal c.json --key officer.key`) and sets it on the desk
   (`POST /api/v1/edges/{id}/ceiling` with `{ceiling: sealed}`, or the Edges page). Without one the edge receives no
   leases.

## 3. Signed requests
Every call under `/api/v1/edge/` carries
`KeyClerk-Edge: <edge>;<unix seconds>;<nonce>;<signature hex>`, the Ed25519 signature of the enrolment key over

```
kc-edge-request-v2 \n <edge> \n <METHOD> \n <path with query> \n <seconds> \n <nonce> \n <sha256(body) hex>
```

Clock skew at most 5 minutes; a nonce (16 to 64 base64url characters) is accepted once. No session, cookie or token
is ever accepted on these routes. `python -m keyclerk.edge_cli request ...` prints a header.

## 4. Signed objects
One signing mode (amendment 0014d): every signature is over exact bytes, and no verifier ever serialises a
document to check a signature. Two shapes:
- **sealed** `{"bytes": base64(canonical JSON), "signature": hex, "key": hex, "key_id": hex16}`, exactly these members;
  the object inside names its `format` and the signer's `key_id`. Formats: `kc-edge-bundle-v3`, `kc-edge-ceiling-v2`
  (sealed by the officer), `kc-edge-ended-v2`, `kc-edge-carried-v1`, `kc-edge-key-rollover-v1`,
  `kc-edge-escrow-ack-v1`, `kc-edge-escrow-status-v1`, `kc-edge-evidence-ack-v1`, `kc-edge-email-v1`, `kc-edge-time-v1`, `kc-policy-release-v1`.
- **multi-signed** `{"bytes": ..., "signatures": [{"key", "key_id", "signature"}]}`: signed by exactly the keys named
  (each once, no other); the object inside names its `format`. Format: `kc-edge-officer-v2`.

Canonical JSON: sorted keys, no spaces, UTF-8, integers 0 to 2^53-1 and strings only (no floats). Base64 is canonical
(no stray padding or trailing bits), signatures are 128 lower-case hex. Verify each signature over the decoded bytes,
parse, re-encode and compare with the bytes (a non-canonical body is refused even when signed), then check `format`
and `key_id`. The re-encoding check guards the parse, never the signature.

## 5. The bundle
`GET /api/v1/edge/bundle` returns a sealed `kc-edge-bundle-v3` (a few KB):

```
edge, serial, issued, horizons {class: hours}, revoked [visit lease ids],
leases [{lease_id, person, username, email, key_id, public_key, target, role, class, roles, from, until, ends?,
          max_session_hours}],
visit_leases [{lease_id, person, username, key_id, public_key, ssh_key, targets, role, from, until}],
ceiling (the officer's sealed kc-edge-ceiling-v2, exactly as sealed) | null,
policy {modules {edge, ceiling: {sha256}}, release (sealed manifest) | null, entrypoints},
governed_roles [{displayName, externalId?}] (optional, version 1.1),
records_head {revision, head, size?} (optional, version 1.4),
dropped [{lease_id | null, why [text]}] (optional, version 1.6)
```

The newest bundle is complete: anything the edge holds that is not in it has ended. Verification
(`keyclerk.edge.verify_bundle`, `edge_cli verify`) refuses: a wrong signer; another edge's bundle; a serial at or
below the floor; an issue time in the future or before the newest signed time; a clock before the newest signed time;
leases without a ceiling; a ceiling not signed by the pinned officer key or below the ceiling floor; with a pinned
release key, modules the manifest does not name; a module named by anything but a 64 lower-case hex sha256. The
agent fetches a module it does not hold by `GET /api/v1/edge/module/{sha256}` (`{name, sha256, wasm}`), checks the
bytes against the hash (`keyclerk.edge.verify_module`) and keeps it by hash: once per policy change, not every pull
(inlined, the two modules made every pull about 520 KB, 730 MB a day at a 60-second pull). A lease is live while `from <= now < until`, it is not revoked, it
passes the ceiling policy, and the bundle is younger than `min(horizon of its class, ceiling.max_offline_hours)`. A
visit lease lives in its own window, passes the ceiling policy too
(kind visit: its window within `ceiling.max_offline_hours`, and an edge assured by its ceiling and its own
attestation), and is not revoked. The ceiling policy judges a lease or visit lease by its `hours`: the time from its `from` to its `until` in whole hours rounded up, at least one (version 1.4; earlier versions rounded down, so a lease up to 59 minutes over `max_lease_hours` passed). A lost answer: `GET /api/v1/edge/bundle?serial=N` returns the same bundle.

`dropped` (version 1.6) says what the signer left out of this bundle and why: each entry names a lease, or `null`
for a reason that holds for the whole edge (a refused ceiling, an officer who is not independent of the core), with
one to four reasons of at most 200 characters; at most 100 entries. It informs, it never grants: an edge shows it
(why a person has no access here) and never derives a lease from it. A verifier refuses a bundle whose `dropped` is
present but malformed or null. Before 1.6 the reasons were only in the desk's view of the edge, taken at the edge's
last pull, so an edge could not say why it held no lease.

Waiting for the next bundle (version 1.2, decision 0026): `GET /api/v1/edge/bundle?after=<serial>&wait=<seconds>`, both in
the signed path. `after` is the serial of the newest bundle the edge accepted, `wait` whole seconds from 1, held to
at most 55. The desk answers when this edge's bundle says something other than the bundle with serial `after` said
(leases, visit leases, revocations, ceiling, policy, governed roles; never serial, issue time, format or key id), or
when the wait ends, and always with a newly issued bundle, so a timed-out wait renews the offline horizon as a pull
does. It answers at once when the content already differs, when it does not know `after`, or when it holds its cap
of open waits. An edge holds at most one open wait per node; a new one answers the oldest. `serial` with `wait`, and a
malformed `wait`, are refused. Without `wait`, a pull is as in version 1.1; an older desk answers at once, which is a
plain pull. After an immediate answer an edge waits its normal pull interval before waiting again.

Governed roles (version 1.1 (decision 0025)): `governed_roles`, when present, lists the edge roles KeyClerk governs on this edge as
SCIM 2.0 Group shapes (RFC 7643 section 4.2), `[{displayName, externalId?}]`, each role once: the roles the edge's
enrolled targets map to. It shares the bundle's signature and serial floor, so a replayed bundle cannot shrink it.
Absent means no catalogue: the edge uses its own list of governed roles and never reads the absence as "none
governed". Present and empty means none governed here. A holder of a governed role without a live lease or visit
lease for it is drift, which the edge reports and never removes. A verifier must refuse the bundle when
`governed_roles` is present but is not a list of objects with a non-empty string `displayName`, an optional string
`externalId` and no other member, or names a role twice; null is refused, never read as absent. An edge that does
not implement version 1.1 ignores the member.

Acting on it: a role assignment per live lease (`username`, `role`, `until`); sessions
approved only for a live lease or visit lease of that person and target (`keyclerk/edge/admit`), ended at
`max_session_hours` and at lease end; visit leases install `ssh_key` for `username` until `until`. A lease's `email` is null from version 1.3 (KeyClerk 0.26.0): an access gateway that matches a single sign-on
login by e-mail fetches the address when it sets the credential (section 7, `GET /edge/lease/{lease_id}/email`)
and keeps it nowhere. A lease's `person` is an opaque identifier, never parsed: on a desk that keeps the signed
change log it is KeyClerk's internal anchor (`kc:` and 32 hex characters), not the identity broker's id.
Signed integers are 0 to 2^53-1, and a lease of a class without a horizon is never live (an edge applies no lease it cannot bound).

Rolling leases (version 1.8, #53). An officer may sign a ceiling with `rolling: true` (an optional member,
as `unlock`; any other value is refused, and a verifier before 1.8 refuses the unknown member, so it fails closed).
Under it `max_lease_hours` bounds each window, not the whole grant: a membership longer than the ceiling reaches the
edge one window at a time instead of being dropped. The window is `keyclerk.edge.roll_window`: with `step` = half the
window in seconds and `tick` the latest multiple of `step` since the epoch at or before the cut time minus 300
seconds, `from` = max(membership start, tick) and `until` = min(`from` + window, membership end); a lease from a
membership carries the membership's end as `ends`. The window is the ceiling for a membership's lease and the smaller
of the class's horizon and the ceiling for a derived lease. Every cut between two ticks gives the same window, so a
waiting pull still waits. A later bundle may carry the same `lease_id` with a later window: that is a renewal, not a
new lease. An agent moves the bastion's grant to the new `until` and keeps open sessions (the adapter reports
`extends_grants`, section 7.2), records each window step (lease id, old and new `until`, bundle serial), and reports
the serial it applied. A verifier refuses a lease whose `until` is after its `ends` (it is left out, as one the
ceiling refuses), and a bundle whose `ends` does not read as a time. A window that ends without a renewal ends the
lease and its sessions, as any lease end does. An edge cut off from the desk keeps a lease until the earliest of its
window's end, its class's horizon from the bundle's issue and `max_offline_hours`: at least half the window less
five minutes after the last bundle it got. On a two-node edge, a node that becomes active pulls before it applies a
window end shorter than the one the bastion holds. A removal confirmation is kept per lease and window: a rolled
lease may end at a lapsed window, return after a pull and end again.

Bindings (version 1.9, decision 0041). A ceiling may carry `bindings` (an optional member, as `unlock` and `rolling`;
a verifier before 1.9 refuses it, so it fails closed): `{anchor: {username?, keys?}}`, each anchor one that `persons`
names. A bound `username` must equal the lease's `username`; a bound `keys` (1 to 4) must hold the fingerprint of the
lease's person key, `keyclerk.edge.person_key_fingerprint(public_key, ssh_key)`: the first 32 hex characters of the
SHA-256 of `kc-person-key-v1|` + the relay key + `|` + the SSH key's type and body (empty without one). A lease or
visit lease that breaks its person's binding is left out, as one the ceiling refuses (`refused_by_ceiling`). A person
without a binding is bound by nothing. Leases and visit leases carry `ssh_key` from version 1.9 so the fingerprint can
be computed; `edge_cli fingerprint` gives it, for the officer to compare with the person out of band before binding.

The active node (version 1.9). On an edge with two nodes the bundle may carry `active {node_key, since}`: the
enrolment key id of the node the desk records as active, and when it became so. A node whose own key id is not
`node_key` takes no new lease or visit lease (the reference verifier returns `standby: true` and none live); it still
applies revocations, ends and the ended notice, and assignments it already applied run to their own `until`. Without
`active` nothing is fenced. The desk names another node only when the recorded one is silent (no pull for 15
minutes) or ended, or on a verified break-glass promotion; otherwise it raises `activation_conflict` and keeps the
recorded node. Fencing stops an honest node only: a node that never pulls keeps its last bundle until its windows
end, bounded by `max_offline_hours`, so a node that leaves (for repair, or not trusted) is ended (section 11).

## 6. Policy in the edge
`edge.wasm` (entrypoints `keyclerk/edge/settings`, `admit`, `visit_window`, `attestation`) and `ceiling.wasm`
(`keyclerk/ceiling/decision`) are named in the bundle by hash and fetched by hash; evaluate them in process (wazero or similar). `settings` gives the
horizons, `visit_max_hours`, `local_window_hours` and `session_max_hours`. `admit` takes `now` (the trusted time: ends and horizons) and, from version 1.5,
`now_start` (the earlier reading: starts, section 1). Run `tests/conformance/edge.json` against the
modules you load; `edge_cli conformance` does it for the reference.

## 7. Calls an edge makes

| Call | Body | Answer |
|---|---|---|
| `POST /edge/report` | `{applied_serial, attestation {profile, ...}, drift [text]}`, and from version 1.4, each optional: `records_head` (the bundle's, echoed), `removals [{lease_id, system, at}]` and `bastion {product, version, capabilities [token], adapter? [token]}` (section 7.1) | `{ok}`; the profile is claimed until quotes are verified; a change raises an incident, as does a change of the declared bastion |
| `POST /edge/relay` | `{key_id, envelope, purpose: "lease:<id>"}` to a holder of that lease; envelope context equal to purpose | `{relay_id}` |
| `POST /edge/escrow` | `{system, item_id, envelopes [{key_id, envelope}] x2}` to designated custodians; context `escrow:<system>:<item>` | sealed escrow ack |
| `GET /edge/escrow/{item}` | | sealed status; forget the value only when `confirmed` |
| `GET /edge/lease/{lease_id}/email` | | sealed `kc-edge-email-v1` `{edge, lease_id, person, email, nonce, issued}` for a lease live on this edge (version 1.3); check the bundle key, this edge and lease, and that `nonce` is your request's own; use the address to set the credential and keep it nowhere; `email` null when the broker holds no verified address; 404 when the lease is not live here, 429 beyond six a minute per lease |
| `GET /edge/time` | | sealed `kc-edge-time-v1` `{edge, nonce, issued}` (version 1.5): the desk's time for this signed request; check the bundle key, this edge, that `nonce` is your request's own and that it arrived within 30 seconds on your boot clock; after a reboot your trusted time is anchored at `issued`, and only then is a bundle live again (section 1) |
| `POST /edge/incident` | `{kind, system, at, detail, log_sha256}`; kinds `break_glass_used`, `drift`, `evidence_floor`, `bind_without_session`, `lease_ended_early`, `other`. `lease_ended_early` (version 1.4) adds `lease_id` and needs `system` (the bastion) and `at` (a time with its zone, such as `2026-11-04T09:30:00Z`): the bastion took away the lease's assignment before the lease's `until`. Report only a lease of the last bundle; one the desk no longer lists, or an end at or after `until`, is refused | `{incident_id}` |
| `POST /edge/evidence` | `{entries [{seq, prev, sha256, size, session, at, lease_id?}]}`, a chain: `prev` is sha256 of the previous entry's canonical bytes; `lease_id` (version 1.4) names the lease the session ran under | sealed ack up to a sequence; a resend is no change |
| `GET /edge/evidence` | | sealed head |

A bastion adapter that knows settings of its bastion which take a lease's assignment away early (a sign-in that
drops roles the gateway did not grant, say) checks for them when it starts and reports each one it finds as `drift`.

### 7.1 Version 1.4 in the report
`records_head` is the bundle's member, echoed as the edge applied it: edges are weak witnesses of the records. The
desk raises an incident when an edge applied records newer than the desk holds, or a head its change log does not
hold; neither changes what it serves. In the bundle, `records_head` is `{revision, head, size?}`: a whole revision,
`head` as 64 lower-case hex (the change log's newest link hash with its `size`, or the signed records' sha256 on a
desk without the log). A verifier refuses a bundle whose `records_head` is present but malformed or null.

`removals` confirm that the bastion's assignment of a lease was removed (`lease_id`, the bastion as `system`, `at` a
time with its zone, at most 500 per report): the leaver proof. The desk keeps the first confirmation of each lease
in each window (version 1.8: the lease's `until` in the newest bundle) and refuses a time after its own clock.

`bastion` declares what the bastion behind the edge enforces by itself, so the desk knows what still holds while the
agent is down. `product` and `version` are text of at most 64 characters. `capabilities` are tokens of the bastion:

| Token | The bastion itself |
|---|---|
| `expires_grants` | removes a role at its expiry |
| `time_windows` | enforces a window's start and end |
| `ends_sessions_on_revoke` | ends live sessions when a role goes |
| `caps_session_hours` | ends a session at its maximum length |
| `records_sessions` | records sessions |
| `injects_credentials` | holds the target's credential; the person never sees it |
| `matches_subject` | matches a single sign-on login by the identity provider's subject, not by e-mail |
| `second_key` | asks for a second key or factor at session start, at the bastion (an identity provider's own factor is not declared) |

`adapter` lists what the edge's adapter does beyond the profile below: `reads_hardening` (it reads and restores the
bastion's hardening, and reports each weakness as `drift`); `names_person` (version 1.7: it names the person an
account is for in the bastion account's description, so an administrator at the bastion sees whose account it is);
`extends_grants` (version 1.8: it moves a grant's expiry to a renewed window's `until` without ending its sessions;
under a rolling ceiling the desk raises `rolling_without_extends` once while an edge does not report it). The desk keeps tokens it does not know apart and never
refuses them, so a newer agent works with an older desk. A report without `bastion` means unknown, never a bastion
without capabilities.

### 7.2 The adapter profile
Every bastion adapter does these through the bastion's own interface; they are not tokens. It manages accounts,
identities and SSH keys; grants and removes roles with an expiry; lists and removes credentials; lists live sessions
and closes one. It applies a lease, removes it at its end, and confirms the removal in `removals`. From version 1.4
it also reports a lease whose assignment the bastion ended early (`lease_ended_early`), and at start each risky
setting it knows of (one that takes an assignment away early, say) as `drift`. An agent that reports version 1.3 is
not expected to do the version 1.4 parts.

### 7.3 Version 1.5: how a node became active
A node of a high-availability edge (two nodes in its officer's statement) says in its report how it became the active
one: `activation {by, at, statement?}`, `by` one of `witness` (a majority with the core's witness), `local_witness` (a
majority with the site's own witness device) or `break_glass`, `at` a time with its zone. A break-glass promotion
carries the site key's `promotion` statement (section 15) whole, for this edge and this node, and only it carries one;
the desk verifies it against the edge's site key and refuses an activation it cannot verify. The desk keeps which node
is active, and raises an incident when the active node changes and for every break-glass promotion. A node never
becomes active on its own timer: the election is the edge implementation's, with a third vote. From version 1.9 a
node's report may say `standby: true` when its bundle names another node active (section 5).

## 8. Envelopes to people
`kc-relay-v1`: `{format, epk, nonce, ct, context}`: X25519 with a fresh key, HKDF-SHA256 (salt `epk || recipient`,
info `kc-relay-v1|` + context), AES-256-GCM with the context as associated data. The recipient key is the lease's
`public_key`. People take it in the desk after a fresh sign-in and open it in the browser with the key their passkey
derives; nothing is deleted until they confirm. `edge_cli encrypt` makes one.

## 9. Carried visit leases
A person with a visit lease takes a carried lease from the desk after a fresh sign-in (`POST /api/v1/me/visit-leases/{id}/carried`,
the hardware key page): a sealed `kc-edge-carried-v1` with `edge, lease_id, person, username, ssh_key, targets, role,
from, until, carried_serial, nonce`, at most `carried_max_hours` (edge.rego, 24) inside the visit lease's window. The
edge accepts it at its local port when `verify_carried` passes (its own edge, inside the window, `carried_serial` above
the floor it keeps per person) and the person proves the SSH key (a signature over a challenge: the agent's side).

## 10. Phoned unlock (kc-unlock-v2)
Each node of an edge has a P-256 `unlock_key`, inside its TPM where it has one (TPMs have no
Curve25519), named in the statement the officer and the edge sign; the root names `unlock_approvers`. The node pins
the desk's `unlock_key` from `GET /edge-key` (`unlock_format: kc-unlock-v2`). Keys travel as the uncompressed SEC1
point (65 bytes, `04 x y`), base64url without padding. Both sides compute

```
z      = ECDH-P256(own private, other public)      (on a TPM: TPM2_ECDH_ZGen; z is the x coordinate)
secret = HKDF-SHA256(z, salt none, info "kc-unlock-v2|" edge "|" node "|" desk_unlock_key "|" node_unlock_key)
code   = base32(HMAC-SHA256(secret, "kc-unlock-v2|edge|node|person|fingerprint|target|nonce|minutes"))[:10]
```

where `node` is the key id of the node's enrolment key; no field holds a `|` or a line break. Nothing secret crosses
the network. The node shows person, target, the hardware key's fingerprint, a nonce and its node id; an approver who
is not that person enters them on the Edges page (`POST /edges/{id}/unlock`, limits in edge.rego: at most
`unlock_max_minutes`, `unlock_per_hour` per edge) and reads the code over a call-back. The node recomputes it
(`edge_cli unlock-code`). Every unlock is a logged change and a `phoned_unlock` incident. kc-unlock-v1 (X25519) is
gone: no edge was deployed with it.

## 11. The lifecycle
- **Rotation**: `rotate_edge` (the root or the officer proposes, the security officer's key completes) sets a new
  enrolment key, unlock key or officer, the (new) officer and the edge cosigning a statement with purpose `rotation`
  that states the node whole; the old enrolment key stops at once.
- **Ended**: an ended edge's signed requests are answered `410` with a sealed `kc-edge-ended-v2`
  `{edge, ended, reason, enrolment_keys [key ids]}`: revocation, not an outage. The agent acts on it only when
  `verify_ended` passes: the pinned bundle key, its own edge id, and its own enrolment key's id in `enrolment_keys`,
  so a captured notice never ends a later enrolment.
- **One node ended (version 1.9)**: `end_edge_node` (proposed by the edge's officer or the root, completed with the
  security officer's key) ends one node of a two-node edge. That node's signed requests are answered `410` with a
  `kc-edge-ended-v2` naming only its key; it stops and wipes as an ended edge does. The other node, the ceiling and
  the leases stay. A node ended this way returns only by a new enrolment; a key rotated out is refused, not ended.
- **Silence**: no pull for `pull_max_hours` (edge.rego, 24) raises `edge_silent` once.
- **Incidents**: up to 60 an hour from an edge; the officer or the security officer closes them.
- **Bundle key rollover**: `GET /edge-key` carries `rollover` when the key changed: a sealed `kc-edge-key-rollover-v1`
  signed by the old key naming the new; `keyclerk.edge.accept_rollover` checks it against the pin.

## 12. TPM attestation (decision 0016)
An assured edge proves three things; until it has, it gets what a basic edge gets (no visit leases, no offline grants).
- **Enrolment.** The `enrol_edge` change carries `tpm`: `ek_public` (the EK's SubjectPublicKeyInfo, base64 DER, RSA
  2048), `ek_sha256` (the fingerprint the officer reads on site), `ek_cert` (base64 DER, where the TPM has one),
  `ak_public` (the AK's TPM2B_PUBLIC, base64: a restricted signing key fixed to its TPM) and `pcr_baseline`
  (`{"7": hex}`). The officer and the edge sign the enrolment statement with the commitment in it:
  `tpm: {ek_sha256, ak_name, pcr_baseline}` (`edge_cli statement --tpm`).
- **Activation.** `GET /edge/attest/challenge` checks the EK (the officer's pin, and where there is a certificate its
  chain to the deployment's `edges.ek_roots`) and answers `{credential, id_object, encrypted_secret, expires_at}`:
  TPM2_MakeCredential to the EK for the AK's name. `credential` is framed as `tpm2_activatecredential -i` reads it.
  The edge recovers the secret with TPM2_ActivateCredential and sends `POST /edge/attest/activate {secret: base64}`
  within 10 minutes. A wrong answer burns the challenge and raises `attestation_failed`.
- **Every pull.** `GET /edge/bundle` carries `KeyClerk-Quote: base64(message).base64(signature).base64(values)`, as
  `tpm2_quote -m -s -o -F values` writes them, over the SHA-256 PCR bank, with the qualifying data
  `sha256("kc-edge-quote-v1|<edge>|<seconds>|<nonce>")` from the same request's `KeyClerk-Edge` header
  (`edge_cli quote-nonce`). The policy (`edge.rego` `attestation`, `attest_pcrs`, default PCR 7) compares the quoted
  PCRs with the baseline the officer signed. A changed PCR, a stale quote or no quote: the bundle is a basic edge's,
  and `attestation_failed` is raised once per new reason.

## 13. Conformance
`tests/conformance/edge.json` (`edge_cli conformance`): the policy cases, the bundle verifier, and the families of
`keyclerk/edge_conformance.py`: `statements` (multi-signed), `ceilings` (sealed), `ended`, `unlock` (both sides reach
one code, or both refuse), `module_bytes`, from version 1.5 `trusted_time` (section 1), and from version 1.8
`rolling_window` (section 5, rolling leases). Keys in it are fixed seeds; never use them for anything else.

## 14. Not here yet
The bundle key and the desk's unlock key move into the checking signer (decision 0015), which then checks every lease
against the records; a lease's username and e-mail need a source the signer can check first (found in a review, 2026-10-24).
Two nodes per edge (the HA profile) are in the statement format; the desk enrols one node until the HA profile lands.
## 15. Relays and the site key (version 1.5)
A relay between the desk and the edges of a site tightens, never grants (KeyClerk decision 0027).
- **The certificate.** The edges' officer signs `kc-edge-relay-v1` with their hardware key (the multi-signed envelope
  of `kc-edge-officer-v2`, signed by exactly that key): `{officer_key, relay_key, edges [ids], operations [op], serial,
  issued, expires}`, at most 31 days from issued to expires, the edges a list, never a pattern.
- **A tightening.** The relay seals `kc-edge-tighten-v1` with its key: `{cert_sha256, edge, parent_serial, counter,
  signed_at, ops [{op, ...}]}`. Operations: `revoke_lease {lease_id}`, `end_lease {lease_id, until}`, `cut_sessions
  {lease_id | "*"}`, `suspend_edge {}`, `rollback_release {serial}`, `hold_release {}`.
- **What the edge checks.** The chain from its pinned officer key through the certificate to the tightening:
  - the certificate names this edge and each operation;
  - it has not expired in the edge's trusted time (section 1), and never later than its newest signed time;
  - the tightening names the certificate by the sha256 of its bytes, and names this edge;
  - its parent serial is the serial of the bundle the edge applied, so a newer parent bundle supersedes it;
  - its counter is above the last one applied from that relay key;
  - every operation narrows the edge's current state: a lease it holds, an end before the lease's own, a release
    below the current one and no lower than its floor.

  Anything else is refused whole.
- **What no relay can do.** No operation adds a lease, widens a window, lifts a suspension or ends an edge. A parent
  bundle lifts a suspension; only the officer's ended notice ends an edge.
- **The site key.** One physical key per site, pinned in each of its edges' enrolment, signs a statement with the node
  it names, both keys over the same bytes. `purpose` is `provisional` (a replacement that runs on a dead edge's cached
  bundle until the officer confirms or ends it), signed as `kc-edge-site-v1`: `{purpose, edge, site_key, node_key, at,
  reason}`; or `promotion` (a node made active by hand, section 7.3), signed as `kc-edge-site-v2` (version 1.6), which
  adds `not_after`: after `at` and at most 24 hours later. The purpose and the format are inside the signed bytes, so a
  statement made for one never serves as the other.
- **A promotion promotes once (version 1.6).** An edge does not act on a promotion after its `not_after`, and the desk
  refuses one then, and refuses a new activation whose statement's `at` is not after the node's last recorded
  activation: a spare that is promoted, repaired back and promoted again needs a fresh statement each time. A
  `kc-edge-site-v1` promotion (version 1.5) is refused from 1.6: it has no expiry, so a copy found later could promote
  the node again.

