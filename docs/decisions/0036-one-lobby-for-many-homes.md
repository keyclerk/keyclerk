# 0036. One lobby for many homes: a shared public entry for onboarding, without a shared trust domain

- Status: draft, answered (2026-11-28; the maintainer's decision round and the connectivity adversarial review the same day),
  from the maintainer's question the same day: an organisation may run several KeyClerk
  instances, but not want several public onboarding sites; can several instances share one? Reviewed adversarially in this record
  (section "Against") and compared with prior art in identity governance, physical identity and access management,
  visitor management and federation (section "Prior art", searched 2026-11-28; vendor pages are claims, not tests).
- Builds on 0032 (homes, pairwise identifiers per home, N1), 0035 (the requester's journey, points 13 to 18, the
  invitation package 15b), 0013 (topologies), 0014 and 0026 (edges pull signed bundles, the long poll), 0027 (relays).

## Context
1. **Why one organisation runs several homes.** A home is one KeyClerk deployment with its own records key, its own
   broker and its own people (0032). Organisations split homes along trust lines: separate legal entities, a unit with
   a higher classification, a region with its own data-protection authority, a subsidiary that will be sold. Each such
   line is a reason the homes must not share records, keys or a person index.
2. **Why they want one public entry.** One address, one QR code on a poster, one place to say what access exists, one
   mail-possession check, one status page by reference number, one invitation package that can cover several homes.
   Several public sites mean several things to harden, brand, translate and keep in sync, and requesters who do not
   know which site is theirs.

## Names
- **Home:** one KeyClerk deployment (0032's term), with its desk, signer and broker.
- **Lobby:** the one public, unauthenticated entry that several homes share. People wait in the lobby until a home
  admits them; nothing in the lobby grants access.
- **Entry:** one access kind offered in the lobby (what it gives, who decides, how long it takes, the privacy notice),
  declared and signed by the home that owns it.
- **Sealed request:** what the lobby holds for a home: the request encrypted to that home's key, plus the routing
  fields the lobby needs.
Rejected: portal (suggests sign-in, and the lobby never hosts one), gateway (the bastions and Warpgate), front door
(suggests authentication), reception (too close to the desk), intake (accurate, the runner-up).

## Decision
3. **The lobby is a separate, small component, not one home serving the others.** It holds no records key, no
   person index and no broker; a home that served the others would make every home depend on it and concentrate their
   requests in one trust domain.
4. **Homes pull; the lobby never pushes.** Each home fetches its sealed requests from the lobby over an outbound
   connection, as edges fetch bundles (0026). No home accepts an inbound connection from the internet-facing lobby.
5. **The lobby's content is declared by the homes.** Each home signs its entries (access kinds, texts per language,
   the routing rule that sends a requester to it) and the lobby shows only signed entries; nothing in the lobby is
   configured by hand. A home that withdraws an entry removes it.
6. **What the lobby keeps, and for how long.** The requester's mail address in clear only for the possession check
   (0035 point 14); after it, the request is sealed to the home's key and the clear address is dropped. The lobby keeps
   the sealed request until the home fetched and acknowledged it, then a routing stub (reference number, home, state
   published by the home) until the request's deadline (N22). No cross-home index: two requests from one address to two
   homes are two unrelated stubs (N1).
7. **The status page shows what the home published:** each home signs a minimal status per reference (state, what
   blocks, next deadline, who acts next; 0035 point 17) and the lobby displays it; the lobby computes nothing.
8. **Activation happens at the home's broker, never in the lobby.** The invitation's link leads to the home's own
   activation page (0035 points 15, 15a); brokers may sit under the organisation's one domain by host or path, so the
   requester sees one name, but the lobby never renders a login form.
9. **A forged or replayed request gains nothing.** A request from the lobby is evidence at the lowest level (an
   address was possessed); it enters the home's waiting states and needs the checker and the sponsor like any other.
   The lobby signs what it attests (the possession check, the time), so a home can tell a lobby request from anything
   else; requests replayed after their deadline are refused (N22).
10. **The routing rule is the home's, not the requester's, where it matters:** an entry may route by the requester's
    organisation, by an invitation package (15b) or by a code the sponsor handed out; a requester never chooses a home
    whose existence they should not learn.
11. **Losing the lobby stops onboarding, never access.** Access lives in the homes; a lobby outage or compromise delays
    or drops requests and can show false status, nothing more. Rate limits per address and per network, and a cap on
    possession mails per address and day, keep it from being used to flood mailboxes.
12. **One home, one lobby is the degenerate case:** a home that needs no sharing runs the lobby beside its desk; the
    protocol is the same, so adding a second home later changes no requester-facing address.

## Prior art (2026-11-28)
| Where | What it does | What it teaches here |
|---|---|---|
| GSA USAccess (US federal PIV credentials) | One network of shared enrolment stations serves over 100 agencies; an applicant enrols at any shared station, but the agency's sponsor decides and the credential goes to the address the sponsor named; sponsor and adjudicator must be two different role holders, or the record stays incomplete. ([GSA](https://www.gsa.gov/federal-credentialing-services/about-usaccess), [USDA FAQ](https://webarchive.library.unt.edu/web/20130215153215/http://hspd12.usda.gov/docs/FAQ_LincPass_SponsorV2.pdf)) | The closest physical precedent of one lobby for many homes: shared intake, every decision stays with the home. It supports point 9 (what the lobby collects is evidence, never a decision) and N10, N11 (two distinct roles). |
| Multi-tenant visitor management (Envoy Connect) | One building front desk for many tenants; a tenant's invitations update the building's master invite log, and the property manager compares analytics across tenants. ([Envoy](https://envoy.com/blog/introducing-envoy-connect/), [Business Wire](https://businesswire.com/news/home/20220921005420/en/Envoy-Launches-New-Workplace-System-to-Unify-Tenants-in-Commercial-Buildings)) | The anti-pattern for A2 and A5: the shared front desk becomes the place where every tenant's visitors are visible. Point 6a below: the lobby keeps no master log and computes no cross-home analytics. |
| Multi-site visitor and PIAM platforms (HID Visitor Manager and SAFE, SALTO, Sign In App) | One central platform with per-site settings and portal users scoped to a site; one onboarding standard across locations, for example after a merger. ([HID PIAM](https://www.hidglobal.com/solutions/physical-identity-access-management), [SALTO](https://saltosystems.com/en/solutions/salto-idm/salto-idm-products/salto-idm-software/), [Sign In App](https://signinapp.com/features/multiple-sites)) | The market default is one system with isolation inside it, so one trust domain. That is what the homes refuse (point 1); the buyer's expectation of one entry is real and is what the lobby answers. |
| Per-site guest self-registration (Cisco ISE community thread) | Self-registration should reach only that site's sponsors; the answer given is a portal per site with a sponsor list, and a shared mailbox cannot limit who sees what. ([Cisco community](https://community.cisco.com/t5/network-access-control/questions-from-a-customer-of-mine-about-multiple-guest-locations/td-p/3461463)) | The routing problem in point 10, met in practice; per-site portals are what people build when a shared entry cannot route. |
| Contractor portals in PIAM (RightCrowd, Vector Flow, AlertEnterprise Guardian) | The contracting company's administrator receives an invitation, uploads worker lists and bulk requests and manages its own workers; badge requests go through approval and then provision the physical access systems. ([RightCrowd](https://www.rightcrowd.com/solutions/contractor-access/), [Vector Flow](https://www.securityinformed.com/news/vector-flow-debuts-contingent-worker-piam-co-951-ga-co-1619093045-ga.1679909914.html), [SAP listing](https://www.sap.com/netherlands/products/spend-management/partners/alertenterprise-inc-guardian-external-workforce.html)) | The partner coordinator (0035 D) and invitation packages (0035 15b) have physical precedents; in them the contractor administrator often administers directly, which 0035 11a refuses for the broker. |
| Entra entitlement management, connected organizations | One request portal (My Access); access packages scoped to specific connected organizations; external sponsors approve; access ends after 180 days unless extended; the requester signs in before requesting. ([Microsoft Learn](https://learn.microsoft.com/en-us/entra/id-governance/entitlement-management-organization), [external users](https://learn.microsoft.com/en-au/entra/id-governance/entitlement-management-external-users)) | A connected organization is 0035's organisation lifecycle (D2) in one tenant. The difference: there the requester needs an account first; the lobby checks mail possession and creates nothing. |
| IGA for external identities (Saviynt, SailPoint) | A sponsor invites through a request form, which starts identity proofing and a verification mail; partner portals with delegated administration. ([Saviynt](https://saviynt.com/blog/external-identity-management-user-classification-saviynt-identity-proofing-identity-verification), [SailPoint](https://www.sailpoint.com/products/use-case/identity-first-partner-access)) | Same journey as 0035 E inside one governance system; no shared entry across separate deployments. |
| Federation discovery (SAML discovery service, WAYF, SeamlessAccess) | A discovery service lets a person pick their home organisation and sends them to its identity provider; the SAML 2.0 discovery protocol returns control to the service instead of forwarding the request, for privacy; alternatives are a fixed per-provider link (WAYFless) and a discovery page embedded in the service. ([SWITCH](https://help.switch.ch/aai/guides/discovery/), [DFN](https://doku.tid.dfn.de/en:discovery), [SeamlessAccess](https://seamlessaccess.org/stakeholders/for-federations)) | The lobby's routing is a discovery step, and federations already have its three shapes: a link per home (A1's static page), a shared discovery service (the lobby), an embedded one (a home's own lobby, point 12). Their privacy lesson fits point 6: hand back the routing, keep nothing. A community-run shared discovery service is also the governance precedent for A7. |
| Outbound-only relays (GlobalSCAPE DMZ Gateway, Enterprise Integration Patterns "Relay", Infisical gateways) | The internal server opens the connection to the component in the DMZ and nothing connects inward; one style stores nothing and joins live sessions, the other stores messages until the partner asks. ([GlobalSCAPE](https://www.globalscape.com/dmz-gateway), [EIP Relay](https://enterpriseintegrationpatterns.com/patterns/conversation/Relay.html), [Infisical](https://infisical.com/docs/documentation/platform/gateways/network-architecture.md)) | Point 4's direction is the established one. The choice between the two styles is stated in point 4a below. |

What the prior art changed:
- **6a. No master log, no cross-home analytics in the lobby** (the Envoy Connect pattern, refused): counts per home, if
  anyone needs them, are published by each home, never computed by the lobby.
- **4a. Store and forward, not live relay:** a live relay that stores nothing would need the home to be online for
  every request; the lobby holds sealed requests until the home fetches them, so a home can be offline or behind a
  slow link (and its sealed requests are all the lobby keeps). The cost is ciphertext at rest in the lobby, bounded by
  the request deadline (N22).
- **10a. Three shapes of routing, as in federations:** a link per home (no lobby), the shared lobby's own routing, and a
  home's own lobby; the requester-facing address can stay the same across all three.
- **13. A lobby run as a shared service across organisations** (the USAccess shape) is possible with the same rules,
  but only after the homes' operators accept point 6 and A2's residual in writing; it is not the default.

## Against (adversarial review, 2026-11-28)
| # | Attack on the design | Answer |
|---|---|---|
| A1 | **"You do not need a lobby at all."** If the only goal is one address, a static page with one link per home costs nothing and adds no component. | Agreed for that goal alone: the static page is the recommended first step. The lobby earns its place only for what a static page cannot do: one possession check, one status page, routing the requester should not choose (point 10), packages across homes. The record keeps both and says when to move. |
| A2 | **The lobby is a correlation point:** it sees who asks which home, for example a researcher applying to a classified unit. | It sees an address and a home during the possession check, then drops the address (point 6) and keeps no cross-home index. The residual is stated: an operator of the lobby who logs traffic can still correlate in real time. A home whose existence is itself sensitive stays out of the shared lobby and runs its own (point 12). |
| A3 | **"One public site" is partly an illusion:** every home's broker is public too, because people sign in to it. | True; the lobby reduces the pre-account surface (requests, possession, status), not the sign-in surface. One domain by host or path gives one name; the count of internet-facing systems is the lobby plus the brokers, and the record says so. |
| A4 | **A compromised lobby phishes:** it shows a false status or a link to a fake activation page. | Status and entries are signed by the homes and the page shows which home signed; activation links point only to brokers named in the home's signed entry. A requester's browser cannot check signatures, so the residual is real: the lobby is hardened like a public login page, and the activation page itself (at the broker) is the place where the requester types anything secret. |
| A5 | **The lobby becomes the new monolith:** feature by feature it grows a person index, a queue view, a coordinator portal. | Out by rule: coordinators and sponsors work in a home's desk (they hold leases); the lobby serves only unauthenticated people and holds only sealed requests and stubs. A feature that needs to read a request belongs in a home. |
| A6 | **Homes disagree:** two homes declare the same entry, or contradictory routing rules. | The lobby refuses an entry whose routing overlaps another home's, and shows the conflict to both homes' administrators; nothing is guessed. |
| A7 | **Which organisation runs the lobby?** If a parent organisation runs it for subsidiaries that will be sold, the sold one loses its entry. | The lobby is configuration-light (point 5): a home that leaves withdraws its entries and points its own lobby at the same domain path, or a new one; requests in flight finish at their deadlines. |
| A8 | **A requester needs two homes.** | Two requests, two stubs, two subjects (N1); the lobby may offer both entries on one page but never joins them. |

## The seam register (2026-11-28)
Every component and seam of the lobby and the homes is in `docs/specs/lobby-homes.yaml`: who starts each seam, how it
is authenticated, what crosses it, whether that is personal data, how it fails, how its sender knows it arrived, the
records that govern it, its phase and its status (decided, draft, gap, or must not exist). `tools/check_lobby_seams.py`
infers issues from the register alone; `tools/render_lobby_a3.py` draws three A3 sheets from it
(`docs/specs/lobby-homes-a3-{1,2,3}.svg`: the journey in six phase panels, the lifecycle with the findings, the full
map). The first run found 18 findings; the ones that need a decision are questions Q5 to Q11 below.

## The maintainer's answers (decision round, 2026-11-28)
- Q1 Names: lobby, home (a KeyClerk deployment), entry (one access kind), sealed request.
- Q2 The lobby service from the start, first in its one-home form beside a home (point 12); no static stage. The
  requester's needs (0035 points 14 to 17) need the service even with one home.
- Q3 A Go service in this repository, `cmd/keyclerk-lobby`: one static binary on Go's standard library only. The
  custodian's canonical-JSON code moves into a Go package both use; conformance vectors generated by the Python
  reference (`keyclerk/lobby`) cover seal, unseal and kc-relay-v1, adversarial cases included, and both sides replay
  them. The home side (pull, acknowledge, open) stays Python in the engine. Weighed against: a Python package (CPython,
  OpenSSL and a web stack on the internet-facing box), its own repository, Rust, an engine profile, a serverless
  function, a static page only.
- Q4 Deferred: a lobby shared across organisations waits until a buyer asks (point 13).
- Q5 An early end of a partner agreement is recorded by the sponsor as a signed change of the organisation in the home;
  the agreement's end date stays the fallback bound (0035 N27, D2).
- Q6 Every lobby has a fixed data-protection entry: the possession check identifies the address, and the request is
  sealed to the home's controller with the same deadlines and audit trail as any request (gap G2).
- Q7 A home's encryption key travels in its signed entries; rotating it is republishing them; the home keeps the old
  private key until every request sealed to it is fetched or past its deadline (gap G3).
- Q8 Outside organisations act only through web pages: no keys, no signing, the fewest steps. Homes keep independent
  records of an organisation; all signing is the deploying organisation's (the sponsor's). With it: a partner report
  entry in the lobby, one web form naming the homes it concerns, sealed separately to each home without any link kept;
  each home's sponsor confirms it.
- Q9 One organisation domain, a subdomain per sending component (lobby., id.), each with its own DKIM key and DMARC
  alignment (restates 0035 point 19).
- Q10 A coordinator signs in at the home's broker and reaches a small coordinator view behind it; the desk stays
  internal; the wallet verifier is a declared public endpoint (0034).
- Q11 A downstream target's declared capability states what it keeps after deprovision and for how long (go-live
  refuses it empty); mandate documents are uploaded through the web into the home's erasable side table with their own
  retention class.

## Zones and connectivity (adversarial review and decisions, 2026-11-28)
14. **Any enterprise network.** The lobby and the homes work behind any load balancer, WAF, reverse proxy or CDN, with
    TLS terminated anywhere, through explicit and TLS-intercepting egress proxies, on IPv4, IPv6 or both, with split
    DNS and egress allowlists, on Kubernetes or VMs: capable by configuration, secure by default. The operator's own estate is one
    deployment, never the model.
15. **Zones.** The lobby runs in a DMZ; desk, signer, custodian and reconciler run internal. The only connection between
    them starts inside the home: its signed fetch and publish to the lobby. The internet-facing parts of a home (the
    broker's sign-in and activation, the coordinator view, the wallet verifier) stay internal behind exactly one
    declared proxy path, generated as an ingress manifest from the seam register; the checker fails on any other seam
    from outside into a home. The broker exposes only its realm and resource paths, never admin, metrics or health.
16. **Hosts.** The lobby has its own host, never a path or parent of a broker's: subdomains of one organisation domain
    (lobby., id.). The lobby refuses to start on a declared broker host. Strict content policy, no third-party assets.
17. **Authenticity above TLS.** The home pins the lobby's signing key and the lobby pins the homes' keys; nothing is
    derived from host names, and TLS is ordinary (system roots plus a configured bundle; a key pin is optional and off
    by default), so TLS interception does not break it. Fetch and acknowledgement are signed over method, path, body
    digest, time, nonce and the lobby's identity; an acknowledgement names the digests of what was received; sequence
    numbers per home show gaps and rollbacks. Ciphertext is destroyed 24 hours after its acknowledgement (ack_grace).
18. **Pull, not hold.** The home polls every 30 seconds with jitter over plain HTTP/1.1; a held long poll is an option
    (at most 25 s), never the default, since proxies cut idle connections. Standard proxy variables are honoured.
19. **Client addresses.** One configured source: the peer (default), X-Forwarded-For, Forwarded or PROXY protocol v2,
    each only from configured proxies (none by default), taking the rightmost untrusted hop. Limits count per IPv6 /64
    and IPv4 address, plus per recipient domain and a global mail budget with a circuit breaker; an invisible
    proof-of-work is an option, off by default; no third-party CAPTCHA.
20. **Possession.** A code typed into the same browser session (eight digits, five tries, short lifetime), or a link that
    only opens a page whose button (a POST) completes the step, so mail scanners consume nothing. Links are built from
    the configured public address, never the Host header.
21. **Mail out.** The lobby submits to one smarthost (the organisation's outbound relay or a provider's SMTP endpoint)
    on 587 with STARTTLS and a login scoped to the lobby's subdomain and a rate; the relay signs DKIM. Never direct to
    recipients; no inbound mail on the lobby.
22. **Egress and operations.** The lobby's egress is exactly DNS, NTP and the smarthost; certificates come from files
    with reload, no ACME by default; a command prints the firewall rules it needs. Metrics on a local listener without
    per-home labels; each home receives its own counts over its pull channel. Signed answers carry the lobby's time; the
    home alerts above two minutes of skew and refuses above five; deadlines are the home's to count.
23. **Privacy at the edges.** Addresses and references travel only in request bodies, never in URLs; dynamic pages are
    no-store; errors are uniform, so no home learns another exists. Deployer guide: no body logging on lobby paths in
    WAFs and proxies; the smarthost's log retention stated in the privacy notice.
24. **Storage and availability.** An atomic file store (temp, fsync, rename) on a persistent volume; the lobby refuses
    ephemeral storage unless told it is accepted; homes deduplicate by request id after a restore. Phase one is one
    active instance; active-passive on a shared volume is the next step; never active-active.
25. **Sealing.** In the lobby for now; sealing in the browser (native WebCrypto where the phone has X25519, a small
    JavaScript fallback otherwise) is an option for deployments whose WAF logs request bodies. It protects against
    passive logging only: whoever can change the page can change the sealing.
26. **Floods.** A home caps the requests it accepts per entry per day (a setting) and, above it, stops pulling that
    entry and alerts its operators: a compromised lobby holds its own attestation key and could mint requests.
27. **The coordinator view** is a second, minimal desk listener serving only that view, behind the broker's sign-in and
    the declared proxy path, off until a deployment turns it on.

Adversarial review behind points 14 to 27 (findings N1 to N16, a separate agent's review the same day, from the records and
public documentation; vendor pages read through search summaries, RFCs cited from memory): same origin with the broker
(N1, high), forged or replayed acknowledgements (N2, high), client addresses behind proxies (N3, high), pinning under
TLS interception (N4, high), held polls through proxies (N5), a public surface larger than declared (N6, high), mail
from a DMZ (N7), links from the Host header and scanners (N8), undefined egress (N9), addresses in proxy logs and cached
status (N10), silent loss on ephemeral storage (N11, high), split state across replicas (N12), bots without a CAPTCHA
(N13), one home revealing another (N14), clock drift (N15), Go's HTTP defaults (N16). Prior art: Keycloak's reverse
proxy guide (no proxy headers unless enabled; admin paths off the proxy), Entra's private network connector (outbound
only, but no TLS inspection: the reason for point 17), Cloudflare Tunnel and Azure Relay (outbound connectors; held
connections are what proxies break), Microsoft's Safe Links threads (scanners open links first), M3AAWG's sending-domains
practice (a subdomain per purpose), RFC 7239 and PROXY protocol v2 (forwarding is forgeable; trust configured hops
only), RFC 9111 (no-store) and RFC 9421 (a standard shape for signed requests).

## The protocol (second adversarial review and answers, 2026-11-28)
A second adversarial review read the answered record and the Python sketch the same day. Its must-fix list and the
maintainer's answers give the protocol rules below; they amend points 5, 20 and 26.

28. **A manifest per home.** A home signs one `kc-lobby-manifest-v1`: every entry it offers, its encryption key and key
    id, a serial that only rises (the lobby keeps the highest it accepted and refuses any other), the lobby key id it is
    for, and a time. A withdrawn entry is an entry missing from a newer manifest. An entry has a public part (titles,
    texts, privacy notice, its broker hosts, the wait) and a routing part the lobby never serves: organisation names and
    package codes stay inside the lobby, codes only as keyed hashes. Every refusal of a routing value is the same
    sentence ("if you are eligible, a mail follows"). Entry ids are namespaced by the home's key id.
29. **Routing conflicts.** A manifest whose routing overlaps another home's gets a refusal that names no one; the
    lobby's operator settles it. That operator is a declared role that sees which homes the lobby serves (replaces A6).
30. **Every signed object says for whom and when.** Home-signed objects (manifest, status, fetch, acknowledgement) name
    the lobby key id and carry a time and a serial: one per home for the manifest, one per reference for a status. The
    lobby signs every answer (`kc-lobby-answer-v1`) over the request's nonce, the lobby's time, the sequence range it
    serves, the manifest serial and digest it applies, and the envelope digests; the home alerts when the manifest the
    lobby applies is not its newest (a restored lobby sealing to a retired key shows at once).
31. **The attestation** inside each sealed request signs the reference, home, entry, manifest serial, encryption key id,
    address, the digest of the fields, the time of the check and a sequence number. The home checks every one and the
    exact envelope context. A request's deadline is the check's time plus the wait the signed entry states, never the
    lobby's own setting.
32. **Acknowledgement with outcome.** An acknowledgement names each envelope's digest and its outcome (opened, or
    failed); a failed one gets a signed status asking the requester to ask again. Fetches page through a sequence
    cursor with a size cap.
33. **Encodings.** Closed key sets per format (a Go struct ignores unknown keys; ours refuse them); the inner plaintext
    is canonical JSON, parsed as signed bytes are; addresses are ASCII with a lower-case A-label domain, matched in
    full; contexts are visible ASCII counted in bytes; base64url is unpadded and canonical; refusals carry codes, the
    text is for people. `go/kccanon` and its vectors hold Go to Python's answers and Go is never the laxer side.
34. **Keys.** An X25519 key that is non-canonical or of low order is refused (both sides would derive different keys or
    none); a home round-trips a test envelope before it publishes a key; homes rotate their key about every 30 days
    through the manifest and destroy the old private key once every request sealed to it is past its deadline. The
    lobby's own signing key has a signed rollover with two pins during the overlap, and a compromise means a re-pin out
    of band.
35. **Budgets and floods (amends 26).** Mail budgets and caps are per home and per entry, never global. Above its daily
    cap a home keeps pulling, queues by age and alerts; it never stops pulling. The lobby's store has a quota per home.
36. **Possession (amends 20).** Version 1 ships the typed code and the link. A check is keyed by the browser session, not
    by entry and address, so nobody can overwrite another's pending code. The link carries a single-purpose token; the
    pending request is encrypted under a key derived from it, so the lobby holds no clear address while it waits; the
    link opens a page that shows the request and a button (POST) completes it, in the same session, else it falls back
    to the code. Sizes are validated before a code is consumed.
37. **Storage.** The sealed store is never in a backup: destroyed ciphertext stays destroyed and sequences never roll
    back. A home that sees a sequence go backwards alerts and ignores duplicates by request id.
38. **Time.** The lobby ratchets its time against the home-signed times it receives, so a spoofed time source in the DMZ
    cannot expire entries or widen replay windows; a fetch nonce cache survives a restart, or the lobby refuses fetches
    for one skew window after it starts.
39. **What reaches others.** Code mails have a neutral subject and an envelope sender at an organisation mailbox (bounces
    go there); the privacy notice states the smarthost's log retention. Clear network addresses are pruned on a timer;
    a pending code is stored as an HMAC under the memory-only key of the day. Status text is plain text with length and
    direction limits, and links only to the entry's declared broker hosts. Ed25519 edge cases are in the vectors and a
    low-order pinned key is refused.
40. **Gaps closed.** A home registers with a lobby through its own lobby key (never its records key), installed by the
    lobby's operator from the home's signed registration, delivered out of band (amends 5: nothing else is configured
    by hand). A status carries `keep_until`, set by the home and bounded by the entry, so it can outlive the wait. A
    data-protection request (Q6) goes to the entry the requester picks; homes with hidden entries name their own
    controller channel; a pending request can be withdrawn from the status page, only from the address it was sent
    from (#27: the lobby keeps a keyed tag of that address per reference and gives another address the uniform
    answer, or a plain refusal once it is proven; the home acts on a withdrawal only when
    `lobby.home.withdrawal_applies` holds); for a disclosure under GDPR article 15
    the home asks for more than mail possession. A partner report (Q8) is filed by a coordinator after a possession
    check, and each sealed copy names only its own home. The requester's reference is shown on screen and mailed only
    on request, in a neutral mail.

## The requester's pages (UX design and the maintainer's answers, 2026-11-28)
A UX design review of the pages (task analysis per flow; GOV.UK patterns for confirming an email address, confirmation
pages and question pages) and the maintainer's answers give these rules. The review also found that the mailed link
failed in real browsers (a SameSite=Strict cookie is not sent when a mail app opens the link), fixed the same day.

41. **Pages.** A decision page (choose the entry, or the right), one details page, the code, done: four screens; the
    choice page is skipped when one entry is listed. Answers travel as hidden fields; nothing is stored before the
    start. Pages work without JavaScript (but for the optional proof of work), with one same-origin stylesheet, light
    and dark, no inline style or script, WCAG 2.2 AA.
42. **Languages in the path.** `/en/`, `/nl/`, `/fr/`; the bare address chooses once from the browser's language and
    defaults to English; never a cookie. One catalogue per language with the same keys (a test checks); entry texts
    per language from the manifest; the code mail and the sealed request carry the page's language, so the home
    answers in it.
43. **Organisation name and logo per entry** (maintainer's answer: with logos). Every listed entry names its
    organisation per language; a logo is optional. A logo is a raster image only (PNG or WebP, at most 32 KB, never
    SVG), named by its SHA-256 in the signed manifest, delivered with the manifest and served by the lobby from its own
    origin (`img-src 'self'`); the lobby's operator approves a home's logo at registration, against impersonation.
    Code-only entries are never listed and their organisation is not shown before the home publishes a status.
44. **The mailed link completes in any browser** (maintainer's answer, replacing point 36's same-browser rule for the
    link; the code stays bound to the session). The pending request can be opened with the link's token as well as the
    session, so the link page shows the full request first: what, for which organisation, and what was entered, with
    "Confirm my request" and "This was not me". Only the POST from the button completes; a GET never does, so mail
    scanners consume nothing. "This was not me" drops the pending request and counts against nothing.
45. **Uniform answers that do not feel like errors.** The waiting page shows the address, the sender to look for, a
    clock time for the expiry and the next step ("if nothing arrives within 15 minutes, the details may not match what
    the organisation expects"); it never says "invalid". The status page is the same for an unknown reference and an
    unpublished one, in content and in time.
46. **Keeping the reference.** Shown large and grouped (`r-0123 4567 89ab cdef`), accepted with or without "r-",
    spaces or capitals; a "Mail me this reference" button sends a neutral mail on request (maintainer's answer: on
    request, not by default); print works; a result page says it cannot be bookmarked.
48. **The page's character and the organisation's look** (maintainer, 2026-11-28: "can use some character and
    customization"). Character comes from KeyClerk's own world, the key cabinet and the front desk: choices are key tags
    on a string, the reference is a visitor ticket with a punched hole, a step strip shows the four steps, and the
    mark's two rings sit once, faint, behind the header. The deploying organisation sets the lobby's name per language,
    its accent for light and dark, a raster logo and a role help contact (`theme` in the configuration), delivered as a
    generated stylesheet and a same-origin image. Colours are checked at start: an accent below 3:1 on the light ground
    or a dark accent below 4.5:1 is refused with the ratio, and the text shade is derived until it reaches 4.5:1; a
    logo is PNG or WebP only; a help contact is a role mailbox or an https page.
49. **The requester is kept informed, and can escalate** (maintainer, 2026-11-28: a requester "feels underinformed: there
    is no feedback or escalation path"; answers: opt-in mail, a good status page, reminders once every three days).
    - The done page says when each answer is due: the check's time plus the entry's signed wait.
    - The status page is a timeline: sent; received by the organisation (the home's signed acknowledgement, or "could
      not open it, send again" when it failed); the home's state and who acts next with its own words per language;
      when the answer is due, marked late once past.
    - A late request without a final answer shows a reminder: behind a fresh possession check, sealed to the home like
      any request (kind `remind`, naming the reference), at most once every three days; and the entry's contact (a
      role mailbox or an https page, optional in the signed manifest); for a data-protection request, the right to
      complain to the data protection authority (configured per lobby: name and https page).
    - Mail on status changes is the requester's choice, made on the form and sealed to the home; the home sends it (the
      lobby keeps no addresses).
    - This replaces point 45's identical page for an unknown reference: a reference is a 64-bit random secret only
      its requester holds and lookups are capped per network, so showing what is known of it tells a guesser nothing
      it could reach. The lobby keeps per reference only when it was sent, received, due and reminded, no personal
      data, for 180 days past the due date.
50. **Requests reach an application's owner team, not only an organisation** (maintainer, 2026-11-28: "instead of
    routing the request to an org, it is routed to an app owner team that manages access to their app and thus their
    data"). Inside a home: home (keys, broker, signer, records) > internal organisation (the legal entity, the
    controller) > application (its owner team: the system owner, data owners and deputies of
    `docs/use-cases/data-owner-and-system-owner.md`) > entries (the application's access classes).
    - An entry may name its application and owner team per language in the signed manifest; the pages say who answers
      ("Media archive, Archive team, Acme Logistics") and a status may name the team as the one acting next.
    - The home routes a sealed request by its entry to that application's owner team, which is its sponsor and
      approver, sets its envelope, and may give a partner's account manager a seat pool for its application only
      (0035 D3). Other teams of the same home do not see it (the delegations' need-to-know).
    - An application is not a home of its own: the home stays the boundary of keys, signer, broker and audit, so one
      organisation's records are not split per application.
    - Publishing is two keys (maintainer's answer): the application's team proposes an entry and its texts, the home's
      lobby steward approves before it enters the signed manifest; later text edits need no new approval unless the
      access class or routing changes.
    - A data-protection request naming an application goes to the organisation's DPO, who owns it and its legal
      deadline; the application's team is told and asked for what the DPO needs (maintainer's answer).
    - A partner's leaver report reaches the home once (point 28's single copy per home) and the home applies it in
      every application where that partner's people have access.
    - A routing conflict between two applications of one home is the home's to settle; between homes it stays point 29.
    - When an application's owner team dissolves, its delegation returns to the root owner and its entries are paused,
      never left public without an owner.
    - Built (issue #21): the desk's intake and routing by entry. Each entry in the desk's `lobby` configuration names
      its group, whose member managers decide it; data-protection requests go to the configured data-protection
      group, partner reports to the organisation's contact; the root sees all, a viewer none. Not built yet: the
      publishing approval (entries are configured, not proposed), telling the application's team about a
      data-protection request, and the leaver fan-out; the lobby carries the application and team names and the
      "team" actor.
47. **A closed status vocabulary.** States and "who acts next" (you, the organisation, your sponsor) are enums the lobby
    translates; the home's free text, per language, sits beside them (point 39 limits it). Amended 2026-11-30 (review
    L15): `answered` joins the final states, for a data-protection request or a partner report handled; `approved`
    would read as a grant.

## The register's open findings (the maintainer's decision round, 2026-11-30)
The seam checker (`tools/check_lobby_seams.py`) listed sixteen findings on the register. Answered, or settled by a
precedent, the same day:
- **L3/H9 and L3/H11, two senders and a second mailbox proof.** Both senders stay. The lobby's pages and its code mail
  name the home's sending domain in advance ("the organisation will send you an invitation from ..."); 0035 point 19
  reads "one sending domain per party". The home keeps its own mailbox proof: the lobby's attestation is the lowest
  evidence a home takes (H1), so an account never rests on it alone. Built on the 0.32 branch (2026-12-01): an entry's
  `sends_from`, shown on its page, in the code mail and on the confirmation.
- **L2/L4, rate limits without the address.** Counted by a keyed hash of the address under a key the lobby rotates
  daily (point 6 keeps no address). Built since slice 2; on the 0.32 branch the counters also go with their day key (today and
  yesterday only), so a flood cannot grow the lobby's memory.
- **0036.2 against 0035.15b, packages across homes.** A package is a home's (its sponsor approves it); a cross-home
  offer shows one package per home together.
- **H8/L4, renewing an existing person.** The home matches a lobby request to a person by its keyed fact hash (0032 N1),
  the address one fact among others.
- **G3, the home's encryption key at the lobby.** Rotated as the lobby key is (docs/lobby.md): the home publishes its
  next key in a signed manifest and keeps the old one a week; `enc_key_files` already holds several, the current one
  first.
- **H13, H14 and P2, retention outside the homes.** Each target's record declares its retention rule and who answers
  for it (the deployment's DPO); the desk sends no personal data to a target without one; deprovisioning calls the
  connector's erasure where it has one. A sponsor's copies follow the engagement's end plus a stated period. Built in
  the connector contract on the 0.32 branch (2026-12-01): `boundary: outside` with personal data requires
  `retention {rule, owner, days}` or nothing is applied, and `erase` is the erasure operation. The sponsor's period is
  stated in the deployment's privacy notice until engagements carry it.
- **H15 and H19, changes without a read-back.** The reconciler reads the target after a revocation or a leaver change
  and raises an incident when it differs. Built for the broker on the 0.32 branch (2026-12-01): memberships are read
  back after each run, and a logout is read back for sessions left; downstream targets follow with their connectors.
- **G1 and X1, facts to establish per deployment.** Who may end a partner agreement early is the agreement's legal
  owner's to say; whether two homes tell each other about an organisation they share is for their operators to agree
  (N1 keeps no cross-home index). KeyClerk records the answer; it does not assume one.
- **P1 and W1, inbound paths into a home.** Deferred: the desk reached by partners and the wallet verifier are one
  question (what a home declares as public). Prior art, a model of three placements and an adversarial review come first
  (a decision to draft).

## Changelog
- 2026-11-30 The register's open findings answered or deferred (section above).
- 2026-11-28 Draft, with its adversarial review, from the maintainer's question.
- 2026-11-28 Prior art (identity governance, PIAM, visitor management, federation discovery, outbound-only relays):
  points 4a, 6a, 10a and 13, Q4.
- 2026-11-28 The seam register, its checker and the A3 sheets (`docs/specs/lobby-homes.yaml`,
  `tools/check_lobby_seams.py`, `tools/render_lobby_a3.py`); questions Q5 to Q11 from its findings.
- 2026-11-28 The maintainer's answers to Q1 to Q11 (Q4 deferred); zones and connectivity, points 14 to 27, from a red
  team (N1 to N16) and the maintainer's decisions on hosts, mail, possession, sealing, bots, availability, acknowledgement
  and the coordinator view.
- 2026-11-28 Points 28 to 40, the protocol: a second adversarial review (eight must-fixes, F1 to F14, nine gaps) and the
  maintainer's answers (erasure by picked entry, uniform refusal with the operator arbitrating, no backups of the
  sealed store, rotation about every 30 days, code and link in version 1); points 5, 20 and 26 amended.
- 2026-11-28 Points 41 to 47, the requester's pages: a UX design review and the maintainer's answers (pages, languages
  in the path, organisation name and logo per entry, the mailed link in any browser with a confirm page, uniform
  answers, keeping the reference, a closed status vocabulary).
- 2026-11-28 Point 48: character (key tags, the visitor ticket, the step strip, the rings) and the organisation's theme.
- 2026-11-28 Point 49: following a request (timeline, due dates, opt-in mail, reminders, contacts, the authority).
- 2026-11-28 Point 50: requests routed to an application's owner team inside a home.
- 2026-11-30 Point 50: the desk's intake and routing by entry built (#21).
- 2026-11-30 Review of the intake (2026-11-30, findings L1 to L15): a request is kept before the
  pull's position is saved; statuses are queued and published again until taken, with no network call under the
  intake's lock; an accepted access request stays open until its access is set up; `answered` (point 47); closed
  requests minimised after `keep_closed_days`; who decides follows the current settings; the address tag keyed with
  the routing key, so a rollover keeps open requests withdrawable.
