# 0037. Private individuals, transport, what people bring, what they hold, and who they come with

- Status: accepted (2026-11-28) after the maintainer's decision round the same day (section "The maintainer's answers");
  built when the desk adopts it. From the maintainer's questions the same day: "how does this entire model work for a
  visitor, someone not tied to a company, a private individual?", then "also the concepts of transport, what a person
  brings (backpack, tools, IT, ...), what that person holds to prove identity, related people (same vehicle, same
  company, same delegation, same meeting/event, ...)". Model-checked in part (`tools/model_individuals.py`,
  `tools/model_routes.py`). Prior art and two adversarial reviews done the same day (sections "Prior art" and "Red
  team"); their answers are section 7, which overrides earlier points where they differ.
- Builds on 0009 (vehicles, kit, badges, checked evidence), 0010 (attendees, arrivals, escorts, the optional
  delegation, invitations), 0032 (engagements, sponsors, claims with two rungs, organisations that are natural persons),
  0034 (wallet credentials), 0035 (the external lifecycle; N40 to N46 are added there the same day) and 0036 (the lobby).
- Amends 0010 section 5 (the mail-domain risk signal, filing on someone's behalf).

## Context
The visit model already puts the person first: a delegation is optional (0010 section 1), a visit is an engagement of
kind visitor with a sponsor and an end (0032 point 10), and the lobby takes a request from anyone with a mail address
(0036). What is organisation-shaped is the lifecycle around the person: 0035 assumes an employer whose coordinator
vouches for people and reports leavers, under an agreement that covers their data. A private individual (a job
candidate, a volunteer, a parent at a family day, a family member of a resident, a carer) has none of that. The
records for transport, kit and badges exist (0009) but stop at classes and counts; nothing yet says what a person holds
to prove who they are, or how the people who come together relate to each other.

## Decision

### 1. A private individual
1. **One engagement, the host as sponsor.** A private individual's visit is an engagement of kind visitor (0032 point
   10) with no organisation; the host is the sponsor (0032 point 9). A person who comes regularly without an employer
   (a volunteer, a carer, a candidate across several rounds) gets an engagement of kind `associate`: a period, the
   host as sponsor, renewed only by the host's act. The visit threshold of 0032 point 10 forces it, as it forces a
   contractor engagement on a company's people.
2. **The end does what a leaver report would do.** Nobody will report that a private person stopped coming, so every
   engagement of theirs has an end: the visit window, or the period, at most the policy's longest (N40).
3. **When the host leaves, the place's front office holds the sponsorship** (N41). It may keep or end the access, or
   hand it to a new host, who may then renew; it never extends anything itself. The front office is a role with a named
   holder at every moment, as 0035 N26 asks a coordinator of an organisation.
4. **An event's organiser sponsors its attendees.** A family day with 200 guests is not 200 sponsorships for the
   employee who invited them; the organiser of the event (0010 section 1) holds them, and the hosts stay hosts.
5. **No penalty for not having an employer** (N45). The 0010 signal "a mail domain that does not match the
   delegation's organisation" applies only when there is a delegation. A free-mail address is never a risk signal by
   itself; first contact, volume per host, overlapping visits and an invitation opened from many addresses still are.
6. **A sole trader is a person, not a one-person partner.** 0032 point 5 already records a sole trader as an
   organisation marked `natural_person` under every person rule, and 0032 point 9 forbids coordinating an engagement on
   an organisation one owns. So the host sponsors a sole trader as any individual; the company number serves the
   contract and the invoice. A sole trader never holds a seat pool (0035 D3): an account manager who is the only member
   of the organisation would vouch for herself.
7. **Without a mail address or a phone, reception files on their behalf** (N46): the person is present, their evidence
   is checked there and recorded as a claim, the filer is named, and the reference is printed for them. Presence
   replaces the mail code. The same risk rules apply, and filings per filer per day are capped.
8. **They are the data subject in their own right.** There is no employer and no processing agreement in between. The
   lawful basis is their own request or the site's legitimate interest in safety, never consent for what security
   needs. Their retention class is shorter than partner staff's (the default is a question below). The lobby's
   data-protection requests and its reference-based status page, which need no account, are their channel.

### 2. Transport: how people arrive
1. **An arrival has a mode** (0010 section 1): on foot, bicycle or scooter, public transport, dropped off, taxi or
   ride-hail, own vehicle, shared vehicle, coach. A mode that does not enter the site records only the mode, for the
   expected arrival and the muster.
2. **A conveyance is recorded only when it enters the site** (gate, car park, loading bay): its kind (car, van, truck,
   motorbike, coach), the plate as a keyed digest and the last characters (0009), a trailer, the parking place given
   and the dwell window. Make, model and colour stay free text for the guard.
3. **Crew is not a visitor.** A taxi driver, coach driver, chauffeur or delivery driver who is not on the visit gets a
   drop-off pass bound to the conveyance: valid in the drop-off and waiting zone only, and only while the conveyance
   is in. Crew who need to go further are admitted as attendees, decided like anyone (T2).
4. **A conveyance enters with an admitted driver or crew pass in it, and every occupant is decided on their own**
   (0009's passenger rule, for everyone: R1).
5. **Leaving is its own event.** People leave in a different conveyance than they came in, or on foot, or are
   collected later. The muster follows people, not vehicles.
6. **A conveyance on site after its dwell window is a finding for the front office.** Its record ends with the visit
   and is never linked to a person beyond it (0009).
7. Plate recognition and vehicle inspection records stay off by default (0010 section 3); an inspection, when on,
   records its result and who did it, never images.

### 3. What people bring
1. **Classes come from policy data**, extending 0009's:
   - personal effects (bag, backpack, coat): never itemised; inspected or deposited where policy asks; the record says
     at most "deposited, locker 14";
   - personal electronics (phone, watch, earbuds): only where a zone forbids them, deposited or sealed in a tamper bag
     (count and seal id);
   - IT devices (laptop, tablet, removable media, test equipment): declared beforehand when a zone has rules; count,
     optional serial digest (0009), and whose it is (the person's, their organisation's, or ours on loan);
   - tools and equipment (hand and power tools, blades, gas, chemicals, ladders, hot work): declared, with the permit
     the zone needs as a claim (0009 section 3);
   - goods and deliveries: brought in to stay, handed to a named recipient who signs;
   - documents and recording equipment (cameras, drones);
   - medical and assistive items (medication, an injector, mobility aids, a hearing aid, an assistance animal);
   - prohibited items, refused at the door; police and security staff's service weapons by policy.
2. **A declared item has a short life**: declared, checked at entry (seen, tagged, sealed, deposited or refused), in
   with its holder, then out with its holder, handed over, or left in deposit.
3. **A device gets network access only under its holder's session** (0010 section 2), never beyond the visit, and
   never as a subject of its own.
4. Invariants:
   - **K1** What came in leaves or is handed over by a signed transfer; a visit that closes with open items is a
     finding for the host, never a reason to hold the person.
   - **K2** What we lend (a badge, protective equipment, a radio, a laptop, a key) is a loan with a holder and a
     return; open loans at the end are findings, and a badge stops working at the end whether returned or not (0009).
   - **K3** Personal effects are never itemised; only the classes a zone has rules for are declared.
   - **K4** A medical or assistive item is never refused by its class without an alternative that lets the person
     visit, and never recorded by what it is: the record says "exempt item" (0032 point 20's neutral capability).

### 4. What a person holds to prove who they are
1. **Three things, never confused:**
   - possession: the invitation link, the mail code, the QR code, a lobby reference. They prove control of an
     invitation or a mailbox, never who someone is (H1);
   - identity evidence: a Belgian eID or Kids-ID, a foreign identity card, a passport, a residence permit, a driving
     licence where policy accepts it, a sign-in through itsme or FAS, a wallet's person identification data (0034).
     Each enters as a claim with its two rungs (0032 point 18), genuine and holder, at the weaker of the two; the
     channel sets each rung's ceiling (a card looked at by a guard is low on genuine and medium on holder; a wallet
     presentation with selective disclosure is high on genuine). Reading a Belgian card's chip, or copying the card,
     is not a channel without a legal authorisation (point 7.10). An employer's badge is an organisation claim, never
     identity;
   - what we issue: badges, a passkey at the broker, a session. Held, returned, revoked.
2. Invariants:
   - **H1** Possession never raises the identity level.
   - **H2** Look, do not keep: no copy, no photo, no document number. Only the claim stays, with a keyed hash of the
     document number for 0032 point 21's duplicate alert.
   - **H3** A person without accepted evidence can still visit at the lowest level: the host named as vouching, a
     visitor badge, an escort. They are refused only where a zone requires a level.
   - **H4** The invitation says beforehand which evidence the visit needs, so nobody learns it at the gate.
3. A child below the age of an identity card is covered by the guardian's claim and the guardian relation (section 5).

### 5. Who comes with whom
1. **Relations are typed, bounded links inside one visit or event.**
   - Derived from records: the same arrival (one conveyance, or on foot together), the same delegation, the same
     organisation (from engagements only, never from mail domains or surnames), the same visit, the same event (visits
     that share an event), host and guest, escort and escorted.
   - Declared, naming who declared them: guardian and minor, companion and principal (a family member, a friend),
     assistant and assisted (a carer, an interpreter), crew and conveyance.
2. **What they are for:** group actions (check in a delegation; a cancelled meeting tells everyone it concerns), the
   muster (who was with whom when the alarm sounded), and the bounds below.
3. **Same company is not same delegation.** Two people of one employer on separate visits are not related on either
   visit; the organisation link lives in their engagements.
4. Invariants:
   - **R1** A relation never admits anyone: everyone is decided on their own (N43). Coming in the same car as an
     admitted person, or in the same delegation, admits nobody.
   - **R2** A dependent (a minor, a companion declared as dependent) holds no more and no longer than their principal
     (N42) and is never on site without the principal or an escort (N44); when the principal leaves, an escort takes
     over or the dependent leaves too. An assistant holds no more than the person assisted, and ends with them.
   - **R3** Relations end with their visit's retention. No graph across visits ("who does this person usually come
     with") is kept or queried, except for an incident under its own lawful basis.
   - **R4** A derived relation comes from a record; a declared one names who declared it.

### 6. Virtual access has the same two shapes
An application's owner team gives a partner's account manager a pool of seats (0035 D3), or one external contractor a
seat directly (0035 D5). The direct seat is to virtual access what a private visitor is to the site, and the same
concepts carry over:

| On site | In an application |
|---|---|
| the host sponsors the visitor | the application's owner team sponsors the direct seat |
| the front office holds it when the host leaves | the home's root owner holds it when the team dissolves (0036 point 50) |
| the visit window, or the `associate` period | the seat's end, and sessions in hours for elevated and privileged classes (0010 section 2) |
| a conveyance and its crew | the network path: a device on the guest network or through the bastion, never a subject of its own |
| what a person brings | the device they work from: managed by us, by their organisation, or their own, as a claim on the device's state where the class asks for one |
| identity evidence at the door | the same claims and levels at enrolment, then a passkey or a federated sign-in with a second factor at each lease (0035 N32) |
| a companion is never admitted by coming along | a subcontractor gets nothing by working with a seat holder |
| same arrival, delegation, event | same partner (from engagements), same project or change request, same application |

The invariants keep their meaning: an end always (N40, N47), the fallback holder never extends (N41, N50), a relation
never admits (N43), and one person holds one route per application and class (N48).

### 7. Answers to the prior art and the adversarial review (2026-11-28)
Sponsors and the front office
- 7.1 **An event's organiser is a sponsor under 0032 point 9**: a person with an active engagement of a sponsoring
  kind, never an outside agency. The attendee list freezes before the event; above a cap per organiser a second key;
  attendee access ends with the event; N41 and N54 apply to the organiser (adversarial review A9, F1).
- 7.2 **The front office is a role held by named people with engagements**, each counted as a sponsor for separation
  of roles: whoever filed for someone, checked their evidence or issued their badge never holds their sponsorship
  (N58). Its holders follow a coverage calendar (0035 point 21a); an uncovered hour is a check error and escalates to
  the security officer (A1, F1, F2).
- 7.3 **A departure has a grace period and a batch**: the host's leaving caps what they sponsored at the leave plus 14
  days unless handed over (N54); a host whose leave date is known cannot renew; the front office gets one review item
  with a due date, may hand over in bulk to a named successor, and the guests are told their access ends unless
  someone takes it over (A3, F13).
- 7.4 **A handover is not a fresh start**: the receiver is neither the fallback holder nor in the departed sponsor's
  reporting line, and the first renewal after it needs a second key (N53) (A2).

People with little or no evidence
- 7.5 **The lowest level counts against the host.** Visits on the host's word alone are capped per host per period;
  above 0032 point 10's threshold evidence is required; such a visitor is always escorted, the zones open to them are
  listed, and the escort is not the vouching host where a zone needs a level (A4, A14). NIST SP 800-63A-4 has the same
  idea as an applicant reference who vouches when evidence is missing, kept below a proofed level.
- 7.6 **No evidence is never a refusal by itself**: the accepted list is policy data and includes the residence and
  asylum documents Belgium issues; a guardian relation is declared by the guardian, with no document (F6).
- 7.7 **Children**: under 12 (the age of Belgium's identity card duty; a Kids-ID is optional) the guardian's claim and
  the guardian relation cover the child; from 12 the child's own evidence is asked where a zone needs a level. A child
  covered by a guardian gets public zones only and is counted. A minor's records keep the shortest retention; the
  guardian exercises their rights (A8, F10).
- 7.8 **Filing on someone's behalf**: default cap of 20 filings per filer per day; the person gets a printed reference
  and, with no mail address, reads or acts on it at reception after the same evidence check (F7).
- 7.9 **A possession token is bound once at check-in** to the evidence shown or to the host recognising the person; a
  forwarded invitation gets nobody in on its own (A12).

What is kept
- 7.10 **Look, do not keep, as the Belgian authority holds it.** GBA decision 75/2025 (24 April 2025, points 26 to 31)
  found a care home's copying of visitors' identity cards unlawful under article 6 paragraph 4 of the law of 19 July
  1991 and article 6.1 GDPR, and held that showing the card for a visual check identifies a person sufficiently. So: a
  visual check or a wallet presentation, never a copy, a photo or a chip read without a legal authorisation, and no
  national register number in any form, hashed or not. What the claim records (a name, a birth year) needs its own
  basis and retention.
- 7.11 **Keyed hashes are personal data** (GDPR recital 26). The document-number hash serves only 0032 point 21's
  duplicate alert within one home; its key is per home, in the signer's hardware, rotated each retention period, so a
  hash older than its key can no longer match and is deleted. Plate digests live and die with their visit (A11, F4).
- 7.12 **Medical and assistive needs are accommodations, not items**: the person asks for one, the record says
  "accommodation granted" with its end, and an inspector attests an item is consistent with it. Religious items are
  not a class; a blade is judged by the zone's rule, never by who carries it (F3, A8).
- 7.13 **A declared assistant relation records "assistant", never why.** The incident exception to R3 needs a second
  key and a log entry the person can later see (F12).
- 7.14 **Retention and rights per record type** (proposal; the maintainer decides the numbers):

| Record | Default retention | Rights | Kept longer only for |
|---|---|---|---|
| visit, attendee, arrival | visit + 30 days | access, rectification, erasure after retention | an incident hold (0035 G) |
| conveyance, plate digest | the visit | access | an incident hold |
| item, loan, deposit | until returned, then visit + 30 days | access | an open loan, an incident |
| claim (evidence checked) | 0032 point 20's class | access, rectification | its type's retention |
| relation | visit + 30 days | access; objection for declared ones | an incident, with a second key |
| muster list | wiped 24 hours after the alarm ends | access | an incident report |

Operations
- 7.15 **"Decided" means a per-person act at a level**: a tick on a group list decides the lowest level only, a scan or
  a check the higher ones. A coach of 50 is a group list; nobody goes higher on it (F8).
- 7.16 **The muster is a read model of live presence**, works offline from the last copy, has assembly points and
  several responders, and ends in a report (prior art: Sign In App). A dependent with no escort available stays with
  the front office and the host is alerted (F5).
- 7.17 **A crew pass names its holder from the arrival**, and on the way out the driver must match; items leave only
  with their holder or by a signed transfer at the gate (A10). **A delivery without a visit** is a drop-off event: the
  goods record belongs to the recipient's side, a missing recipient is a finding for the front office (F9).
- 7.18 **Failed checks are held, not guessed**: a failed or unclear evidence check holds the arrival for a
  front-office decision with a stated outcome (deny: the visit is cancelled and the visitor told). Watchlist matches
  alert without telling the visitor and are dismissed with a reason that suppresses the same false match next time
  (prior art: Envoy, Eptura, Verkada).
- 7.19 **Escorts have three settings per zone** (none, escort, escort required) and a "waiting for escort" state when
  the visitor arrives first (prior art: LenelS2).
- 7.20 **Untestable words get a policy key**: the dwell window in minutes, the level's name, each finding's owner and
  due time (F15).

Virtual access
- 7.21 **A direct seat for a partner's person counts against that partner's pool** and follows its cool-down,
  reassignment cap and 90-day confirmation (N56); after an unassignment no route until the partner attests again
  (N55); a leaver report on any engagement reviews all routes in the application (N57); one route per application,
  not per class (N48) (A5, A6, A7).
- 7.22 **A subcontractor's seat rests on the contractor's engagement** and ends with it (A13).
- 7.23 **A sole trader gets a direct seat, never a pool** (F14); the kind `associate` joins 0032 point 8's kinds.
- 7.24 **Privileged externals work from a device we manage**, with sessions in hours; a partner's device claim counts
  only for classes below elevated (prior art: Entra cross-tenant device trust, and its lock-out of guests when
  compliance cannot be read).

Settings
- 7.25 **Every number here is a setting with a shipped default** (0010 section 3: capable by policy, secure by default).
  A deployment sets each one for the home, and narrower for a place, a zone, an application or an access class; the
  narrowest wins. Rego refuses a combination that defeats an invariant, and a change that loosens one is a high-risk
  change with a second key (0015 D2). The shipped defaults and the floors no setting may cross:

| Setting | Shipped default | Refused |
|---|---|---|
| `associate.period` / `associate.longest` | 90 days / 1 year | no end, or a period above the longest (N40) |
| `sponsor.departure_grace` | 14 days | above the longest period (N54) |
| `evidence.accepted` | identity documents only (answer 2) | a copy, photo or chip read as a channel without a legal authorisation named in the setting (7.10) |
| `retention.visit` | visit + 30 days | none without a stated purpose; above 1 year needs a second key |
| `retention.muster` | 24 hours after the alarm | above 7 days |
| `lowest_level.per_host` | 5 per 30 days | unlimited |
| `filing.per_filer_per_day` | 20 | unlimited |
| `escort.children` | 1 per 10, at least 2 | fewer than 1 escort per group (N44) |
| `escort.zone` | per zone: none, escort, escort required | none for a zone that requires a level |
| `minor.guardian_below` | 12 years | |

## Prior art (searched 2026-11-28; vendor pages are claims, not tests)
- **Visitor management** (Envoy, Eptura/Proxyclick, Sign In App and Sign In Enterprise, Sine, Genetec ClearID,
  LenelS2, HID, Verkada): ID scanning with retention settings, watchlists and denied-party screening, deliveries,
  parking passes tied to the visit, offline evacuation lists, three-valued escort rules. Not found in public
  documentation: what happens when a host leaves, re-approval of recurring visitors, minors and guardians, crew and
  drop-off, device declarations and loans, group check-in with a lead, and a QR code kept distinct from identity.
  Envoy's own help pages contradict each other on whether its ID scanning meets the GDPR.
- **Identity governance** (Entra entitlement management and B2B sponsors, SailPoint Non-Employee Risk Management,
  Saviynt, Okta, Keycloak Organizations): every product has expiring assignments and sponsors; none found forbids one
  person holding a partner route and a direct route, or ends the direct grant on the partner's leaver report (N48,
  N49, N57 are new); a sponsor leaving is a manual change (Entra) or a custom workflow (SailPoint), with orphaned
  guests the common complaint; Entra requires a fallback approver whenever a sponsor approves, which 0035 point 21a's
  deputy already covers.
- **Standards and law**: NIST SP 800-63A-4 separates validation (the evidence is genuine) from verification (the
  presenter is its owner), which are this record's two rungs, and treats a confirmation code as proof of an address
  only (H1); its applicant reference matches point 7.5. GBA decision 75/2025 (point 7.10). eIDAS 2 requires a wallet
  relying party's registration to bound what it asks, and selective disclosure (0034). ISO/IEC 24760-1 was not read
  (paid).

## Adversarial review (2026-11-28)
Two reviews, one on abuse and security (A), one on privacy, law and operations (F), each from the texts and models
alone. Every finding is answered in section 7 or by a new invariant: A1 (7.2, N58), A2 (7.4, N53), A3 (7.3, N54), A4
(7.5), A5 to A7 (7.21, N48, N55 to N57), A8 (7.7, 7.12), A9 (7.1), A10 (7.17), A11 (7.11), A12 (7.9), A13 (7.22), A14
(7.5); F1 (7.1, 7.2), F2 (7.2), F3 (7.12), F4 (7.11), F5 (7.16), F6 (7.6), F7 (7.8), F8 (7.15), F9 (7.17), F10 (7.7),
F11 (7.14), F12 (7.13), F13 (7.3), F14 (7.23), F15 (7.20). Modelling gaps: presence after the end (G1, now N52),
handover (G2, N53), several people and engagements (G3: the routes model now has two people, two engagements and a
pool of one), a known leave date (G4, N54), separation of roles for the front office (G5, N58). Still not modelled:
the cumulative per-person caps of 0032 point 13, an edge's confirmation lag at the end (G7), and the K, H and R rules,
which are for the desk's tests.

## Invariants and how they are checked
- 0035 N40 to N46 (added there): N40 to N44 are checked exhaustively by `tools/model_individuals.py`
  (`tests/test_model_individuals.py`): 688 states, no violation in the honest model, and each of eight broken variants
  breaks the property it should (access without an end, the clock renewing, a host leaving with nobody holding the
  sponsorship, the front office extending, a companion outliving the principal, a relation admitting, a dependent
  entering alone, the principal leaving the dependent behind). N45 and N46 are policy and desk rules, for tests when
  built.
- 0035 N47 to N51 (section 6): checked by `tools/model_routes.py` (`tests/test_model_routes.py`).
- After the adversarial review: `tools/model_individuals.py` checks N40 to N44, N52 to N54 and N58 over 7212 states with
  thirteen broken variants; `tools/model_routes.py` checks N47 to N51 and N55 to N57 over 4756 states (two people,
  one of them also a sole trader, a pool of one) with nine broken variants; every variant is caught.
- K1 to K4, H1 to H4, R3 and R4: for the desk's tests when the records are built.

## Against
- **"Hosts get overloaded with sponsorships."** Point 1.4: an event's organiser sponsors its attendees.
- **"Keep-only strands a long-standing volunteer when the host leaves."** By design: the front office hands the
  sponsorship to a new host, who renews. Handing over is not extending.
- **"Look, do not keep blocks an investigation."** An incident has its own record and lawful basis; the claim and the
  keyed hash find the person again without a copy of their card.
- **"Dropping the free-mail signal weakens the risk score."** It removes a signal that only ever marks private people
  as suspect; every other signal stays.
- **"Filing on someone's behalf is a social-engineering path."** The person is present, the evidence is checked, the
  filer is named, filings per filer are capped, and the usual risk rules apply.
- **"A dependent's rule traps a child when the parent is taken ill."** An escort takes over (N44 allows the escort), and
  first aid comes before any rule.
- Still to do: prior art (visitor-management systems and their handling of walk-ins, minors and crew) and an
  adversarial review.

## The maintainer's answers (decision round, 2026-11-28)
1. **The `associate` period**: 90 days by default, at most 1 year, renewed only by the host (the maintainer's pick;
   the same rhythm as 0035 point 12k, and N54's grace bounds a forgotten associate).
2. **Accepted evidence in the shipped profile**: identity documents only: the Belgian eID and Kids-ID, EU, EEA and
   Swiss identity cards, passports of any country, the residence and asylum documents Belgium issues, and wallet
   presentations once 0034 is built; driving licences off (the maintainer's pick). Everyone else takes the escorted
   path of 7.5.
3. **Retention**: the visit plus 30 days for visit, attendee, arrival, item, loan and relation records; plate digests
   with the visit; the muster list wiped 24 hours after the alarm; an incident hold keeps more under its own basis (the
   maintainer's pick). Each record states this purpose: tying a theft, damage or complaint reported late to its visit
   (GBA decision 75/2025 point 73 asks a retention to be shown necessary).
4. Defaulted in the loop as policy numbers (the maintainer may override any; every one is a setting, 7.25):
   - lowest-level visits on the host's word: 5 per host per 30 days (7.5);
   - filings on someone's behalf: 20 per front-office person per day (7.8);
   - escorts for children: 1 per 10, at least 2 per group, so one escort can leave with a child without leaving the
     group alone (7.7, N44);
   - a departed host's sponsorships: 14 days unless handed over (N54, 7.3).

## Next steps
- The desk: conveyance, item, loan and relation records; the drop-off pass; the front office as a role with a holder.
- The lobby: a reception mode for filing on someone's behalf.
- The risk rule: the mail-domain signal only with a delegation.

## Changelog
- 2026-11-28 Proposed, from the maintainer's questions; N40 to N44 model-checked.
- 2026-11-28 Section 6: virtual access, the pool and the direct seat (0035 D5, N47 to N51, model-checked).
- 2026-11-28 Prior art and two reviews: section 7, N52 to N58, the chip read removed after GBA decision 75/2025;
  both models extended.
- 2026-11-28 Accepted: the maintainer's answers (decision round) to the period, the evidence and the retention; four
  policy numbers defaulted.
- 2026-11-28 Point 7.25: every number is a setting with a shipped default and a floor (maintainer: "these defaults
  should be configurable of course").
