# SPDX-License-Identifier: EUPL-1.2
"""Write keyclerk/schema/api.openapi.json: the contract of the KeyClerk API (v1), from the definitions below.

    python tools/gen_api_contract.py           write it
    python tools/gen_api_contract.py --check   exit 1 when the committed contract differs (a test runs this too)
"""
import json
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "keyclerk" / "schema" / "api.openapi.json"

ID = {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9._:@/+-]{0,255}$"}
ANCHOR = {"type": "string", "pattern": "^(?![uU][iI][dD]:)[A-Za-z0-9][A-Za-z0-9._:@/+-]{0,255}$"}
TIME = {"type": "string", "format": "date-time"}
RISK = {"enum": ["low", "elevated", "privileged"]}
POWER = {"enum": ["delegate", "includes", "members", "rules", "subgroups"]}
NULLS = lambda s: {"anyOf": [s, {"type": "null"}]}   # noqa: E731
TEXT = {"type": "string", "maxLength": 300}


def obj(props: dict, required=None, extra=False):
    return {"type": "object", "required": sorted(required if required is not None else props),
            "additionalProperties": extra, "properties": props}


def d(schema, text):
    """A schema with a description: the contract explains itself to every front end, the bundled API page included."""
    return {**schema, "description": text}


def ref(name):
    return {"$ref": f"#/components/schemas/{name}"}


def arr(s, max_items=10000):
    return {"type": "array", "items": s, "maxItems": max_items}


NEXT = {"type": "array", "maxItems": 10, "description": "what would complete the intent: why, what to do, who can do it",
        "items": {"type": "object", "required": ["why", "do", "who"], "additionalProperties": False,
                  "properties": {"why": TEXT, "do": TEXT,
                                 "who": {"type": "array", "maxItems": 50,
                                         "items": {"type": "object", "required": ["anchor", "name"], "additionalProperties": False,
                                                   "properties": {"anchor": ANCHOR, "name": NULLS(TEXT)}}}}}}
S = {
    "Error": obj({"error": obj({"code": {"enum": ["unauthenticated", "forbidden", "not_found", "refused", "invalid",
                                                   "busy", "too_large", "unsupported_media", "csrf", "not_allowed",
                                                   "rate_limited", "internal"],
                                          "x-meanings": {
                                              "unauthenticated": "not signed in, or the bearer token is not valid here",
                                              "forbidden": "signed in, but this view or action is not yours",
                                              "not_found": "no such call, group, person or change",
                                              "refused": "the desk or the engine said no; the message says why",
                                              "invalid": "the request does not match the contract",
                                              "busy": "every worker is busy; try again shortly",
                                              "too_large": "the body is above 64 KiB",
                                              "unsupported_media": "send application/json",
                                              "csrf": "a browser session must send X-KeyClerk-CSRF from /me, from this site",
                                              "not_allowed": "this method is not offered on this path",
                                              "rate_limited": "too many requests from one person: 30 changes in 10 minutes, 4 requests at once",
                                              "internal": "a fault on the server; nothing was changed by it"}},
                                "message": TEXT, "next": NEXT}, ["code", "message"])}),
    "Entitlement": obj({"entitlement": ID, "via": arr(ID)}),
    "Delegation": obj({
        "delegation_id": ID, "delegate": ANCHOR, "delegate_name": NULLS(TEXT), "group": ID, "powers": arr(POWER, 5),
        "max_risk": RISK, "max_membership_days": {"type": "integer"}, "depth_left": {"type": "integer"},
        "place": NULLS(ID), "start": TIME, "end": TIME, "by": ANCHOR, "by_name": NULLS(TEXT), "parent": ID,
        "approved_by": arr(ANCHOR), "status": {"enum": ["ok", "grace", "dead"]}, "grace_until": NULLS(TIME),
        "chain": arr(ID), "can_end": {"type": "boolean"},
        "impact": obj({"delegations": arr(ID), "memberships": arr(ID)})}),
    "Me": obj({
        "anchor": NULLS(ANCHOR), "name": NULLS(TEXT), "person": NULLS(TEXT), "kind": NULLS(TEXT), "roles": arr(ID, 64),
        "viewer": {"type": "boolean"}, "root": {"type": "boolean"},
        "sees_all": d({"type": "boolean"}, "the root or the security officer: sees every record"),
        "realm": ID, "revision": {"type": "integer"},
        "delegations": arr(ref("Delegation")), "manages": arr(obj({"group": ID, "powers": arr(POWER, 5)})),
        "entitlements": arr(ref("Entitlement")), "waiting_for_me": {"type": "integer"},
        "guests_waiting": d({"type": "integer"}, "arrived guests you host or organise and still have to acknowledge or confirm"),
        "pools": d({"type": "integer"}, "seat pools you manage, deputise for or sponsor (decision 0035 D3)"),
        "seats": d({"type": "integer"}, "seats you hold now in a partner's pool (decision 0035 D3)"),
        "csrf": NULLS({"type": "string", "maxLength": 64}),
        "approval_sign_in": d({"type": "boolean"}, "true: approving means signing in again at the broker (decision 0006)"),
        "account_url": NULLS(d({"type": "string", "pattern": "^https?://", "maxLength": 2048},
                               "where a person manages how they sign in, such as registering a passkey"))}),
    "SeatPool": obj({
        "pool_id": ID, "role": {"enum": ["manager", "deputy", "sponsor"]},
        "application": d(TEXT, "the application's name as the sponsor gave it"), "class": RISK,
        "organisation": d(TEXT, "the partner organisation the seats are for"),
        "sponsor_name": d(NULLS(TEXT), "who gave the pool, for asking"), "size": {"type": "integer"},
        "status": d({"enum": ["ok", "ended", "not_yet", "unconfirmed"]}, "unconfirmed: the list is past its due date "
                    "and grace, and every seat's access has ended until it is confirmed"),
        "ends": d(TIME, "when the pool ends as things stand: its own end, or earlier when its sponsor's delegation ends"),
        "ends_why": d(NULLS(TEXT), "why it ends before its own end (keyclerk.lifecycle), or null"),
        "max_seat_days": {"type": "integer"},
        "needs_approval": d({"type": "boolean"}, "a class above low: each seat waits for the sponsor's approval"),
        "used": {"type": "integer"}, "waiting": {"type": "integer"}, "free": {"type": "integer"},
        "cooling": {"type": "integer"}, "cooling_until": NULLS(TIME),
        "given_30d": {"type": "integer"}, "give_cap_30d": {"type": "integer"},
        "confirm_due": TIME, "access_ends_if_unconfirmed": TIME,
        "holders": arr(obj({"membership_id": NULLS(ID), "anchor": NULLS(ANCHOR), "name": NULLS(TEXT),
                            "since": NULLS(TIME), "until": NULLS(TIME),
                            "state": {"enum": ["active", "ending", "waiting"]}}), 500),
        "colleagues": d(arr(obj({"anchor": ANCHOR, "name": TEXT}), 2000),
                        "colleagues of the organisation known to the desk, without a seat in this pool"),
        "deputies": arr(obj({"deputy_id": ID, "anchor": ANCHOR, "name": NULLS(TEXT), "since": TIME}), 10)}),
    "MyLease": obj({
        "lease_id": ID, "category": d(TEXT, "the kind of lease, such as contractor or visitor"),
        "sites": arr(TEXT, 100), "label_ceiling": NULLS(TEXT), "since": TIME,
        "until": d(TIME, "when it ends as things stand: the earliest of every bound"), "until_why": d(NULLS(TEXT), "when an earlier bound than its own end decides the end (keyclerk.lifecycle): which one, such "
                   "as the delegation chain or the pool's end; null when its own end does"),
        "state": d({"enum": ["starts", "active", "ending", "ended"]}, "ending: within 14 days; ended: in the last 30 days"),
        "sponsor": d(NULLS(TEXT), "who sponsors it: whom to ask"), "owner": d(NULLS(TEXT), "who owns what it opens")}),
    "MyReviews": obj({
        "deputies": arr(obj({"deputy_id": ID, "deputy": ANCHOR, "deputy_name": NULLS(TEXT), "at": TIME, "end": TIME,
                             "ended": d(NULLS(TIME), "when it ended, early or at its end; shown for 30 days")}), 100),
        "deputy_for": arr(obj({"deputy_id": ID, "sponsor_name": NULLS(TEXT), "at": TIME, "end": TIME,
                               "ended": NULLS(TIME)}), 100),
        "due": arr(obj({"engagement": ID, "person": TEXT, "kind": ID, "end": TIME,
                        "as": {"enum": ["sponsor", "deputy", "root"]}, "sponsor_name": NULLS(TEXT),
                        "renew_until": d(NULLS(TIME), "an escalated renewal runs at most this far (0043 point 3)")}), 1000),
        "candidates": d(arr(ref("Person_short"), 5000), "whom you may name as your deputy: people who may sponsor now"),
        "may_name": d({"type": "boolean"}, "you may sponsor and are nobody's deputy for this role (one level)")}),
    "Person_short": obj({"anchor": ANCHOR, "person": TEXT}),
    "MySeat": obj({
        "pool_id": ID, "application": d(TEXT, "the application's name as the sponsor gave it"), "class": RISK,
        "organisation": d(TEXT, "the partner organisation the seat is for"),
        "ask": d(NULLS(TEXT), "the pool's manager, whom to ask"), "given_by": NULLS(TEXT),
        "since": NULLS(TIME), "until": d(NULLS(TIME), "when it ends as things stand: the earliest of every bound"),
        "until_why": d(NULLS(TEXT), "when an earlier bound than its own end decides the end (keyclerk.lifecycle): which one, such "
                   "as the delegation chain or the pool's end; null when its own end does"),
        "state": d({"enum": ["active", "ending", "waiting", "ended"]},
                   "ending: within 14 days; waiting: for the sponsor's approval; ended: in the last 30 days"),
        "waiting_for": NULLS(TEXT), "ended": NULLS(TIME),
        "ended_by": d(NULLS(TEXT), "who ended it; null when it ran to its end date")}),
    "Person": obj({"anchor": ANCHOR, "person": TEXT, "kind": {"enum": ["tenant", "external", "agent", "workload"]}}),
    "PersonAccess": obj({"anchor": ANCHOR, "person": TEXT, "kind": {"enum": ["tenant", "external", "agent", "workload"]},
                         "groups": arr(obj({"group": ID, "paths": arr(arr(TEXT))})),
                         "entitlements": arr(ref("Entitlement")), "delegations": arr(ref("Delegation")),
                         # the person's suspensions, a SOAR's among them (issue 30), lifted or not
                         "suspensions": arr({"type": "object", "properties": {"suspension_id": TEXT, "at": TEXT,
                                                                             "by": TEXT, "by_name": NULLS(TEXT),
                                                                             "reason": NULLS(TEXT), "lifted": NULLS(TEXT)}}),
                         # decision 0038: what the person's access rests on; may_end for the viewer (end_engagement)
                         "engagements": arr({"type": "object", "required": ["engagement", "state", "may_end"],
                                             "properties": {"engagement": ID, "kind": TEXT, "organisation": TEXT,
                                                            "sponsor": NULLS(TEXT), "start": TEXT, "end": NULLS(TEXT),
                                                            "state": {"enum": ["active", "unconfirmed", "not_started",
                                                                               "ended", "no_details", "invited",
                                                                               "suspended", "offboarded", "expired",
                                                                               "disabled", "recert"]},
                                                            "may_end": {"type": "boolean"},
                                                            "may_accept": {"type": "boolean"},
                                                            "accept_by": NULLS(TEXT),
                                                            # 0043: renew as the sponsor, deputy or root, or not
                                                            "may_renew": NULLS({"enum": ["sponsor", "deputy",
                                                                                         "root"]})}})}),
    "GraphNode": obj({"id": TEXT, "kind": d({"enum": ["subject", "account", "person", "group", "scope", "place"]},
                                            "subject: the person asked about; account: one of their anchors, with its "
                                            "identity source; scope: a top part of the group tree, drawn as a box"),
                      "label": TEXT}, extra=True),
    "GraphEdge": obj({"id": TEXT, "kind": d({"type": "string", "maxLength": 40},
                                            "account, member, added, approved, manages, delegated, approver, steward, "
                                            "deputy, front_office, lease, sponsor, within"),
                      "source": TEXT, "target": TEXT, "label": TEXT, "from": NULLS(TIME), "to": NULLS(TIME),
                      "status": NULLS(TEXT)}, extra=True),
    "TreeNode": obj({"id": TEXT, "kind": d({"enum": ["root", "delegation"]}, "root: the root holder at the moment"),
                     "label": TEXT, "parent": NULLS(TEXT),
                     "status": d({"type": "string", "maxLength": 20},
                                 "pending, active, grace, ended, revoked, or dead (a link above it broke)")}, extra=True),
    "DelegationTree": obj({"at": TIME, "nodes": arr(ref("TreeNode"), 5000),
                           "edges": arr(obj({"id": TEXT, "source": TEXT, "target": TEXT, "status": TEXT}), 5000),
                           "marks": d(obj({"before": arr(TIME, 20), "after": arr(TIME, 20)}),
                                      "the moments just before and after `at` where a delegation starts or stops"),
                           "whole": d({"type": "boolean"}, "true for a viewer or the root: the whole tree"),
                           "held": d(arr(ID), "the delegations you hold or held, in the tree")}),
    "VisitSummary": obj({"visit_id": ID, "place": TEXT, "place_name": TEXT, "host": ANCHOR, "host_name": NULLS(TEXT),
                         "organiser": ANCHOR, "organiser_name": NULLS(TEXT), "purpose": TEXT, "start": TIME, "end": TIME,
                         "opens": TIME, "closes": TIME, "when": {"enum": ["upcoming", "open", "closed"]},
                         "parties": {"type": "integer"}, "unregistered": {"type": "integer"}, "vehicles": arr(TEXT, 4),
                         "suspended": {"type": "integer"},
                         "waiting_for_me": d({"type": "integer"}, "arrived guests you still have to acknowledge or confirm")}),
    "VisitDetail": obj({"visit_id": ID, "at": TIME, "zones": arr(ID, 10),
                        "parties": arr(obj({"party": ID, "role": TEXT, "registered": {"type": "boolean"}, "name": TEXT,
                                            "arrived": NULLS(TIME), "gate": d({"type": "object"}, "what the entry policy says now"),
                                            "actions": d(arr(TEXT, 4), "what you may record for this party now")},
                                           required=["party", "name"], extra=True), 12),   # a guest sees others' names only
                        "timeline": d(arr(obj({"at": TIME, "kind": TEXT, "text": TEXT}, extra=True), 500),
                                      "the window, what happened and the timer steps ahead (each re-checks its reason)")},
                       extra=True),
    "PersonGraph": obj({"subject": ANCHOR, "at": TIME, "nodes": arr(ref("GraphNode"), 2000), "edges": arr(ref("GraphEdge"), 5000),
                        "marks": d(obj({"before": arr(TIME, 20), "after": arr(TIME, 20)}),
                                   "the moments just before and after `at` where something in the graph starts or ends"),
                        "realm_sources": NULLS(d(arr(obj({"id": TEXT, "name": TEXT, "kind": TEXT, "persons": {"type": "integer"},
                                                          "accounts": {"type": "integer"}}), 100),
                                                 "for a viewer or the root: the identity sources the realm's people come "
                                                 "through"))}),
    "Group": obj({"group_id": ID, "parent": NULLS(ID), "depth": {"type": "integer"}, "max_risk": RISK,
                  "effective_risk": RISK, "place": NULLS(ID), "description": NULLS(TEXT), "carries": arr(ID),
                  "members": {"type": "integer"}, "my_powers": arr(POWER, 5)}),
    "Membership": obj({"membership_id": ID, "kind": {"enum": ["anchor", "group", "rule"]}, "member": ID,
                       "member_name": NULLS(TEXT), "by": ANCHOR, "by_name": NULLS(TEXT), "under": ID, "chain": arr(ID),
                       "approved_by": arr(ANCHOR), "start": TIME, "end": TIME,
                       "status": {"enum": ["active", "pending", "ended", "revoked", "void", "lapsed", "invalid", "standby",
                                           "unreviewed"]},
                       "can_end": {"type": "boolean"}}),
    "Manager": obj({"anchor": NULLS(ANCHOR), "name": NULLS(TEXT), "delegation_id": ID, "over": ID, "powers": arr(POWER, 5),
                    "status": {"enum": ["ok", "grace", "dead"]}, "chain": arr(ID)}),
    "GroupDetail": obj({
        "group_id": ID, "parent": NULLS(ID), "ancestors": arr(ID), "children": arr(ID), "max_risk": RISK,
        "effective_risk": RISK, "place": NULLS(ID), "description": NULLS(TEXT), "carries": arr(ID),
        "included_by": arr(ID), "memberships": arr(ref("Membership")),
        "effective_members": arr(obj({"anchor": ANCHOR, "name": NULLS(TEXT), "paths": arr(arr(TEXT)),
                                      "in_broker": NULLS({"type": "boolean"})})),
        "managers": arr(ref("Manager")), "my_powers": arr(POWER, 5)}),
    "PendingChange": obj({"change_id": ID, "summary": TEXT, "action": ID, "actor": ANCHOR, "actor_name": NULLS(TEXT),
                          "at": TIME, "reasons": arr(TEXT, 50), "expired": {"type": "boolean"},
                          "approvals": arr(ANCHOR, 20),
                          "needs": d(arr(TEXT, 5), "what it waits for, in plain words"),
                          "waiting_for": d(arr(obj({"anchor": ANCHOR, "name": NULLS(TEXT)}), 50),
                                           "who could add the key it still needs"),
                          "can_approve": {"type": "boolean"}, "can_withdraw": {"type": "boolean"}, "can_sign": {"type": "boolean"},
                          "what": d(arr(ref("ChangeLine"), 250), "what it changes, one line per record: check it before you sign"),
                          "approval_names": arr(NULLS(TEXT), 20)}),
    "ChangeLine": obj({"kind": TEXT, "group": NULLS(ID), "risk": NULLS(TEXT), "member": NULLS(ANCHOR), "member_name": NULLS(TEXT),
                       "start": NULLS(TIME), "end": NULLS(TIME), "detail": NULLS(TEXT),
                       "under": d(NULLS(TEXT), "the delegation chain it is made under, up to the root")}),
    "LogEntry": {"type": "object", "required": ["seq", "at", "outcome", "sha256", "prev"],
                 "properties": {"seq": {"type": "integer"}, "at": TIME, "outcome": {"enum": ["applied", "pending", "refused", "withdrawn", "recovered"]},
                                "sha256": {"type": "string"}, "prev": {"type": "string"},
                                "action": d(NULLS(TEXT), "what was asked"), "summary": NULLS(TEXT),
                                "actor": NULLS(ANCHOR), "actor_name": NULLS(TEXT),
                                "approved_by": NULLS(ANCHOR), "approver_name": NULLS(TEXT),
                                "reasons": arr(TEXT, 50), "revision": {"type": "integer"}, "change_id": NULLS(ID)},
                 "additionalProperties": True},
    "Changes": obj({"pending": arr(ref("PendingChange")), "log": arr(ref("LogEntry"))}),
    "PersonKey": obj({"key_id": ID, "public_key": TEXT, "ssh_key": NULLS({"type": "string", "maxLength": 900}), "at": TIME,
                      "credential_id": NULLS({"type": "string", "maxLength": 400}),
                      "active": {"type": "boolean"}}),
    "RelayItem": obj({"relay_id": ID, "edge": ID, "key_id": ID, "purpose": TEXT, "created": TIME, "expires": NULLS(TIME),
                      "taken": NULLS(TIME)}),
    "RelayTaken": obj({"relay_id": ID, "key_id": ID, "purpose": TEXT,
                       "envelope": d(obj({"format": {"const": "kc-relay-v1"}, "epk": TEXT, "nonce": TEXT,
                                          "ct": {"type": "string", "maxLength": 8192}, "context": TEXT}),
                                     "X25519 + HKDF-SHA256 + AES-256-GCM to your person key (keyclerk/relay.py)")}),
    "SignedCeiling": obj({"ceiling": d(obj({"bytes": {"type": "string", "maxLength": 65536},
                                            "signature": {"type": "string", "pattern": "^[0-9a-f]{128}$"},
                                            "key": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                                            "key_id": {"type": "string", "pattern": "^[0-9a-f]{16}$"}},
                                           ["bytes", "signature", "key", "key_id"]),
                                       "kc-edge-ceiling-v2: the ceiling sealed by the officer (python -m keyclerk.edge_cli seal); "
                                       "the bundle carries these bytes as they are (amendment 0014d)")}, ["ceiling"]),
    "ChangeResult": obj({"change_id": ID, "outcome": {"enum": ["applied", "pending", "refused", "withdrawn"]},
                         "summary": TEXT, "reasons": arr(TEXT, 50), "records": {"type": "object"},
                         "revision": {"type": "integer"}, "next": NEXT,
                         "warnings": d(arr(TEXT, 20), "what the change will not do as one may expect (issue 52: an edge's ceiling)")},
                        ["change_id", "outcome", "summary", "reasons", "records", "revision"]),
    "SignIn": obj({"redirect": d({"type": "string", "pattern": "^https?://", "maxLength": 4096}, "go here to sign in and approve")}),
    "Statement": obj({"change_id": ID, "nonce": d({"type": "string", "maxLength": 64}, "the OIDC nonce to sign in with"),
                      "summary": TEXT,
                      "records": arr(ID, 20), "by": ANCHOR,
                      "required": d({"type": "boolean"}, "whether this desk accepts an approval only with a proof"),
                      "purpose": d({"enum": ["approval", "proposal"]},
                                   "approval, or proposal: the proposer signs their own high-risk change (decision 0015)")}),
    "PhoneLink": obj({"change_id": ID, "url": d({"type": "string", "maxLength": 2048}, "open it on the other device"),
                      "qr": d({"type": "string", "pattern": "^/approve-qr/", "maxLength": 2048}, "the same link as a QR image, on this desk"),
                      "expires_at": TIME}),
    "ApproveRequest": obj({"proof": d({"type": "string", "maxLength": 16384},
                                      "the ID token the broker issued after a fresh sign-in with the statement's nonce")}, []),
    "Preview": obj({"outcome": {"enum": ["applied", "pending", "refused"]}, "summary": TEXT, "reasons": arr(TEXT, 50),
                    "records": {"type": "object"}, "revision": {"type": "integer"}, "next": NEXT}),
    # issue #21: a request taken in from the lobby (decision 0036), as its deciders see it in a list
    "LobbyRequest": obj({
        "reference": {"type": "string", "pattern": "^r-[0-9a-f]{16}$"},
        "kind": {"enum": ["access", "data_protection", "partner_report"]},
        "entry": TEXT, "about": TEXT,
        "state": {"enum": ["new", "open", "refused", "accepted", "done", "withdrawn"]},
        "received_at": TIME, "due": NULLS(TIME), "late": {"type": "boolean"},
        "flags": arr({"enum": ["organisation_unknown", "sender_domain_mismatch", "entry_unknown", "route_unknown"]}, 10),
        "owner": d({"enum": ["team", "dpo", "contact"]}, "who owns it: the entry's team, the data-protection group, "
                   "or the partner organisation's contact"),
        "reminded": {"type": "boolean"}}),
    "LobbyDecision": obj({"outcome": d({"enum": ["refuse", "accept", "done"]}, "refuse or accept an access request, "
                                       "then mark it done once its access is set up; mark a data-protection request "
                                       "or a partner report done once handled"),
                          "text": d(TEXT, "words for the requester's status page, in their language; required to refuse")},
                         ["outcome"]),
    "Migration": obj({
        "to_make": arr(obj({"person": TEXT, "kind": TEXT, "organisation": TEXT, "end": TIME, "keeps": arr(ID, 1000)}),
                       100000),
        "needs_person": arr(obj({"anchor": ANCHOR, "leases": arr(ID, 1000)}), 100000),
        "refused": arr(obj({"lease": ID, "why": TEXT}), 100000),
        "unconfirmed": arr(obj({"engagement": ID, "person": NULLS(TEXT), "kind": TEXT, "organisation": TEXT,
                                "end": NULLS(TIME)}), 100000)}),
    "Broker": obj({"revision": {"type": "integer"}, "observed": {"type": "integer"},
                   "runs": arr({"type": "object"}, 20), "log_intact": {"type": "boolean"},
                   "manual_changes": arr(obj({"at": NULLS(TEXT), "group": TEXT, "member": TEXT, "member_name": NULLS(TEXT),
                                              "by": TEXT, "client": TEXT}), 50),
                   # privileged roles granted in the broker around KeyClerk (decision 0030 point 3): for the security
                   # officer, a viewer and the root; empty for a group manager
                   "console_grants": arr({"type": "object", "properties": {"at": NULLS(TEXT), "roles": arr(TEXT, 20)}},
                                         50)}),
}

DAYS = {"type": "integer", "minimum": 1, "maximum": 3650}
# #18, #29: a high-availability edge's second node and its site key, sent with an enrolment or a rotation
HEX64 = {"type": "string", "pattern": "^[0-9a-fA-F]{64}$"}
HA_EDGE = {
    "node2": d(obj({"enrolment_key": HEX64, "unlock_key": {"type": "string", "pattern": "^[A-Za-z0-9_-]{87}$"},
                    "tpm": obj({"ek_public": TEXT, "ek_sha256": {"type": "string", "maxLength": 64},
                                "ak_public": TEXT, "pcr_baseline": {"type": "object"},
                                "ek_cert": {"type": "string", "maxLength": 16384}},
                               ["ek_public", "ek_sha256", "ak_public", "pcr_baseline"])}, ["enrolment_key"]),
               "the second node of a high-availability edge (decision 0031): its enrolment key, unlock key and TPM"),
    "site_key": d(HEX64, "the site key's Ed25519 public key, hex (decision 0027); needs site_pin"),
    "site_pin": d(obj({"bytes": {"type": "string", "maxLength": 4096},
                       "signatures": {**arr(obj({"key": {"type": "string", "maxLength": 200},
                                                 "key_id": {"type": "string", "maxLength": 200},
                                                 "signature": {"type": "string", "maxLength": 200}},
                                                ["key", "key_id", "signature"]), 2), "minItems": 2}},
                      ["bytes", "signatures"]),
                  "the kc-edge-site-pin-v1 statement the site key and the officer cosigned (edge_cli site-pin)"),
}
REQ = {
    "add_member": d(obj({"action": {"const": "add_member"}, "group": d(ID, "the group to add to (you need the members power over it)"),
                         "anchor": d(ANCHOR, "the person, by anchor"),
                         "days": d(DAYS, "how long; at most what your delegation allows")}, ["action", "group", "anchor"]),
                    "Add a person to a group"),
    "include_group": d(obj({"action": {"const": "include_group"}, "group": d(ID, "the group that includes (the includes power)"),
                            "include": d(ID, "the group whose members join it; its manager's key may be needed"),
                            "days": d(DAYS, "how long")}, ["action", "group", "include"]),
                       "Nest a group in another"),
    "end_membership": d(obj({"action": {"const": "end_membership"}, "membership_id": d(ID, "the membership to end"),
                             "reason": d(TEXT, "why; kept in the records (3 characters or more)")},
                            ["action", "membership_id", "reason"]),
                        "End a membership or a nesting"),
    "create_group": d(obj({"action": {"const": "create_group"}, "parent": d(ID, "the group to create it under (the subgroups power)"),
                           "group_id": d({"type": "string", "pattern": "^[a-z0-9][a-z0-9-]{1,62}$"}, "lower case letters, digits and dashes"),
                           "max_risk": d(RISK, "its class; not above your delegation's"),
                           "description": d(TEXT, "one line")}, ["action", "parent", "group_id"]),
                      "Create a subgroup"),
    "delegate": d(obj({"action": {"const": "delegate"}, "group": d(ID, "the subtree you hand on (the delegate power)"),
                       "delegate": d(ANCHOR, "who receives it"),
                       "powers": d({"type": "array", "items": POWER, "minItems": 1, "maxItems": 5, "uniqueItems": True},
                                   "a subset of your own powers"),
                       "max_risk": d(RISK, "the highest class they may act on; not above yours"),
                       "max_membership_days": d(DAYS, "the longest membership they may grant"),
                       "depth_left": d({"type": "integer", "minimum": 0, "maximum": 5}, "how many times they may delegate again"),
                       "days": d(DAYS, "how long the delegation lasts")}, ["action", "group", "delegate", "powers"]),
                  "Delegate part of what you hold"),
    "end_delegation": d(obj({"action": {"const": "end_delegation"}, "delegation_id": d(ID, "the delegation to end"),
                             "mode": d({"enum": ["retire", "revoke"]}, "retire: orderly, with a grace period; revoke: for cause"),
                             "reason": d(TEXT, "why; kept in the records")}, ["action", "delegation_id", "reason"]),
                        "End a delegation"),
    "appoint_approver": d(obj({"action": {"const": "appoint_approver"}, "anchor": d(ANCHOR, "who may give second keys"),
                               "days": d(DAYS, "how long; at most the configured maximum"),
                               "reason": d(TEXT, "why; kept in the records")}, ["action", "anchor", "reason"]),
                          "Appoint a named approver (the root; waits for the security officer's key)"),
    "end_approver": d(obj({"action": {"const": "end_approver"}, "approver_id": d(ID, "the appointment to end"),
                           "reason": d(TEXT, "why; kept in the records")}, ["action", "approver_id", "reason"]),
                      "End a named approver's appointment (the root or the security officer)"),
    "create_pool": d(obj({"action": {"const": "create_pool"}, "group": d(ID, "the group a seat gives (the members power)"),
                          "organisation": d({"type": "string", "maxLength": 300},
                                            "a connected organisation's issuer; the manager's organisation when absent"),
                          "manager": d(ANCHOR, "the partner's account manager, a person of that organisation"),
                          "size": d({"type": "integer", "minimum": 1, "maximum": 500}, "seats in the pool"),
                          "title": d({"type": "string", "maxLength": 80}, "the application's name as the partner sees it"),
                          "max_seat_days": d(DAYS, "the longest a seat runs; at most your delegation's"),
                          "days": d(DAYS, "how long the pool lasts"),
                          "cool_down_hours": d({"type": "integer", "minimum": 0}, "a freed seat waits this long (24)"),
                          "reassign_cap": d({"type": "integer", "minimum": 0}, "seats given in 30 days beyond the size (3)"),
                          "confirm_every_days": d({"type": "integer", "minimum": 7}, "the list is confirmed this often (90)"),
                          "confirm_grace_days": d({"type": "integer", "minimum": 0}, "then access ends after this (7)")},
                         ["action", "group", "manager", "size"]),
                     "Give a partner's account manager a pool of seats (decision 0035 D3)"),
    "assign_seat": d(obj({"action": {"const": "assign_seat"}, "pool": d(ID, "your pool"),
                          "anchor": d(ANCHOR, "a colleague of your organisation"),
                          "days": d(DAYS, "how long; at most the pool's longest seat")}, ["action", "pool", "anchor"]),
                     "Give a colleague a seat (the manager or a deputy; above the low class it waits for the sponsor)"),
    "unassign_seat": d(obj({"action": {"const": "unassign_seat"}, "membership_id": d(ID, "the seat to end"),
                            "reason": d(TEXT, "optional; kept in the records")}, ["action", "membership_id"]),
                       "End a colleague's access at once: a leaver report; the seat cools down"),
    "name_deputy": d(obj({"action": {"const": "name_deputy"}, "pool": d(ID, "your pool"),
                          "anchor": d(ANCHOR, "a colleague who acts in their own name as your deputy")},
                         ["action", "pool", "anchor"]),
                     "Name a deputy (the manager only)"),
    "remove_deputy": d(obj({"action": {"const": "remove_deputy"}, "deputy_id": d(ID, "the deputy to remove"),
                            "reason": d(TEXT, "optional; kept in the records")}, ["action", "deputy_id"]),
                       "Remove a deputy (the manager or the sponsor); they keep their own seat"),
    "confirm_pool": d(obj({"action": {"const": "confirm_pool"}, "pool": d(ID, "your pool")}, ["action", "pool"]),
                      "Confirm the list: these people still work for us and still need it (every 90 days)"),
    "migrate_engagements": d(obj({"action": {"const": "migrate_engagements"}}, ["action"]),
                             "Make the next batch of migrated engagements (the root; decision 0038 point 26): each "
                             "unconfirmed, giving no power until confirmed"),
    "confirm_engagement": d(obj({"action": {"const": "confirm_engagement"}, "engagement": d(ID, "the migrated engagement")},
                                ["action", "engagement"]),
                            "Confirm a migrated engagement (the root, or a holder of a confirmed internal engagement; "
                            "never its own person)"),
    "end_engagement": d(obj({"action": {"const": "end_engagement"}, "engagement": d(ID, "the engagement to end"),
                             "reason": d(TEXT, "why it ends; kept as a note outside the log (3 characters or more)")},
                            ["action", "engagement", "reason"]),
                        "End an engagement now (the root, the security officer, its sponsor, or its own person): what "
                        "rests on it ends with it"),
    "review_membership": d(obj({"action": {"const": "review_membership"}, "membership_id": d(ID, "the membership to keep"),
                                "reason": d(TEXT, "why it stays; kept in the records (3 characters or more)")},
                               ["action", "membership_id", "reason"]),
                           "Keep a membership after its review (its group's owner or a named parent principal; a revoke "
                           "is end_membership)"),
    "exclude_edges": d(obj({"action": {"const": "exclude_edges"},
                            "edges": d({"type": "array", "items": ID, "minItems": 2, "maxItems": 20, "uniqueItems": True},
                                       "two to twenty edges a person may be on only one of at a time"),
                            "reason": d(TEXT, "why; kept in the records (3 characters or more)")},
                           ["action", "edges", "reason"]),
                       "Set a cross-edge exclusion (the root or the security officer)"),
    "accept_invitation": d(obj({"action": {"const": "accept_invitation"},
                                "engagement": d(ID, "the engagement you were invited to")}, ["action", "engagement"]),
                           "Accept an engagement you were invited to, once, before its accept-by date, with a second "
                           "factor at the sign-in (decision 0038)"),
    "invite": d(obj({"action": {"const": "invite"}, "request": d(ID, "the accepted lobby access request (its reference)"),
                     "kind": d(ID, "an outside engagement kind: contractor, partner_staff, visitor, ..."),
                     "organisation": d(TEXT, "the connected organisation's issuer, or individual (or empty)"),
                     "start": d(TIME, "optional; now when left out"), "end": d(TIME, "when the engagement ends"),
                     "self_registration": d({"type": "boolean"}, "an individual only: an account made at the home "
                                                                  "itself may accept it")},
                    ["action", "request", "kind", "end"]),
                "Propose an invitation for an accepted lobby request, as its sponsor (decision 0042)"),
    "approve_invitation": d(obj({"action": {"const": "approve_invitation"}, "invitation": d(ID, "the invitation")},
                                ["action", "invitation"]),
                            "Approve an invitation (a manager of the entry's group, never its sponsor): a new link and "
                            "code each time"),
    "redeem_invitation": d(obj({"action": {"const": "redeem_invitation"}, "invitation": d(ID, "from the link"),
                                "token": d({"type": "string", "maxLength": 200}, "from the link's fragment"),
                                "code": d({"type": "string", "maxLength": 20}, "the code your sponsor gave you")},
                               ["action", "invitation", "token", "code"]),
                           "Accept your invitation, signed in at the home (through your organisation's sign-in when it "
                           "names one)"),
    "confirm_redemption": d(obj({"action": {"const": "confirm_redemption"}, "invitation": d(ID, "the invitation"),
                                 "code": d({"type": "string", "maxLength": 20}, "the code, which the sponsor holds")},
                                ["action", "invitation", "code"]),
                            "Confirm a person whose sign-in carried no verified address (the sponsor, after a call)"),
    "cancel_invitation": d(obj({"action": {"const": "cancel_invitation"}, "invitation": d(ID, "the invitation"),
                                "reason": d(TEXT, "optional; kept as a note")}, ["action", "invitation"]),
                           "Cancel a pending invitation (its sponsor, a manager of the entry's group or the root)"),
    "renew_engagement": d(obj({"action": {"const": "renew_engagement"}, "engagement": d(ID, "the engagement"),
                               "end": d(TIME, "the new end, later than the current one")},
                              ["action", "engagement", "end"]),
                          "Renew an engagement (the sponsor; after the escalation point, once, their deputy or the "
                          "root; decision 0043)"),
    "name_sponsor_deputy": d(obj({"action": {"const": "name_sponsor_deputy"},
                                  "deputy": d(ANCHOR, "another person who may sponsor"),
                                  "end": d(TIME, "when the deputy ends; within 366 days")},
                                 ["action", "deputy", "end"]),
                             "Name your deputy for engagement reviews (the sponsor)"),
    "end_sponsor_deputy": d(obj({"action": {"const": "end_sponsor_deputy"}, "deputy_id": d(ID, "the deputy record"),
                                 "reason": d(TEXT, "optional; kept as a note")}, ["action", "deputy_id"]),
                            "End a sponsor's deputy (the sponsor who named them, or the root)"),
    "end_pool": d(obj({"action": {"const": "end_pool"}, "pool": d(ID, "the pool to end"),
                       "reason": d(TEXT, "optional; kept in the records")}, ["action", "pool"]),
                  "End a pool (its sponsor or the root holder): every seat's access ends with it"),
    "register_visit": d(obj({
        "action": {"const": "register_visit"}, "place": d(ID, "the place visited (a site or a place within one)"),
        "host": d(ANCHOR, "who receives the guest, someone of the tenant; you when absent"),
        "organiser": d(ANCHOR, "who organised it; you when absent"), "purpose": d(TEXT, "one line"),
        "start": d(TIME, "the meeting starts"), "end": d(TIME, "the meeting ends; the visit opens and closes around it by policy"),
        "zones": d(arr(ID, 10), "zones asked for (a Restricted zone needs a RESTRICTED badge)"),
        "escorts": d(arr(ANCHOR, 20), "staff who accompany guests that may not walk unescorted"),
        "delegation": d(obj({"name": {"type": "string", "maxLength": 80}, "organisation": {"type": "string", "maxLength": 80},
                             "contact": {"type": "string", "maxLength": 120}}, ["name"]), "optional: the group they come as"),
        "attendees": d(arr(obj({"anchor": d(ANCHOR, "a registered person"),
                                "name": d({"type": "string", "maxLength": 80}, "someone invited by name, not registered yet"),
                                "unregistered": d({"type": "boolean"}, "a companion without identity, with a label"),
                                "label": {"type": "string", "maxLength": 60}, "organisation": {"type": "string", "maxLength": 80},
                                "expected": d(TIME, "when they are expected, inside the visit window"),
                                "escort": d(ANCHOR, "who accompanies them"),
                                "kit": d(arr(obj({"class": d({"type": "string", "maxLength": 40}, "a kit class from the policy"),
                                                  "count": {"type": "integer", "minimum": 1, "maximum": 50},
                                                  "note": {"type": "string", "maxLength": 80}}, ["class"]), 20),
                                         "what they bring")}, []), 60),
                       "one per person, each arriving when and how they like; they become P1, P2, ..."),
        "vehicles": d(arr(obj({"plate": d({"type": "string", "maxLength": 20}, "kept only as a keyed digest and its last three characters"),
                               "make": {"type": "string", "maxLength": 40}, "model": {"type": "string", "maxLength": 40},
                               "colour": {"type": "string", "maxLength": 30},
                               "driver": d({"type": ["integer", "string"]}, "the driver's position (1) or id (P1), a registered attendee")},
                              ["plate"]), 10), "vehicles announced beforehand (optional)")},
        ["action", "place", "purpose", "start", "end", "attendees"]), "Register a visit (the host or the organiser)"),
    "record_entry": d(obj({"action": {"const": "record_entry"}, "visit_id": d(ID, "the visit"), "party": d(ID, "P1, P2, ..."),
                           "presented": d({"enum": ["qr", "visitor-badge", "restricted-badge", "none"]}, "what the party showed"),
                           "vehicle": d({"type": "boolean"}, "drives a vehicle in (a registered attendee only)"),
                           "vehicle_id": d(ID, "the announced vehicle they drive in (K1, ...)"),
                           "plate": d({"type": "string", "maxLength": 20}, "or the plate typed at the gate; kept only as a keyed digest"),
                           "zone": d(ID, "the zone entered, when not the site itself"),
                           "token": d({"type": "string", "maxLength": 400},
                                      "the scanned QR code; it names the visit and party, and is checked online"),
                           "checkpoint": d({"type": "string", "maxLength": 80}, "where (a gate, a reception desk)")},
                          ["action"]),
                      "Record an entry at a checkpoint (the front office): the visit and party, or the scanned code; "
                      "the entry policy decides"),
    "acknowledge_arrival": d(obj({"action": {"const": "acknowledge_arrival"}, "visit_id": d(ID, "the visit"), "party": d(ID, "P1, P2, ...")},
                                 ["action", "visit_id", "party"]), "Acknowledge a guest's arrival (the host or organiser)"),
    "confirm_guest": d(obj({"action": {"const": "confirm_guest"}, "visit_id": d(ID, "the visit"), "party": d(ID, "P1, P2, ...")}, ["action", "visit_id", "party"]),
                       "Confirm the guest is with you (the host or organiser), before the timer suspends them"),
    "add_attendee": d(obj({"action": {"const": "add_attendee"}, "visit_id": d(ID, "the visit"),
                           "attendee": d(obj({"anchor": ANCHOR, "name": {"type": "string", "maxLength": 80},
                                              "unregistered": {"type": "boolean"}, "label": {"type": "string", "maxLength": 60},
                                              "organisation": {"type": "string", "maxLength": 80}, "escort": ANCHOR}, []),
                                         "an anchor, a name, or unregistered with a label")},
                          ["action", "visit_id", "attendee"]),
                      "Add someone not on the list (the host, the organiser or the front office)"),
    "register_on_site": d(obj({"action": {"const": "register_on_site"}, "visit_id": d(ID, "the visit"),
                               "party": d(ID, "P1, P2, ..."), "anchor": d(ANCHOR, "their account after self-registering")},
                              ["action", "visit_id", "party", "anchor"]),
                          "Link an invited or unregistered attendee to their account, identity checked at the front office"),
    "issue_qr": d(obj({"action": {"const": "issue_qr"}, "visit_id": d(ID, "the visit"), "party": d(ID, "P1, P2, ...")},
                      ["action", "visit_id", "party"]),
                  "Issue a new QR code to a registered guest; the old one stops working (the guest, host or organiser)"),
    "issue_badge": d(obj({"action": {"const": "issue_badge"}, "visit_id": d(ID, "the visit"), "party": d(ID, "P1, P2, ..."),
                          "kind": d({"enum": ["visitor", "restricted"]}, "visitor (escorted) or RESTRICTED (a second person signs)"),
                          "badge": d({"type": "string", "maxLength": 40}, "the number on the badge; kept only as a keyed digest"),
                          "until": d(TIME, "when it ends; never after the visit closes")},
                         ["action", "visit_id", "party", "kind", "badge"]),
                     "Hand out a badge (the place's front office); a RESTRICTED one waits for a second key"),
    "return_badge": d(obj({"action": {"const": "return_badge"}, "badge_id": d(ID, "the badge handed back")},
                          ["action", "badge_id"]), "Record that a badge was handed back (the front office)"),
    "record_departure": d(obj({"action": {"const": "record_departure"}, "visit_id": d(ID, "the visit"), "party": d(ID, "P1, P2, ...")},
                              ["action", "visit_id", "party"]), "Record that a party left"),
    # decision 0014: edges, person keys, visit leases
    "enrol_edge": d(obj({**HA_EDGE, "action": {"const": "enrol_edge"}, "edge_id": d(ID, "the edge's id"), "name": d(TEXT, "a readable name"),
                         "enrolment_key": d({"type": "string", "pattern": "^[0-9a-f]{64}$"}, "the edge agent's Ed25519 public key, hex"),
                         "officer": d(ANCHOR, "the edge's officer: never the root, the security officer or a privileged member"),
                         "officer_key": d({"type": "string", "pattern": "^[0-9a-f]{64}$"}, "the officer's ceiling-signing public key (a hardware key), hex"),
                         "profile": d({"enum": ["assured", "basic"]}, "the hardware profile claimed; attestation proves it"),
                         "custodians": d(arr(ANCHOR, 10), "the people break-glass halves may be escrowed to (at least two)"),
                         "unlock_key": d({"type": "string", "pattern": "^[A-Za-z0-9_-]{87}$"}, "the edge node's P-256 public key for phoned unlock (kc-unlock-v2), uncompressed SEC1, base64url; in its TPM where it has one"),
                         "unlock_approvers": d(arr(ANCHOR, 20), "who may read an unlock code (never the person unlocked)"),
                         "statement": d(obj({"bytes": {"type": "string", "maxLength": 16384},
                                                 "signatures": arr(obj({"key": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                                                                        "key_id": {"type": "string", "pattern": "^[0-9a-f]{16}$"},
                                                                        "signature": {"type": "string", "pattern": "^[0-9a-f]{128}$"}},
                                                                       ["key", "key_id", "signature"]), 3)}, ["bytes", "signatures"]),
                                           "the kc-edge-officer-v2 statement (purpose enrolment: edge, officer, officer key, the node's enrolment key, unlock key and TPM commitment), signed over the same bytes by the officer and by the edge (amendment 0014d)"),
                         "targets": d(arr(obj({"target": ID, "role": ID, "entitlement": ID,
                                               "max_session_hours": {"type": "integer", "minimum": 1, "maximum": 24}},
                                              ["target", "role", "entitlement"]), 200),
                                      "the bastion targets, each with the role it grants and the entitlement that leads to it"),
                         "reason": d(TEXT, "why; kept in the records")}, ["action", "edge_id", "enrolment_key", "officer", "officer_key", "profile",
                                                                         "statement", "targets"]),
                    "Enrol an edge (the root; waits for the security officer's key)"),
    "enrol_person_key": d(obj({"action": {"const": "enrol_person_key"},
                               "public_key": d({"type": "string", "maxLength": 64}, "the X25519 public key derived from your passkey through PRF, base64url"),
                               "ssh_key": d({"type": "string", "maxLength": 900}, "the ssh-ed25519 public key your hardware key holds"),
                               "credential_id": d({"type": "string", "maxLength": 400}, "the WebAuthn credential id the key came from"),
                               "user_verification": d({"const": True}, "the authenticator verified you (PIN or biometric)"),
                               "attestation": d({"type": "string", "maxLength": 40}, "the attestation format the authenticator gave, if any")},
                              ["action", "public_key", "user_verification"]),
                          "Register your hardware key (yourself; waits for a second key)"),
    "grant_visit_lease": d(obj({"action": {"const": "grant_visit_lease"}, "edge": d(ID, "the assured edge"),
                                "person": d(ANCHOR, "who visits"),
                                "ssh_key": d({"type": "string", "maxLength": 900}, "their registered hardware SSH key"),
                                "targets": d(arr(ID, 20), "targets on that edge"), "from": d(TIME, "when the window opens (default now)"),
                                "hours": d({"type": "integer", "minimum": 1, "maximum": 720}, "the window, at most what edge.rego and the ceiling allow"),
                                "reason": d(TEXT, "why; kept in the records")}, ["action", "edge", "person", "ssh_key", "targets", "hours"]),
                           "Grant a visit lease on an assured edge (waits for a second key)"),
    "end_edge_node": d(obj({"action": {"const": "end_edge_node"}, "edge_id": d(ID, "the edge"),
                            "node_key": d(HEX64, "the node's enrolment key"),
                            "reason": d(TEXT, "optional; kept in the records")}, ["action", "edge_id", "node_key"]),
                       "End one node of an edge, before a repair or when it is not trusted: it stops and wipes "
                       "(decision 0041)"),
    "rotate_edge": d(obj({**HA_EDGE, "action": {"const": "rotate_edge"}, "edge_id": d(ID, "the edge"),
                          "enrolment_key": d({"type": "string", "pattern": "^[0-9a-f]{64}$"}, "the edge's new (or same) enrolment key"),
                          "officer": d(ANCHOR, "the edge's (new or same) officer"),
                          "officer_key": d({"type": "string", "pattern": "^[0-9a-f]{64}$"}, "the officer's (new or same) key"),
                          "unlock_key": d({"type": "string", "pattern": "^[A-Za-z0-9_-]{87}$"}, "the edge node's P-256 public key for phoned unlock (kc-unlock-v2), uncompressed SEC1, base64url; in its TPM where it has one"),
                          "statement": d(obj({"bytes": {"type": "string", "maxLength": 16384},
                                                 "signatures": arr(obj({"key": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                                                                        "key_id": {"type": "string", "pattern": "^[0-9a-f]{16}$"},
                                                                        "signature": {"type": "string", "pattern": "^[0-9a-f]{128}$"}},
                                                                       ["key", "key_id", "signature"]), 3)}, ["bytes", "signatures"]),
                                            "the kc-edge-officer-v2 statement with purpose rotation, signed by the (new) officer and the edge's (new) enrolment key"),
                          "reason": d(TEXT, "why; kept in the records")},
                         ["action", "edge_id", "enrolment_key", "officer", "officer_key", "statement"]),
                     "Rotate an edge's enrolment key or officer (waits for the security officer's key)"),
    "end_edge_record": d(obj({"action": {"const": "end_edge_record"}, "id": d(ID, "an edge, a person key or a visit lease"),
                              "reason": d(TEXT, "why; kept in the records")}, ["action", "id", "reason"]),
                         "End an edge, a person key or a visit lease"),
}
for k, v in REQ.items():
    S["Request_" + k] = v
S["ChangeRequest"] = {"oneOf": [ref("Request_" + k) for k in REQ]}

ERR = {code: {"description": d, "content": {"application/json": {"schema": ref("Error")}}}
       for code, d in (("400", "invalid input"), ("401", "not signed in"), ("403", "not allowed, or the CSRF header is missing"),
                       ("404", "not found"), ("413", "body too large"), ("415", "not JSON"), ("422", "refused"),
                       ("429", "too many requests from one person"), ("503", "busy"))}


S["LobbyRequestDetail"] = obj({**S["LobbyRequest"]["properties"],
                               "address": d(TEXT, "the address whose possession the lobby checked"),
                               "fields": {"type": "object", "additionalProperties": {"type": "string", "maxLength": 2000}},
                               "lang": {"enum": ["en", "nl", "fr"]}, "checked_at": TIME, "method": {"enum": ["code", "link"]},
                               "route": obj({"owner": TEXT, "group": NULLS(ID), "contact": NULLS(ANCHOR), "team": NULLS(ID),
                                             "organisation": NULLS(TEXT)}, ["owner"]),
                               "history": arr(obj({"at": TIME, "what": TEXT, "by": ANCHOR}, ["at", "what"]), 500),
                               "opened_by": NULLS(ANCHOR), "opened_at": NULLS(TIME),
                               "invitation": NULLS(ID)})              # decision 0042: the invitation made from it
S["InvitationCode"] = obj({"invitation": ID, "code": {"type": "string", "pattern": "^[A-Z2-7]{8}$"}, "until": TEXT},
                          ["invitation", "code", "until"])


def op(summary, schema=None, params=(), body=None, codes=("401", "403", "429"), tag="read"):
    codes = tuple(sorted({"400", *codes}))         # any input may be malformed: a 400 is always possible (fuzzing)
    o = {"summary": summary, "tags": [tag], "security": [{"bearer": []}, {"session": []}],
         "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": schema}}},
                       **{c: ERR[c] for c in codes}}}
    if params:
        o["parameters"] = [{"name": p, "in": "path", "required": True, "schema": ANCHOR if p == "anchor" else ID} for p in params]
    if body:
        o["requestBody"] = {"required": True, "content": {"application/json": {"schema": body}}}
    return o


W = ("400", "401", "403", "404", "413", "415", "422", "429", "503")
doc = {
    "openapi": "3.1.0",
    "info": {"title": "KeyClerk API", "version": "1",
             "description": "Everything a KeyClerk front end can see and do. Reads are views over the records, filtered "
                            "by who asks; writes are change requests that the engine applies, holds for a second key, or "
                            "refuses with reasons. A browser session (cookie) sends the CSRF token from /me in the "
                            "X-KeyClerk-CSRF header on every POST; a front end with its own broker client sends a bearer "
                            "token from an allowed client. Errors share one shape."},
    "servers": [{"url": "/api/v1"}],
    "components": {"schemas": S, "securitySchemes": {
        "bearer": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT (RS256, from the broker; azp an allowed client)"},
        "session": {"type": "apiKey", "in": "cookie", "name": "keyclerk_session"},
        "edge": {"type": "apiKey", "in": "header", "name": "KeyClerk-Edge",
                 "description": "edge;unix seconds;nonce;Ed25519 signature hex over kc-edge-request-v1, METHOD, path with query, "
                                "seconds, nonce and the body's sha256, newline-separated (decision 0014; keyclerk/edge.py)"}}},
    "paths": {
        "/me/keys": {"get": op("My registered person keys (decision 0014)", arr(ref("PersonKey")))},
        "/relay": {"get": op("Ciphertexts waiting for me: what they are for and when they expire, never their content",
                              arr(ref("RelayItem")))},
        "/relay/{relay_id}/take": {"post": op("Take a ciphertext once, within 10 minutes of a fresh sign-in; your browser "
                                                 "decrypts it with the key your passkey derives", ref("RelayTaken"), ["relay_id"],
                                                 codes=("401", "403", "404", "429"), tag="change")},
        "/edges": {"get": op("Edges and their state (a viewer, the root, the security officer, or an edge's officer)",
                              arr({"type": "object"}))},
        "/edges/{edge_id}/ceiling": {"post": op("Set an edge's ceiling: the officer's signed data (decision 0014 point 4)",
                                                   {"type": "object"}, ["edge_id"], body=ref("SignedCeiling"), codes=W, tag="change")},
        "/relay/{relay_id}/confirm": {"post": op("Confirm you opened it: a credential is deleted; an escrow half leaves "
                                                 "your inbox but counts only with a fresh sign-in (confirm-sign-in)",
                                                 {"type": "object"}, ["relay_id"], codes=("401", "403", "404", "429"), tag="change")},
        "/me/visit-leases/{lease_id}/carry-sign-in": {"post": op("Start the fresh sign-in that signs one carried visit "
                                                                 "lease (where approval proofs are required): the "
                                                                 "broker URL; the lease file is saved when it returns",
                                                                 {"type": "object"}, ["lease_id"],
                                                                 codes=("401", "403", "404", "422", "429"),
                                                                 tag="change")},
        "/relay/{relay_id}/confirm-sign-in": {"post": op("Start the fresh sign-in that confirms your escrow half (where "
                                                         "approval proofs are required): the broker URL to go to; the "
                                                         "checking signer counts it (0.29 review S2)",
                                                         {"type": "object"}, ["relay_id"], codes=("401", "403", "404", "422", "429"),
                                                         tag="change")},
        "/edge/escrow/{item_id}": {"get": {**op("Whether the checking signer counted both custodians' own sign-ins; forget "
                                                "the value only then",
                                                {"type": "object"}, ["item_id"]), "security": [{"edge": []}], "tags": ["edge"]}},
        "/edge/lease/{lease_id}/email": {"get": {**op("The verified address of a live lease's person, sealed for this "
                                                      "request (edge protocol 1.3); the edge keeps it nowhere",
                                                      {"type": "object"}, ["lease_id"], codes=("401", "404", "429")),
                                                 "security": [{"edge": []}], "tags": ["edge"]}},
        "/edge/time": {"get": {**op("The desk's time for this signed request (edge protocol 1.5): after a reboot the edge "
                                    "anchors its trusted time on it", {"type": "object"}, [], codes=("401",)),
                               "security": [{"edge": []}], "tags": ["edge"]}},
        "/edges/{edge_id}/unlock": {"post": op("Read a phoned-unlock code (an unlock approver of the edge, never the person)",
                                               {"type": "object"}, ["edge_id"], body={"type": "object"}, codes=W, tag="change")},
        "/edges/{edge_id}/unlock-sign-in": {"post": op("Start the fresh sign-in that signs one phoned unlock (where approval "
                                                       "proofs are required): the broker URL to go to; the code is shown "
                                                       "after it", {"type": "object"}, ["edge_id"], body={"type": "object"},
                                                       codes=W, tag="change")},
        "/edges/{edge_id}/unlock-receipt": {"post": op("Note the receipt the person reads back from the node after a "
                                                       "phoned unlock (edge protocol 1.7): {nonce, receipt}; answers "
                                                       "whether it matches the code read, never what it should be",
                                                       {"type": "object"}, ["edge_id"], body={"type": "object"},
                                                       codes=W, tag="change")},
        "/edges/{edge_id}/incidents/{incident_id}/close": {"post": op("Close an edge incident (its officer or the security officer)",
                                                                      {"type": "object"}, ["edge_id", "incident_id"], body={"type": "object"},
                                                                      codes=W, tag="change")},
        "/me/visit-leases": {"get": op("My visit leases on edges", arr({"type": "object"}))},
        "/me/visit-leases/{lease_id}/carried": {"post": op("A carried visit lease for the edge (after a fresh sign-in)",
                                                           {"type": "object"}, ["lease_id"], codes=("401", "403", "404", "422", "429"),
                                                           tag="change")},
        "/edge-key": {"get": {**op("The bundle key's public half, which an edge pins at enrolment (public)", {"type": "object"}),
                               "security": []}},
        "/edge/bundle": {"get": {**op("The signed bundle for the calling edge (decision 0014 point 3)", {"type": "object"}),
                                  "security": [{"edge": []}], "tags": ["edge"]}},
        "/edge/module/{sha256}": {"get": {**op("A policy module the edge's bundle names by hash: fetched once per change "
                                                "and kept by hash; the agent checks the bytes against the hash",
                                                {"type": "object"}, ["sha256"]), "security": [{"edge": []}], "tags": ["edge"]}},
        "/edge/report": {"post": {**op("What the edge applied, its attestation and drift", {"type": "object"}, body={"type": "object"}, codes=W),
                                   "security": [{"edge": []}], "tags": ["edge"]}},
        "/edge/attest/challenge": {"get": {**op("A credential activation challenge for the edge's TPM (decision 0016)",
                                                {"type": "object"}, codes=W), "security": [{"edge": []}], "tags": ["edge"]}},
        "/edge/attest/activate": {"post": {**op("The recovered challenge: the attestation key is in the pinned TPM",
                                                 {"type": "object"}, body={"type": "object"}, codes=W),
                                            "security": [{"edge": []}], "tags": ["edge"]}},
        "/edge/relay": {"post": {**op("A ciphertext for one person key, relayed once", {"type": "object"}, body={"type": "object"}, codes=W),
                                  "security": [{"edge": []}], "tags": ["edge"]}},
        "/edge/escrow": {"post": {**op("A break-glass value as two custodian ciphertexts; a signed acknowledgement",
                                         {"type": "object"}, body={"type": "object"}, codes=W), "security": [{"edge": []}], "tags": ["edge"]}},
        "/edge/incident": {"post": {**op("An incident the edge saw (break-glass used, drift, evidence floor, a lease ended early)", {"type": "object"},
                                           body={"type": "object"}, codes=W), "security": [{"edge": []}], "tags": ["edge"]}},
        "/edge/evidence": {"get": {**op("The evidence chain's head as the desk holds it (after a lost acknowledgement)",
                                        {"type": "object"}), "security": [{"edge": []}], "tags": ["edge"]},
                           "post": {**op("Recording hashes as a chain; a signed acknowledgement up to a sequence", {"type": "object"},
                                           body={"type": "object"}, codes=W), "security": [{"edge": []}], "tags": ["edge"]}},
        "/me": {"get": op("Who I am, what I hold and manage, the CSRF token for a browser session", ref("Me"))},
        "/people": {"get": op("Everyone the records know", arr(ref("Person")))},
        "/people/{anchor}": {"get": op("One person's access and why (yourself; a viewer or the root: anyone)",
                                       ref("PersonAccess"), ["anchor"], codes=("401", "403", "404", "429"))},
        "/people/{anchor}/graph": {"get": {**op("One person's graph at a moment: accounts by identity source, groups, "
                                                "delegations, places and the people around them, as far as you may see "
                                                "(view policy); marks are the changes before and after the moment",
                                                ref("PersonGraph"), ["anchor"], codes=("400", "401", "403", "404", "422", "429")),
                                            "parameters": [{"name": "anchor", "in": "path", "required": True,
                                                            "schema": ANCHOR},
                                                           {"name": "at", "in": "query", "required": False,
                                                            "description": "the moment (RFC 3339); now when absent",
                                                            "schema": {"type": "string", "format": "date-time"}}]}},
        "/groups": {"get": op("The group tree with my powers on each group", arr(ref("Group")))},
        "/groups/{group_id}": {"get": op("A group: members and why, nesting, managers and their chains",
                                         ref("GroupDetail"), ["group_id"], codes=("401", "403", "404", "429"))},
        "/delegations": {"get": op("Every delegation, its chain and state", arr(ref("Delegation")))},
        "/seats": {"get": op("The seat pools you manage, deputise for or sponsor: your own organisation's people only",
                             arr(ref("SeatPool"), 100))},
        "/me/seats": {"get": op("The seats you hold: what each opens, who gave it, whom to ask, when it ends",
                                arr(ref("MySeat"), 200))},
        "/me/reviews": {"get": op("Your deputies for engagement reviews, whom you deputise for, and the renewals due "
                                  "for you now (decision 0043)", ref("MyReviews"))},
        "/me/leases": {"get": op("The leases you hold: what each is for, who sponsors it, when it ends and why (issue #24)",
                                 arr(ref("MyLease"), 200))},
        "/visits": {"get": op("Visits you host, organise, receive at your place's front office, or come on", arr(ref("VisitSummary")))},
        "/visits/{visit_id}": {"get": {**op("One visit at a moment: parties, vehicle, kit, the timeline, what the gate says, "
                                            "what you may record", ref("VisitDetail"), codes=("400", "401", "403", "422", "429")),
                                       "parameters": [{"name": "visit_id", "in": "path", "required": True, "schema": ID},
                                                      {"name": "at", "in": "query", "required": False,
                                                       "description": "the moment (RFC 3339); now when absent",
                                                       "schema": {"type": "string", "format": "date-time"}}]}},
        "/visits/{visit_id}/qr/{party}": {"get": {**op("A guest's current QR code: the code, the link it opens and the image "
                                                       "(the guest, the host or the organiser)",
                                                       obj({"visit_id": ID, "party": ID, "serial": {"type": "integer"},
                                                            "until": TIME, "token": TEXT, "url": TEXT, "image": TEXT}),
                                                       codes=("401", "403", "422", "429")),
                                                  "parameters": [{"name": "visit_id", "in": "path", "required": True, "schema": ID},
                                                                 {"name": "party", "in": "path", "required": True, "schema": ID}]}},
        "/scan/{token}": {"get": {"summary": "The phone scan (no sign-in): may this guest walk unescorted, and until when; "
                                             "checked online now; nothing else is told",
                                  "tags": ["visit"], "security": [],
                                  "parameters": [{"name": "token", "in": "path", "required": True,
                                                  "schema": {"type": "string", "maxLength": 400}}],
                                  "responses": {"200": {"description": "the answer", "content": {"application/json": {"schema":
                                                obj({"unescorted": {"type": "boolean"}, "checked": {"enum": ["online"]},
                                                     "at": TIME, "until": NULLS(TIME)})}}},
                                                "400": ERR["400"], "429": ERR["429"]}}},
        "/qr-key": {"get": {"summary": "The public key visit codes are signed with, for checkpoints that check offline "
                                       "(signature and expiry only; no sign-in)",
                            "tags": ["visit"], "security": [],
                            "responses": {"200": {"description": "the key", "content": {"application/json": {"schema":
                                          obj({"kid": TEXT, "alg": TEXT, "key": TEXT, "format": TEXT})}}}}}},
        "/delegations/tree": {"get": {**op("The delegation tree at a moment: what was handed on, to whom, how deep, "
                                           "until when, as far as you may see (tree policy)", ref("DelegationTree"),
                                           codes=("400", "401", "403", "422", "429")),
                                      "parameters": [{"name": "at", "in": "query", "required": False,
                                                      "description": "the moment (RFC 3339); now when absent",
                                                      "schema": {"type": "string", "format": "date-time"}}]}},
        "/changes": {"get": op("Changes waiting for a key, and the change log", ref("Changes")),
                     "post": op("Request a change: applied, pending (waits for a key) or refused, with reasons",
                                ref("ChangeResult"), body=ref("ChangeRequest"), codes=W, tag="change")},
        "/changes/preview": {"post": op("What a change request would answer, without doing anything: nothing is "
                                        "applied, held or logged", ref("Preview"), body=ref("ChangeRequest"), codes=W, tag="change")},
        "/changes/{change_id}/statement": {"get": op("What my approval of a waiting change must sign: the nonce for a fresh "
                                                     "sign-in at the broker (decision 0006)", ref("Statement"), ["change_id"],
                                                     codes=("401", "403", "422", "429"), tag="change")},
        "/changes/{change_id}/approval-sign-in": {"post": op("Start approving in a browser session on this desk: the answer "
                                                             "names the broker's sign-in to go to (the sign-in signs the change)",
                                                             ref("SignIn"), ["change_id"], codes=W, tag="change")},
        "/changes/{change_id}/phone-link": {"get": op("A short-lived link (and its QR image) to approve this change on "
                                                      "another device, such as a phone: the same signed approval",
                                                      ref("PhoneLink"), ["change_id"], codes=("401", "403", "422", "429"),
                                                      tag="change")},
        "/changes/{change_id}/approve": {"post": op("Add my key to a waiting change; where approvals need proofs, the body "
                                                    "carries the broker's ID token from a fresh sign-in with the statement's "
                                                    "nonce", ref("ChangeResult"), ["change_id"], body=ref("ApproveRequest"),
                                                    codes=W, tag="change")},
        "/changes/{change_id}/withdraw": {"post": op("Withdraw a waiting change (who proposed it, or the root)",
                                                     ref("ChangeResult"), ["change_id"], codes=W, tag="change")},
        "/broker": {"get": op("What the reconciler did with the records: its last runs", ref("Broker"))},
        "/engagements/migration": {"get": op("The engagement migration as it stands (decision 0038 point 26): what it "
                                             "would make, what needs a person record or an issuer first, and what "
                                             "waits for confirmation", ref("Migration"))},
        "/lobby/requests": {"get": op("Lobby requests you decide (issue #21): data-protection first, then by due date",
                                      arr(ref("LobbyRequest")))},
        "/invitations/{id}/code": {"get": op("An invitation's code for its sponsor, shown once and then gone (decision "
                                             "0042): passed on by phone or in person, never by mail",
                                             ref("InvitationCode"), ["id"], codes=("401", "403", "429"), tag="lobby")},
        "/lobby/requests/{reference}/open": {"post": op("Open a lobby request; the first look by one who decides it tells "
                                                         "the requester it is being checked", ref("LobbyRequestDetail"),
                                                         ["reference"], codes=W, tag="lobby")},
        "/lobby/requests/{reference}/decide": {"post": op("Refuse or accept a lobby request, or mark a data-protection "
                                                           "request or a partner report done; the requester's status page "
                                                           "shows the outcome", ref("LobbyRequestDetail"), ["reference"],
                                                           body=ref("LobbyDecision"), codes=W, tag="lobby")},
        "/openapi.json": {"get": {"summary": "This contract (no sign-in needed)", "tags": ["about"], "security": [],
                                  "responses": {"200": {"description": "the OpenAPI document",
                                                        "content": {"application/json": {"schema": {"type": "object"}}}}}}},
    },
}

def render() -> str:
    return json.dumps(doc, indent=1) + "\n"


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        same = OUT.read_text(encoding="utf-8") == render()
        print("contract up to date" if same else "contract differs: run python tools/gen_api_contract.py")
        sys.exit(0 if same else 1)
    OUT.write_text(render(), encoding="utf-8", newline="\n")
    print("paths", len(doc["paths"]), "schemas", len(S))
