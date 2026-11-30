# SPDX-License-Identifier: EUPL-1.2
"""Decision 0038 points 6 and 7 (review C1, N59): an engagement stays and its person never changes; a record names
its engagement once, when it is made, and only its own person's; an engagement's kind, organisation and start never
change, and its end only moves earlier."""
import copy
from pathlib import Path

import yaml

from keyclerk import engagements as G
from keyclerk import records

FIXTURES = Path(__file__).resolve().parent / "fixtures"
ANN, BERT = "idp:7c1f-ann", "idp:91d0-bert"


def _doc():
    doc = yaml.safe_load((FIXTURES / "records.yaml").read_text(encoding="utf-8"))
    doc["engagements"] = [{"engagement_id": "E-aaaaaaaaaaaa", "person": ANN, "digest": "a" * 64},
                          {"engagement_id": "E-bbbbbbbbbbbb", "person": BERT, "digest": "b" * 64}]
    return doc


def _a_membership_of(doc, anchor):
    return next(m for m in doc["memberships"] if (m.get("member") or {}).get("anchor") == anchor)


def test_an_engagement_is_never_deleted_and_its_person_never_changes():
    old = _doc()
    gone = copy.deepcopy(old)
    gone["engagements"] = gone["engagements"][1:]
    assert any("engagement record deleted" in e for e in records._guard_admin(old, gone))
    moved = copy.deepcopy(old)
    moved["engagements"][0]["person"] = BERT
    assert any("person never changes" in e for e in records._guard_admin(old, moved))


def test_a_record_names_its_engagement_once():
    old = _doc()
    m = _a_membership_of(old, ANN)
    added = copy.deepcopy(old)
    _a_membership_of(added, ANN)["engagement"] = "E-aaaaaaaaaaaa"          # added to an existing record
    assert any("set once" in e for e in records._guard_admin(old, added))
    old2 = copy.deepcopy(added)
    swapped = copy.deepcopy(added)
    _a_membership_of(swapped, ANN)["engagement"] = "E-bbbbbbbbbbbb"
    assert any("set once" in e for e in records._guard_admin(old2, swapped))
    assert m.get("engagement") is None


def test_a_record_names_only_its_own_persons_engagement():
    doc = _doc()
    _a_membership_of(doc, ANN)["engagement"] = "E-bbbbbbbbbbbb"            # bert's engagement on ann's membership
    assert any("another person's" in e for e in G.record_errors(doc))
    _a_membership_of(doc, ANN)["engagement"] = "E-cccccccccccc"
    assert any("not in the records" in e for e in G.record_errors(doc))
    _a_membership_of(doc, ANN)["engagement"] = "E-aaaaaaaaaaaa"
    assert G.record_errors(doc) == []


def test_details_keep_kind_organisation_and_start_and_the_end_only_shortens():
    old = {"kind": "contractor", "organisation": "o", "start": "2026-12-01T00:00:00Z", "end": "2027-03-01T00:00:00Z"}
    assert G.detail_transition_errors(old, {**old, "end": "2027-02-01T00:00:00Z"}) == []
    assert G.detail_transition_errors(old, {**old, "end": "2027-06-01T00:00:00Z"})      # lengthened
    assert G.detail_transition_errors(old, {**old, "end": None})                         # made endless
    assert G.detail_transition_errors(old, {**old, "kind": "employee"})                  # visitor to employee, say
    assert G.detail_transition_errors(old, {**old, "start": "2026-01-01T00:00:00Z"})
