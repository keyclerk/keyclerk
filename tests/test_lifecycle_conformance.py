# SPDX-License-Identifier: EUPL-1.2
"""Decision 0038 point 30: every reachable state of the lifecycle model, mapped onto the engine's records, derives to
the model's access with keyclerk.lifecycle.derive; a case with a reviewed exception is listed, not compared. The file
is what tools/gen_lifecycle_conformance.py writes now."""
import copy
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from keyclerk import lifecycle as L

ROOT = Path(__file__).resolve().parent.parent
DATA = json.loads((ROOT / "tests" / "conformance" / "lifecycle.json").read_text(encoding="utf-8"))


class _Side:
    def __init__(self, details):
        self.details = details

    def aside_get(self, kind, key):
        return self.details.get(key) if kind == "engagement_details" else None


def test_the_file_is_what_the_generator_writes():
    sys.path.insert(0, str(ROOT / "tools"))
    import gen_lifecycle_conformance as gen
    assert gen.build() == DATA, "run python tools/gen_lifecycle_conformance.py"


def test_the_states_before_an_engagement_are_counted_and_every_engine_state_is_reached():
    assert DATA["counts"]["before_engagement"] > 0 and DATA["counts"]["cases"] == len(DATA["cases"])
    reached = {c["model"]["state"] for c in DATA["cases"]}
    assert {"invited", "active", "recert", "expired", "suspended", "offboarded", "archived"} <= reached, reached


def test_every_case_derives_to_the_models_access():
    wrong, compared = [], 0
    for c in DATA["cases"]:
        if set(c["exceptions"]) - set(DATA["state_only"]):
            continue                                  # a condition the engine does not model yet: listed
        compared += 1
        at = datetime.strptime(c["at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        got = L.derive(c["records"], _Side(c["details"]), "E-1", at)
        if got["access"] != c["model"]["access"]:
            wrong.append((c["name"], c["model"], got["state"], got["reasons"]))
    assert not wrong, f"{len(wrong)} cases differ, first: {wrong[:3]}"
    assert compared >= 400, compared                   # coverage must not quietly shrink


@pytest.mark.parametrize("name", sorted(DATA["exceptions"]))
def test_every_reviewed_exception_says_why_and_is_used(name):
    assert len(DATA["exceptions"][name]) > 20
    assert any(name in c["exceptions"] for c in DATA["cases"])


# --- transitions and counterexamples: the engine judges each step -------------------------------------------------

def _at(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def judge(c) -> tuple[str, dict | None]:
    """The engine's verdict on a case's step ("allowed" or "refused", with why) and what derive gives after it."""
    from keyclerk import engagements as G
    from keyclerk import records as R
    from keyclerk import renewals as RN
    from keyclerk.access_state import suspended
    base = DATA["cases"][c["case"]] if "case" in c else c        # a transition names the state it starts from
    doc, details, ch, at = copy.deepcopy(base["records"]), dict(base["details"]), c["change"], _at(c["at"])
    before = copy.deepcopy(doc)
    for kind, recs in (ch.get("add") or {}).items():
        doc.setdefault(kind, []).extend(copy.deepcopy(recs))
    details.update(ch.get("more_details") or {})
    if ch.get("details") is not None:
        old = details.get("E-1")
        details["E-1"] = ch["details"]
        doc["engagements"] = [{**e, "digest": G.digest(ch["details"])} if e["engagement_id"] == "E-1" else e
                              for e in doc["engagements"]]
    side = _Side(details)
    person = next(e["person"] for e in doc["engagements"] if e["engagement_id"] == "E-1")
    j = c["judge"]
    if j == "activation":
        errs = G.activation_errors(doc, ch["add"]["activations"], details.get, side, at)
    elif j == "lift":
        s1 = next(s for s in doc["suspensions"] if s["suspension_id"] == "S-1")
        s1["lifted"] = ch["lift"]
        errs = ["the suspension still holds"] if suspended(doc, person, at) else []
    elif j == "renewal":
        errs = RN.renewal_errors(doc, side, ch["add"]["engagement_renewals"], at, None, details.get)
    elif j == "details":
        errs = G.detail_transition_errors(old, ch["details"])
    elif j == "deputy":
        errs = RN.deputy_errors(doc, side, ch["add"]["sponsor_deputies"], at)
    elif j == "guard":
        p = person
        m = {"membership_id": "M-1", "group": "g", "member": {"anchor": p}, "engagement": "E-1", "by": p,
             "under": "root", "start": c["at"], "end": c["at"]}
        before = {**before, "engagements": [*before["engagements"], {"engagement_id": "E-2", "person": p,
                                                                      "digest": "0" * 64}], "memberships": [m]}
        after = {**before, "memberships": [{**m, "engagement": "E-2"}]}
        errs = R.guard(before, after)
    elif j == "access":
        if ch.get("records") is not None:
            doc, side, at = ch["records"], _Side(ch["details"]), _at(ch["at"])
        errs = []
    else:
        raise AssertionError(f"unknown judge {j}")
    if errs and j != "access":
        return "refused", {"errors": errs}
    got = L.derive(doc, side, "E-1", at)
    if c["expect"]["verdict"] == "refused" and c.get("to_access") and not got["access"]:
        return "refused", got                         # the broken model grants access; the engine gives none
    return "allowed", got


def test_every_transition_the_model_takes_the_engine_takes_too():
    wrong, compared = [], 0
    for c in DATA["transitions"]:
        if set(c["exceptions"]) - set(DATA["state_only"]):
            continue
        compared += 1
        verdict, got = judge(c)
        if verdict != c["expect"]["verdict"] or verdict == "allowed" and got["access"] != c["expect"]["access"]:
            wrong.append((c["name"], c["expect"], verdict, got))
    assert not wrong, f"{len(wrong)} of {compared} transitions differ, first: {wrong[:2]}"
    assert compared >= 250, compared                   # coverage must not quietly shrink


def test_every_counterexample_the_engine_refuses():
    wrong, compared = [], 0
    for c in DATA["counterexamples"]:
        if c.get("slice") == "later" or set(c.get("exceptions", [])) - set(DATA["state_only"]):
            continue
        compared += 1
        verdict, got = judge(c)
        if verdict != "refused":
            wrong.append((c["name"], c["step"], got))
    assert not wrong, f"{len(wrong)} of {compared} counterexamples are not refused: {wrong[:3]}"
    assert compared >= 12, compared


def test_counterexamples_cover_every_broken_variant_and_the_later_ones_are_counted():
    sys.path.insert(0, str(ROOT / "tools"))
    import model_lifecycle as M
    variants = {bad for bad, _ in M.CASES.values() if bad}
    assert variants <= {c["variant"] for c in DATA["counterexamples"]}
    assert DATA["counts"]["later"] == sum(1 for c in DATA["counterexamples"] if c.get("slice") == "later") >= 2


@pytest.mark.parametrize("name", sorted(DATA["transition_exceptions"]) + sorted(DATA["counter_exceptions"]))
def test_every_step_exception_says_why_and_is_used(name):
    text = {**DATA["transition_exceptions"], **DATA["counter_exceptions"]}[name]
    assert len(text) > 20
    assert any(name in c.get("exceptions", []) for c in DATA["transitions"] + DATA["counterexamples"])


# --- hand-written multi-party cases (point 30): what the one-person model cannot reach ---------------------------
# A pool manager who would hold a seat in her own pool is refused by the engine's self-add rule
# (tests/test_seats.py::test_only_colleagues_of_her_own_organisation_and_never_herself).

def _sponsor_keep():
    c = next(c for c in DATA["transitions"] if c["step"] == "review keeps" and not c["exceptions"])
    assert judge(c)[0] == "allowed"
    base = DATA["cases"][c["case"]]                             # its own copy of the state's records, to change
    out = {**copy.deepcopy(c), "records": copy.deepcopy(base["records"]), "details": copy.deepcopy(base["details"])}
    out.pop("case")
    return out


def test_a_second_sponsor_does_not_renew_anothers_engagement():
    c = copy.deepcopy(_sponsor_keep())
    other = "kc:" + "6" * 32
    c["records"]["persons"].append({"person": other, "anchors": [other]})
    c["change"]["add"]["engagement_renewals"][0]["by"] = other
    verdict, got = judge(c)
    assert verdict == "refused" and any("only the sponsor renews" in e for e in got["errors"]), got


def test_a_suspended_reviewer_renews_nothing():
    c = copy.deepcopy(_sponsor_keep())
    sponsor = c["change"]["add"]["engagement_renewals"][0]["by"]
    c["records"]["suspensions"].append({"suspension_id": "S-9", "anchor": sponsor, "at": c["at"], "by": "kc:" + "3" * 32})
    verdict, got = judge(c)
    assert verdict == "refused" and any("suspended reviewer" in e for e in got["errors"]), got


def test_a_sponsor_does_not_approve_the_invitation_they_sponsor():
    from keyclerk import invitations as I
    s = "kc:" + "2" * 32
    doc = {"invitations": [{"invitation_id": "IV-1", "request": "0" * 64, "group": "partners", "engagement": "E-1",
                            "details": "0" * 64, "by": s, "at": "2027-01-04T00:00:00Z"}],
           "persons": [{"person": s, "anchors": [s]}]}
    app = {"approval_id": "IA-1", "invitation": "IV-1", "by": s, "at": "2027-01-04T01:00:00Z",
           "accept_by": "2027-01-10T00:00:00Z", "code_until": "2027-01-05T00:00:00Z",
           "token_hmac": "a" * 64, "code_hmac": "b" * 64}
    errs = I.approval_errors(doc, [app], _at("2027-01-04T01:00:00Z"))
    assert any("nobody approves an invitation they proposed or sponsor" in e for e in errs), errs


def test_a_conversion_is_a_new_engagement_never_a_changed_kind():
    from keyclerk import engagements as G
    c = _sponsor_keep()
    old = c["details"]["E-1"]
    errs = G.detail_transition_errors(old, {**old, "kind": "employee"})
    assert errs == ["an engagement's kind never changes"], errs
