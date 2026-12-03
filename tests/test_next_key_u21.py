# SPDX-License-Identifier: EUPL-1.2
"""U-21: after the security officer's key, "Who can add the next key" named people while the missing step was the
proposer's own signature, and on a membership for dave the list named dave. Now nobody is listed when only the
proposer's signature is missing (the page names that step), and never a person the change is about."""
from keyclerk import desk as desk_mod
from keyclerk.desk import SIGN_OWN

from test_edges import EVA, FINN, OWNER, desk  # noqa: F401


def test_only_the_proposers_signature_missing_lists_nobody(desk):
    doc = desk.store.load()
    p = {"records": {"memberships": [{"member": {"anchor": FINN}, "group": "finance"}]}, "approvals": [EVA],
         "actor": OWNER, "reasons": [SIGN_OWN]}
    assert desk._waiting_for(doc, p) == []


def test_the_people_a_change_is_about_are_never_listed(desk, monkeypatch):
    doc = desk.store.load()
    monkeypatch.setattr(desk, "_approvers", lambda doc, recs, given, actor: [FINN, EVA])   # the engine would name both
    p = {"records": {"memberships": [{"member": {"anchor": FINN}, "group": "finance"}]}, "approvals": [],
         "actor": OWNER, "reasons": ["a second key"]}
    assert desk._waiting_for(doc, p) == [EVA]


def test_the_subjects_of_each_kind():
    recs = {"memberships": [{"member": {"anchor": "a"}}, {"member": {"group": "g"}}], "delegations": [{"delegate": "b"}],
            "approvers": [{"anchor": "c"}], "person_keys": [{"anchor": "d"}], "edge_visit_leases": [{"person": "e"}]}
    assert desk_mod._subjects(recs) == ["a", "b", "c", "d", "e"]


def test_a_change_waiting_only_for_its_proposer_reminds_the_proposer(desk):
    """0.30 review B8: the reminder goes to the one person who can sign it, not to nobody and the root."""
    from keyclerk.desk import SIGN_OWN as S
    pend = desk.store.pending()
    pend["C-own"] = {"change_id": "C-own", "summary": "x", "action": "add_member", "actor": OWNER, "records": {},
                     "approvals": [EVA], "reasons": [S], "at": desk.clock().strftime("%Y-%m-%dT%H:%M:%SZ")}
    desk.store.save_pending(pend)
    notes = [n for n in desk.remind_pending() if n.get("change_id") == "C-own"]
    assert notes and all(n["approvers"] == [OWNER] for n in notes)


def test_when_the_proposers_own_signature_completes_it_nobody_else_is_listed(desk, monkeypatch):
    """Found in a deployment's run: a root's confirmation pended with a second key and its own signature; the desk
    listed three other people, though the root's own signature applied it. Nobody else is named then."""
    doc = desk.store.load()
    monkeypatch.setattr(desk, "_approvers", lambda doc, recs, given, actor: [FINN, EVA])
    p = {"records": {"memberships": [{"member": {"anchor": FINN}, "group": "finance"}]}, "approvals": [],
         "actor": OWNER, "reasons": ["a second key", SIGN_OWN]}
    monkeypatch.setattr(desk, "_evaluate", lambda doc, add: ("applied", [], doc))         # owner's own key completes it
    assert desk._waiting_for(doc, p) == []
    monkeypatch.setattr(desk, "_evaluate", lambda doc, add: ("pending", ["a second key"], doc))   # it does not
    assert desk._waiting_for(doc, p) == [EVA]
