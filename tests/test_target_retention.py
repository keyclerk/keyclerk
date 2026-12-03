# SPDX-License-Identifier: EUPL-1.2
"""Decision 0036 (H13, P2): a target outside the home that holds personal data declares its retention rule and who
answers for it; without one nothing is applied to it. Targets in the home, and targets without personal data, are
unaffected."""
import pytest

from keyclerk.connectors.contract import (Capabilities, MembershipTarget, RetentionMissing, contract_check,
                                          retention_errors)

RULE = {"rule": "accounts deleted 30 days after deprovisioning; logs kept a year", "owner": "dpo@example.org", "days": 30}


class Saas(MembershipTarget):
    def __init__(self, **kw):
        super().__init__(name="saas", caps=Capabilities("target", ("membership",)), data_classes=("personal",),
                         boundary="outside", **kw)
        self.have = set()

    def read_full(self):
        return set(self.have)

    def _apply(self, plan):
        self.have -= set(map(tuple, plan["remove"]))
        self.have |= set(map(tuple, plan["add"]))
        return {"added": plan["add"], "removed": plan["remove"]}


WANT = {("/grants/app", "idp:ann")}


def test_an_outside_target_with_personal_data_and_no_retention_gets_nothing():
    t = Saas()
    assert retention_errors(t) and "declares its retention" in retention_errors(t)[0]
    with pytest.raises(RetentionMissing):
        t.apply(t.plan(WANT, set()), "k1", dry_run=False)
    assert t.have == set()
    assert t.apply(t.plan(WANT, set()), "k1")["retention"]          # a dry run says why it would be refused
    assert contract_check(Saas(), WANT)


def test_with_a_declared_rule_and_owner_it_is_applied():
    t = Saas(retention=RULE)
    assert retention_errors(t) == [] and contract_check(t, WANT) == []
    assert t.describe()["retention"] == RULE and t.describe()["boundary"] == "outside"


@pytest.mark.parametrize("bad, why", [({**RULE, "owner": ""}, "owner"), ({**RULE, "rule": " "}, "rule"),
                                      ({**RULE, "days": -1}, "days"), ({**RULE, "days": True}, "days"),
                                      ({**RULE, "erase": True}, "only")])
def test_a_declaration_names_its_gaps(bad, why):
    assert any(why in e for e in retention_errors(Saas(retention=bad)))


def test_a_home_target_or_one_without_personal_data_needs_none():
    home = Saas()
    home.boundary = "home"
    assert retention_errors(home) == []
    ops = Saas()
    ops.data_classes = ("operational",)
    assert retention_errors(ops) == []
