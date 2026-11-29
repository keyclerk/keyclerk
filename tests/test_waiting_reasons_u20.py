# SPDX-License-Identifier: EUPL-1.2
"""U-20: an edge enrolment waited with a delegation's reason ("Elevated or privileged delegations made by the root
need the security officer's agreement"): one catch-all rule answered every reason that needs the security officer's
key. Each now says why it waits in its own words."""
from keyclerk import remedies as R


def test_each_wait_for_the_security_officer_says_its_own_reason():
    enrol = R.match("plant-a: enrolling an edge needs the security officer's key")[0]
    rotate = R.match("ER-1: rotating an edge's keys needs the security officer's key")[0]
    deleg = R.match("D-1: an elevated or privileged root delegation needs the security officer's key")[0]
    assert "edge is enrolled" in enrol and "delegation" not in enrol
    assert "New keys for an edge" in rotate and "delegation" not in rotate
    assert "delegations made by the root" in deleg
    assert len({enrol, rotate, deleg}) == 3
