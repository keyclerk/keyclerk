# SPDX-License-Identifier: EUPL-1.2
"""Draft decision 0040, revised after its adversarial review: the properties the placement model derives from
docs/specs/desk-placements.yaml. A change to the spec that moves one of these is a change to the decision."""
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import model_desk_placement as M  # noqa: E402

SPEC = yaml.safe_load(M.SPEC.read_text(encoding="utf-8"))
EXPOSED = ("proxy", "proxy_partner_process", "dmz_desk_push", "dmz_desk_pull")


def props(name, signer="today"):
    return M.properties(SPEC, name, signer)


def test_without_a_partner_desk_nothing_new_is_reachable():
    p = props("none")
    assert p["P-REACH"] == ["broker", "lobby"] and p["P-READ"] == {} and p["P-IN"] == []
    assert p["P-ACT-AS"] == "nobody" and not p["P-STARVE"]


@pytest.mark.parametrize("name", EXPOSED)
def test_until_the_signer_checks_the_actor_a_compromise_acts_as_anyone(name):
    assert props(name)["P-ACT-AS"] == "any actor"                              # review D1, M2, X4
    assert props(name, "proofs_built")["P-ACT-AS"] == "the signed-in partner only"


@pytest.mark.parametrize("name", EXPOSED)
def test_one_instance_for_all_partners_reaches_across_them(name):
    assert props(name)["P-CROSS"]                                              # review D11, M4


def test_behind_a_proxy_a_partner_request_runs_with_the_admin_actions_and_every_record():
    p = props("proxy")
    assert p["P-ADMIN"] and {"all_records", "admin_api", "signer_token"} <= set(p["P-READ"]["proxy"])


def test_a_partner_process_or_desk_reads_only_partner_data():
    for name in ("proxy_partner_process", "dmz_desk_push", "dmz_desk_pull"):
        assert not props(name)["P-ADMIN"]
        assert all(v == ["partner_data"] for v in props(name)["P-READ"].values()), name


def test_only_the_pull_variant_opens_nothing_into_the_home_and_paces_the_signer():
    assert props("dmz_desk_push")["P-IN"] == ["dmz -> signer"]
    p = props("dmz_desk_pull")
    assert p["P-IN"] == [] and p["P-STARVE"] == "paced by the home" and not p["P-DOWN"]


def test_the_broker_signs_in_as_anyone_wherever_it_is_trusted():
    assert "desk" in props("none")["P-FORGE"]                                  # review M3: the baseline too
    assert set(props("dmz_desk_pull")["P-FORGE"]) == {"desk", "partner_desk"}


def test_a_name_that_is_not_a_component_is_refused():
    bad = {**SPEC, "placements": {"x": {"components": {"p": {"zone": "dmz", "opened_by": ["internet"], "holds": [],
                                                            "forwards": ["nowhere"]}}}}}
    with pytest.raises(ValueError, match="nowhere"):
        M.properties(bad, "x", "today")
