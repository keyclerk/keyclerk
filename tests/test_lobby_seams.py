# SPDX-License-Identifier: EUPL-1.2
"""Decision 0036: the seam register of the lobby and the homes is well formed, its checker infers what the record lists
as open, and the A3 sheets render from it."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
from check_lobby_seams import findings, load  # noqa: E402

REG = load(ROOT / "docs" / "specs" / "lobby-homes.yaml")


def test_every_seam_names_real_components_a_phase_and_a_status():
    comp = REG["components"]
    ids = [s["id"] for s in REG["seams"]]
    assert len(ids) == len(set(ids))
    for s in REG["seams"]:
        assert s["from"] in comp and s["to"] in comp, s["id"]
        assert s["phase"] in range(1, 7) and s["status"] in {"decided", "draft", "gap", "negative"}, s["id"]
    for step in REG["lifecycle"]:
        assert set(step["seams"]) <= set(ids), step["step"]
    assert set(REG["panels"]) == set(range(1, 7))


def test_the_checker_finds_the_gaps_and_contradictions_the_record_names():
    f = findings(REG)
    gaps = {x["where"] for x in f if x["kind"] == "GAP"}
    assert {"G1", "G3"} <= gaps and "G2" not in gaps          # G2 decided: the lobby's data-protection entry (#21)
    contradictions = {x["where"] for x in f if x["kind"] == "CONTRADICTION"}
    assert "X1 / N26, N27" in contradictions and "L3 / H9" in contradictions


def test_a_forbidden_seam_with_a_live_twin_is_found():
    reg = {**REG, "seams": REG["seams"] + [{**next(s for s in REG["seams"] if s["id"] == "L9"), "id": "Z9",
                                             "status": "draft"}]}
    assert any(x["kind"] == "NEGATIVE" and x["where"] == "L9" for x in findings(reg))


def test_the_sheets_render(tmp_path):
    import render_lobby_a3
    assert render_lobby_a3.main([str(tmp_path)]) == 0
    assert all((tmp_path / f"lobby-homes-a3-{i}.svg").stat().st_size > 10_000 for i in (1, 2, 3))
