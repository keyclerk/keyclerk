# SPDX-License-Identifier: EUPL-1.2
"""The compiled-policy check an image build runs (Containerfile): it passes on a tree with the compiled policies and
names what is missing, with how to compile them, on one without (a git tree since the binaries left it)."""
import shutil

from keyclerk import policy_wasm as P


def test_the_compiled_policies_are_their_records_and_decide():
    assert P.check_compiled() == []
    assert P.main(["--check"]) == 0


def test_a_tree_without_the_compiled_policies_fails_and_says_how_to_compile(tmp_path, monkeypatch, capsys):
    for rec in P.POLICY.glob("*.wasm.build"):
        shutil.copy(rec, tmp_path / rec.name)
    monkeypatch.setattr(P, "POLICY", tmp_path)
    errs = P.check_compiled()
    assert errs and all(e.endswith(".wasm is missing") for e in errs)
    assert P.main(["--check"]) == 1
    assert "build_policy.py --from-records" in capsys.readouterr().err


def test_the_containerfile_runs_the_check():
    from pathlib import Path
    text = (Path(__file__).resolve().parent.parent / "Containerfile").read_text(encoding="utf-8")
    assert "keyclerk.policy_wasm --check" in text
