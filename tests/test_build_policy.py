# SPDX-License-Identifier: EUPL-1.2
"""tools/build_policy.py --from-records: a checkout without the compiled modules (the public export) gets them only
when they reproduce the hashes their records name; the edges and the published conformance set pin those hashes."""
import hashlib
import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import build_policy as B  # noqa: E402


@pytest.fixture
def policy(tmp_path, monkeypatch):
    """A copy of the policy folder: sources and records, no modules; compiling returns the committed bytes."""
    shutil.copytree(ROOT / "keyclerk" / "policy", tmp_path / "policy", ignore=shutil.ignore_patterns("*.wasm"))
    shipped = {n: (ROOT / "keyclerk" / "policy" / f"{n}.wasm").read_bytes() for n in B.BUILDS}
    monkeypatch.setattr(B, "POLICY", tmp_path / "policy")
    monkeypatch.setattr(B, "compile_wasm", lambda name, entrypoint: shipped[name])
    return tmp_path / "policy", shipped


def test_modules_that_reproduce_their_records_are_written(policy):
    folder, shipped = policy
    assert B.from_records() == []
    for n in B.BUILDS:
        assert (folder / f"{n}.wasm").read_bytes() == shipped[n]


def test_a_module_that_differs_is_refused_and_never_written(policy, monkeypatch):
    folder, shipped = policy
    monkeypatch.setattr(B, "compile_wasm", lambda name, entrypoint: shipped[name] + (b"x" if name == "edge" else b""))
    errs = B.from_records()
    assert len(errs) == 1 and errs[0].startswith("edge.wasm compiled to") and "tools/fetch_opa.py" in errs[0]
    assert not (folder / "edge.wasm").exists() and (folder / "tree.wasm").exists()


def test_a_changed_source_is_refused(policy):
    folder, _ = policy
    (folder / "tree.rego").write_text((folder / "tree.rego").read_text(encoding="utf-8") + "\n# edited\n", encoding="utf-8")
    assert any(e.startswith("tree.rego changed") for e in B.from_records())


def test_the_records_name_the_pinned_compiler():
    """One OPA everywhere: the records were written by the version tools/fetch_opa.py installs in CI."""
    sys.path.insert(0, str(ROOT / "tools"))
    import fetch_opa
    for n in B.BUILDS:
        rec = json.loads((ROOT / "keyclerk" / "policy" / f"{n}.wasm.build").read_text(encoding="utf-8"))
        assert "v" + rec["opa"] == fetch_opa.VERSION, n
        assert rec["wasm_sha256"] == hashlib.sha256((ROOT / "keyclerk" / "policy" / f"{n}.wasm").read_bytes()).hexdigest()
