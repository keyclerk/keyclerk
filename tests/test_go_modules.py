# SPDX-License-Identifier: EUPL-1.2
"""The lobby's Go modules (decision 0036): go vet and go test for go/kccanon and cmd/keyclerk-lobby, so the gate and CI
run them like every other test. Skipped without a Go toolchain, as the custodian's tests are."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
MODULES = ["go/kccanon", "cmd/keyclerk-lobby"]


@pytest.mark.parametrize("module", MODULES)
def test_go_module_vets_and_passes(module):
    if shutil.which("go") is None:
        pytest.skip("no Go toolchain")
    env = {**os.environ, "CGO_ENABLED": "0", "GOFLAGS": "-mod=mod"}
    for cmd in (["go", "vet", "./..."], ["go", "test", "-count=1", "./..."]):
        r = subprocess.run(cmd, cwd=ROOT / module, env=env, capture_output=True, text=True, timeout=600)
        assert r.returncode == 0, f"{' '.join(cmd)} in {module}:\n{r.stdout[-3000:]}\n{r.stderr[-3000:]}"


def test_go_sources_are_formatted():
    if shutil.which("gofmt") is None:
        pytest.skip("no Go toolchain")
    r = subprocess.run(["gofmt", "-l", *MODULES], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0 and r.stdout.strip() == "", f"gofmt -w these:\n{r.stdout}"
