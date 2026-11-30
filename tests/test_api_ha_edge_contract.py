# SPDX-License-Identifier: EUPL-1.2
"""#29 (from a deployment's spare-takeover walk): an enrolment or rotation of a high-availability edge carries node2,
site_key and site_pin through the HTTP API (the contract refused them before the desk saw them), and a request the
contract refuses is answered with the first error's path and reason, never the request echoed back cut short."""
import json

from test_api import req, server  # noqa: F401 - server is the fixture

STATEMENT = {"bytes": "e30", "signatures": [{"key": "a" * 64, "key_id": "b" * 16, "signature": "c" * 128}]}
ROTATE = {"action": "rotate_edge", "edge_id": "edge-x", "enrolment_key": "d" * 64, "officer": "idp:7c1f-ann",
          "officer_key": "e" * 64, "statement": STATEMENT,
          "node2": {"enrolment_key": "f" * 64}, "site_key": "1" * 64,
          "site_pin": {"bytes": "e30", "signatures": [{"key": "a", "key_id": "b", "signature": "c"},
                                                      {"key": "d", "key_id": "e", "signature": "f"}]}}


def test_a_rotation_with_a_second_node_and_a_site_key_reaches_the_desk(server):
    base, _ = server
    for path in ("/api/v1/changes/preview", "/api/v1/changes"):
        code, _, body = req(base, "POST", path, ROTATE, cookie="ann", csrf="csrf-ann")
        msg = json.loads(body).get("error", {}).get("message", "")
        assert not (code == 400 and "contract" in msg), (path, code, msg)     # the desk judged it, whatever it said


def test_a_refused_request_names_the_first_error_not_the_request(server):
    base, _ = server
    code, _, body = req(base, "POST", "/api/v1/changes", {**ROTATE, "node3": {"enrolment_key": "0" * 64}},
                        cookie="ann", csrf="csrf-ann")
    msg = json.loads(body)["error"]["message"]
    assert code == 400 and "node3" in msg and "Additional properties" in msg and "rotate_edge'" not in msg, msg
    code, _, body = req(base, "POST", "/api/v1/changes", {**ROTATE, "site_key": "zz"}, cookie="ann", csrf="csrf-ann")
    assert code == 400 and "site_key" in json.loads(body)["error"]["message"]
    code, _, body = req(base, "POST", "/api/v1/changes", {"action": "fly"}, cookie="ann", csrf="csrf-ann")
    assert code == 400 and "action" in json.loads(body)["error"]["message"]
