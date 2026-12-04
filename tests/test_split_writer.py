# SPDX-License-Identifier: EUPL-1.2
"""The split writer (measured on Keycloak 26.8.2 with tools/live_keycloak/writer_scope_check.py):
with a group maker, only the maker creates groups, and only when one is needed; the writer changes memberships and its
own state group through the admin API and never creates, renames or deletes a group."""
import pytest
from test_connectors import scim  # noqa: F401

from keyclerk import reconcile as Rc
from keyclerk.connectors.keycloak import KeycloakTarget

GRANT = "/grants/tenant-admin@tenant:t"
OTHER = "/grants/auditor@tenant:t"


def _target(url, made: list):
    def maker():
        made.append(1)
        return "MAKER"
    kc = KeycloakTarget(keycloak=url, realm="t", base=url + "/scim/v2", token="WRITER", admin_token="WRITER",
                        reader_token="READER", maker=maker)
    kc.base = url
    return kc


def test_the_maker_creates_a_marked_group_and_the_writer_adds_the_member(scim):  # noqa: F811
    data, url = scim
    ann = data.add_user("idp:ann")
    made = []
    kc = _target(url, made)
    done = kc.apply(kc.plan({(GRANT, "idp:ann")}, kc.read_full()), "k1", dry_run=False)
    assert done["added"] == [(GRANT, "idp:ann")], done
    g = next(x for x in data.groups.values() if x["displayName"] == "grants:tenant-admin@tenant:t")
    assert g["attributes"] == {"keyclerk.managed": ["true"]} and g["members"] == [{"value": ann}]
    maker_calls = [c for c in data.calls if c[2] == "MAKER"]
    assert maker_calls == [("POST", "/admin/realms/t/groups", "MAKER")]          # one call: create with the marker
    assert ("PUT", f"/admin/realms/t/users/{ann}/groups/{g['id']}", "WRITER") in data.calls
    assert not [c for c in data.calls if c[0] == "PATCH" or (c[0] == "POST" and c[2] == "WRITER")]
    assert made == [1] and kc.maker_uses == 1


def test_the_maker_token_is_never_fetched_when_no_group_is_needed(scim):  # noqa: F811
    data, url = scim
    ann, bob = data.add_user("idp:ann"), data.add_user("idp:bob")
    made = []
    kc = _target(url, made)
    kc.apply(kc.plan({(GRANT, "idp:ann")}, kc.read_full()), "k1", dry_run=False)
    made.clear()
    data.calls.clear()
    kc2 = _target(url, made)
    done = kc2.apply(kc2.plan({(GRANT, "idp:bob")}, kc2.read_full()), "k2", dry_run=False)
    assert done["added"] == [(GRANT, "idp:bob")] and done["removed"] == [(GRANT, "idp:ann")], done
    g = next(x for x in data.groups.values() if x["displayName"] == "grants:tenant-admin@tenant:t")
    assert g["members"] == [{"value": bob}]
    assert made == [] and not [c for c in data.calls if c[2] == "MAKER"]
    assert ("DELETE", f"/admin/realms/t/users/{ann}/groups/{g['id']}", "WRITER") in data.calls


def test_one_maker_token_serves_every_group_of_a_run(scim):  # noqa: F811
    data, url = scim
    data.add_user("idp:ann")
    made = []
    kc = _target(url, made)
    kc.apply(kc.plan({(GRANT, "idp:ann"), (OTHER, "idp:ann")}, kc.read_full()), "k1", dry_run=False)
    assert made == [1] and kc.maker_uses == 2


def test_the_state_group_is_made_by_the_maker_and_updated_by_the_writer(scim):  # noqa: F811
    data, url = scim
    made = []
    kc = _target(url, made)
    kc.set_high_water("rev-1")
    s = next(x for x in data.groups.values() if x["displayName"] == "keyclerk-state")
    assert s["attributes"] == {"keyclerk.managed": ["true"], "keyclerk.revision": ["rev-1"]}
    data.calls.clear()
    kc.set_high_water("rev-2")
    assert s["attributes"]["keyclerk.revision"] == ["rev-2"]
    assert [c for c in data.calls if c[0] == "PUT"] == [("PUT", f"/admin/realms/t/groups/{s['id']}", "WRITER")]
    assert made == [1]


def test_a_group_that_does_not_read_back_marked_is_refused(scim, monkeypatch):  # noqa: F811
    data, url = scim
    data.add_user("idp:ann")
    kc = _target(url, [])
    real = kc._admin

    def strip_marker(path, params=None, method="GET", body=None, write=False, maker=False):
        if method == "POST" and maker:
            body = {**body, "attributes": {}}                # a broker that dropped the attributes
        return real(path, params, method, body, write, maker)

    monkeypatch.setattr(kc, "_admin", strip_marker)
    done = kc.apply(kc.plan({(GRANT, "idp:ann")}, kc.read_full()), "k1", dry_run=False)
    assert not done["added"] and "read back" in done["failed"][0]["why"], done


BASE = ["--config", "c", "--records", "r", "--keycloak", "https://id.example", "--realm", "home", "--state", "s",
        "--secret-file", "w", "--allow-unsigned"]


@pytest.mark.parametrize("extra, ok", [
    ([], True),
    (["--maker-client", "keyclerk-maker", "--maker-secret-file", "m"], True),
    (["--maker-client", "keyclerk-maker", "--maker-key-file", "m"], True),
    (["--maker-client", "keyclerk-maker"], False),
    (["--maker-client", "keyclerk-maker", "--maker-secret-file", "m", "--maker-key-file", "k"], False),
    (["--maker-secret-file", "m"], False),
    (["--maker-client", "keyclerk-reconciler", "--maker-secret-file", "m"], False),     # the writer's own client
    (["--maker-client", "keyclerk-maker", "--maker-key-file", "m", "--assertion-audience", "https://id.example/x"],
     True),
])
def test_the_maker_on_the_command_line(extra, ok):
    if ok:
        Rc.parse(BASE + extra)
    else:
        with pytest.raises(SystemExit):
            Rc.parse(BASE + extra)


def test_the_maker_is_lazy_in_the_reconciler(monkeypatch):
    got = []
    monkeypatch.setattr(Rc, "token", lambda *a, **k: got.append(a) or "T")
    monkeypatch.setattr(Rc, "_secret", lambda p: "s")
    a = Rc.parse(BASE + ["--maker-client", "keyclerk-maker", "--maker-secret-file", "m"])
    fn = Rc._maker(a, None)
    assert got == [] and fn() == "T" and got[0][2] == "keyclerk-maker"
    assert Rc._maker(Rc.parse(BASE), None) is None
