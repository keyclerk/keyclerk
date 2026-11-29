# SPDX-License-Identifier: EUPL-1.2
"""0.29.1, found in review before release: a phoned unlock binds to a FIDO hardware key only if the enrolled key IS
one. The type is read from the key's blob (RFC 4251 strings; RFC 8709; OpenSSH PROTOCOL.u2f), never from the line's
label, so a software key enrolled under an sk- label neither enrols nor binds."""
from keyclerk import edge_records as ER
from keyclerk import relay as R

from test_edges import FINN, W, desk  # noqa: F401


def ssh_line(kind: str, *fields: bytes, comment: str = "", blob_kind: str | None = None) -> str:
    """As tools/gen_edge_conformance.py builds its vectors: the type, then the fields, as RFC 4251 strings."""
    import base64
    s = lambda b: len(b).to_bytes(4, "big") + b      # noqa: E731
    blob = s((blob_kind or kind).encode()) + b"".join(s(f) for f in fields)
    return " ".join(x for x in (kind, base64.b64encode(blob).decode(), comment) if x)

ED, SK, EC = "ssh-ed25519", "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com"
SOFT = ssh_line(ED, bytes(range(100, 132)), comment="ann@laptop")
RELABELLED = ssh_line(SK, bytes(range(100, 132)), blob_kind=ED, comment="ann@laptop")


def test_the_type_comes_from_the_blob():
    assert ER.ssh_key_type(SOFT) == ED
    assert ER.ssh_key_type(ssh_line(SK, bytes(32), b"ssh:")) == SK
    assert ER.ssh_key_type(ssh_line(SK, bytes(32), b"ssh:work", comment="a comment with spaces")) == SK
    for bad in (RELABELLED,                                              # a software key with a hardware label
                ssh_line(SK, bytes(32), b"https://example"),             # a WebAuthn credential, not an SSH key
                ssh_line(SK, bytes(31), b"ssh:"),                        # a short key
                ssh_line(ED, bytes(32), b"extra"),                       # trailing bytes
                ssh_line(EC, b"nistp256", b"\x04" + bytes(range(1, 65)), b"ssh:"),   # off the curve
                ssh_line(EC, b"nistp384", bytes(65), b"ssh:"),           # another curve
                SOFT.split()[0] + " " + SOFT.split()[1][:-8]):           # truncated
        assert ER.ssh_key_type(bad) is None, bad
        assert ER.ssh_fingerprint(bad) is None


def test_a_relabelled_software_key_does_not_bind_as_a_hardware_key():
    fp = "SHA256:" + __import__("base64").b64encode(__import__("hashlib").sha256(
        __import__("base64").b64decode(SOFT.split()[1])).digest()).decode().rstrip("=")
    assert ER.ssh_fingerprint(SOFT) == fp
    assert ER.binding_verdict([SOFT], fp, True) == "software_key"
    assert ER.binding_verdict([RELABELLED], fp, True) != "bound"


def test_the_desk_refuses_to_enrol_a_relabelled_software_key(desk):
    r = desk.propose(W(FINN), {"action": "enrol_person_key", "public_key": R.b64e(R.person_key_from_prf(b"\x13" * 32)[1]),
                               "ssh_key": RELABELLED, "user_verification": True})
    assert r["outcome"] == "refused" and any("of the type it names" in x for x in r["reasons"]), r
