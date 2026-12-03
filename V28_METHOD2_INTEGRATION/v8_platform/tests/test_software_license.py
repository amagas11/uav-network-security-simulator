"""Software licenses pin authority, identity, and purpose independently of RF IDs."""

import base64
from copy import deepcopy
from hashlib import sha256
import importlib
import importlib.util

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


@pytest.fixture
def provisioned(core):
    authority = core.LicenseAuthority("copy-test")
    device = core.DeviceIdentity(1)
    authority.register(device)
    license = authority.issue(1, "mission", "1.0", ["NETWORK_JOIN", "MISSION_EXECUTE"], 0, 300)
    return authority, device, license


def test_signed_license_uses_pinned_device_and_authority(provisioned):
    authority, device, license = provisioned
    valid, reason, body = authority.validate(license, 0, "mission", "1.0", "NETWORK_JOIN")
    assert valid and reason == "PASS"
    assert body["device_id"] == 1
    assert body["device_key_id"] == device.key_id
    body["permissions"].clear()
    assert authority.validate(license, 1, "mission", "1.0", "MISSION_EXECUTE")[0]


def test_trust_registration_cannot_be_replaced(core, provisioned):
    authority, device, license = provisioned
    with pytest.raises(ValueError):
        authority.register(core.DeviceIdentity(1))
    assert authority.validate(license, 1, "mission", "1.0", "NETWORK_JOIN")[0]


def test_signature_tampering_is_not_silently_enrolled(provisioned):
    authority, device, license = provisioned
    license["body"]["device_id"] = 2
    assert authority.validate(license, 0, "mission", "1.0", "NETWORK_JOIN")[:2] == (False, "LICENSE_SIGNATURE_INVALID")
    assert authority.public_key(2) is None


@pytest.mark.parametrize("when,reason", [(300, "LICENSE_EXPIRED"), (301, "LICENSE_EXPIRED")])
def test_license_expiration_is_exclusive(provisioned, when, reason):
    authority, device, license = provisioned
    assert authority.validate(license, when, "mission", "1.0", "NETWORK_JOIN")[:2] == (False, reason)


def test_revocation_and_scope_are_enforced(provisioned):
    authority, device, license = provisioned
    assert authority.validate(license, 1, "other", "1.0", "NETWORK_JOIN")[1] == "SOFTWARE_MISMATCH"
    assert authority.validate(license, 1, "mission", "1.0", "UNLICENSED_FEATURE")[1] == "PERMISSION_DENIED"
    authority.revoke(license["body"]["license_id"])
    assert authority.validate(license, 1, "mission", "1.0", "NETWORK_JOIN")[1] == "LICENSE_REVOKED"


def test_foreign_authority_with_same_name_is_untrusted(core, provisioned):
    authority, device, license = provisioned
    other = core.LicenseAuthority("copy-test")
    other.register(device)
    forged = other.issue(1, "mission", "1.0", ["NETWORK_JOIN"], 0, 300)
    assert authority.validate(forged, 0, "mission", "1.0", "NETWORK_JOIN")[1] == "LICENSE_SIGNATURE_INVALID"


@pytest.mark.parametrize("start,end", [(0,0),(2,1),(-1,300),(0,float("nan")),(False,300)])
def test_issuer_rejects_invalid_intervals(core, start, end):
    authority = core.LicenseAuthority("copy-test")
    authority.register(core.DeviceIdentity(1))
    with pytest.raises(ValueError):
        authority.issue(1,"mission","1.0",["NETWORK_JOIN"],start,end)


@pytest.fixture
def core():
    return pytest.importorskip("swarm_sim.software_license")


def test_software_license_core_is_available():
    assert importlib.util.find_spec("swarm_sim.software_license"), "software license core not implemented"


def raw_public(key):
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def test_canonical_is_sorted_compact_json_bytes(core):
    assert core.canonical({"z": [True, None, 1.5], "a": {"b": 2}}) == (
        b'{"a":{"b":2},"z":[true,null,1.5]}'
    )
    assert core.canonical({"b": 2, "a": 1}) == core.canonical({"a": 1, "b": 2})


@pytest.mark.parametrize("value", [float("nan"), float("inf"), -float("inf"),
                                  {"nested": [float("nan")]}, {1: "not a JSON key"},
                                  {"tuple": (1, 2)}, {"set": {1}}, b"bytes", object()])
def test_canonical_rejects_non_json_values(core, value):
    with pytest.raises((ValueError, TypeError)):
        core.canonical(value)


def test_sign_and_verify_accept_public_object_or_raw_bytes(core):
    key = Ed25519PrivateKey.generate()
    body = {"nested": {"permissions": ["NETWORK_JOIN"]}, "device_id": 1}
    document = core.sign_document(key, "AUTH_PROOF", body)
    assert set(document) == {"kind", "body", "signature"}
    assert document["kind"] == "AUTH_PROOF"
    assert len(base64.b64decode(document["signature"], validate=True)) == 64
    for public in (key.public_key(), raw_public(key.public_key())):
        verified = core.verify_document(public, document, "AUTH_PROOF")
        assert verified == body
        assert verified is not document["body"]
        verified["nested"]["permissions"].append("MISSION_EXECUTE")
        assert document["body"]["nested"]["permissions"] == ["NETWORK_JOIN"]


def test_signing_detaches_nested_body_and_mutation_invalidates_signature(core):
    key = Ed25519PrivateKey.generate()
    body = {"nested": {"permissions": ["NETWORK_JOIN"]}}
    document = core.sign_document(key, "AUTH_PROOF", body)
    body["nested"]["permissions"].append("MISSION_EXECUTE")
    assert document["body"]["nested"]["permissions"] == ["NETWORK_JOIN"]
    assert core.verify_document(key.public_key(), document, "AUTH_PROOF") is not None
    document["body"]["nested"]["permissions"].append("MISSION_EXECUTE")
    assert core.verify_document(key.public_key(), document, "AUTH_PROOF") is None


def test_signature_is_bound_to_key_and_document_purpose(core):
    key = Ed25519PrivateKey.generate()
    document = core.sign_document(key, "AUTH_PROOF", {"device_id": 1})
    assert core.verify_document(Ed25519PrivateKey.generate().public_key(), document, "AUTH_PROOF") is None
    assert core.verify_document(key.public_key(), document, "AUTH_RESULT") is None
    document["kind"] = "AUTH_RESULT"
    assert core.verify_document(key.public_key(), document, "AUTH_RESULT") is None
    signature = base64.b64decode(document["signature"])
    assert signature != key.sign(core.canonical(document["body"]))


def test_different_kinds_cannot_alias_through_separators(core):
    key = Ed25519PrivateKey.generate()
    body = {"x": 1}
    first = core.sign_document(key, "AUTH", body)
    second = core.sign_document(key, "AUTH\x00PROOF", body)
    assert first["signature"] != second["signature"]
    second["kind"] = "AUTH"
    assert core.verify_document(key.public_key(), second, "AUTH") is None


@pytest.mark.parametrize("document", [None, [], "not a document", {},
    {"kind": "AUTH_PROOF", "body": {}},
    {"kind": "AUTH_PROOF", "body": [], "signature": "A" * 88},
    {"kind": "AUTH_PROOF", "body": {}, "signature": None},
    {"kind": "AUTH_PROOF", "body": {}, "signature": b"A" * 88},
    {"kind": "AUTH_PROOF", "body": {}, "signature": "!" * 88},
    {"kind": "AUTH_PROOF", "body": {}, "signature": "A" * 100000},
    {"kind": "AUTH_PROOF", "body": {}, "signature": "A" * 87 + "\u2603"},
    {"kind": ["AUTH_PROOF"], "body": {}, "signature": "A" * 88},
    {"kind": "AUTH_PROOF", "body": {"x": float("nan")}, "signature": "A" * 88},
])
def test_verify_rejects_malformed_envelopes_without_raising(core, document):
    assert core.verify_document(Ed25519PrivateKey.generate().public_key(), document, "AUTH_PROOF") is None


def test_verify_rejects_extra_envelope_fields(core):
    key = Ed25519PrivateKey.generate()
    document = core.sign_document(key, "AUTH_PROOF", {})
    document["public_key"] = raw_public(key.public_key())
    assert core.verify_document(key.public_key(), document, "AUTH_PROOF") is None


@pytest.mark.parametrize("public", [None, "key", b"", b"x" * 31, b"x" * 33, [], {}])
def test_verify_rejects_malformed_public_keys(core, public):
    key = Ed25519PrivateKey.generate()
    assert core.verify_document(public, core.sign_document(key, "AUTH_PROOF", {}), "AUTH_PROOF") is None


@pytest.mark.parametrize("kind", [None, 1, "", " ", "x" * 129, "\u2603" * 100])
def test_signing_rejects_invalid_or_oversized_purposes(core, kind):
    with pytest.raises(ValueError):
        core.sign_document(Ed25519PrivateKey.generate(), kind, {})
    assert core.verify_document(b"x" * 32, {}, kind) is None


@pytest.mark.parametrize("body", [None, [], {"x": float("nan")}, {"x": "x" * (1024 * 1024)}])
def test_signing_rejects_invalid_or_oversized_bodies(core, body):
    with pytest.raises(ValueError):
        core.sign_document(Ed25519PrivateKey.generate(), "AUTH_PROOF", body)


def test_verify_bounds_untrusted_body_size_and_recursion(core):
    key = Ed25519PrivateKey.generate()
    cyclic = {}
    cyclic["self"] = cyclic
    for body in ({"x": "x" * (1024 * 1024)}, cyclic):
        document = {"kind": "AUTH_PROOF", "body": body, "signature": "A" * 88}
        assert core.verify_document(key.public_key(), document, "AUTH_PROOF") is None


def test_signing_requires_a_private_key(core):
    with pytest.raises(ValueError):
        core.sign_document(Ed25519PrivateKey.generate().public_key(), "AUTH_PROOF", {})


def test_device_public_identity_is_stable_but_keys_are_random(core):
    first, same_id = core.DeviceIdentity(7), core.DeviceIdentity(7)
    assert first.device_id == 7
    assert first.radio_profile_id == same_id.radio_profile_id == "radio-7"
    assert len(first.public_key_bytes) == 32
    assert first.key_id == sha256(first.public_key_bytes).hexdigest()
    assert first.public_key_bytes != same_id.public_key_bytes
    document = first.sign("AUTH_PROOF", {"device_id": 7})
    assert core.verify_document(first.public_key_bytes, document, "AUTH_PROOF") == {"device_id": 7}
    assert core.verify_document(same_id.public_key_bytes, document, "AUTH_PROOF") is None
    assert not hasattr(first, "private_key")
    assert not hasattr(first, "private_key_bytes")
    assert "private" not in repr(first).lower()
    assert first.public_key_bytes.hex() not in repr(first)


@pytest.mark.parametrize("device_id", [True, False, 0, -1, 1.0, "1", None, [], {}])
def test_device_rejects_invalid_ids(core, device_id):
    with pytest.raises(ValueError):
        core.DeviceIdentity(device_id)


@pytest.mark.parametrize("attribute,value", [("device_id", 2), ("key_id", "other"),
                                           ("radio_profile_id", "radio-2"), ("public_key_bytes", b"x" * 32)])
def test_device_public_binding_is_read_only(core, attribute, value):
    device = core.DeviceIdentity(1)
    with pytest.raises(AttributeError):
        setattr(device, attribute, value)


def test_device_signer_cannot_be_given_another_identity_key(core):
    first, other = core.DeviceIdentity(1), core.DeviceIdentity(2)
    document = first.sign("AUTH_PROOF", {"device_id": other.device_id, "key_id": other.key_id})
    assert core.verify_document(other.public_key_bytes, document, "AUTH_PROOF") is None
    with pytest.raises(TypeError):
        first.sign("AUTH_PROOF", {}, private_key=Ed25519PrivateKey.generate())
