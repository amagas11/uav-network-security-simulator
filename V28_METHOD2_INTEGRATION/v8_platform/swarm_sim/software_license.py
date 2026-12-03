"""In-memory, authority-pinned software licenses and device signing identities."""

from __future__ import annotations

import base64
from hashlib import sha256
import json
import math
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


_DOMAIN = b"swarm-sim/signed-document/v1\x00"
_MAX_KIND_BYTES = 128
_MAX_BODY_BYTES = 1024 * 1024


def _check_json(value: object) -> None:
    if type(value) is dict:
        for key, child in value.items():
            if type(key) is not str:
                raise TypeError("JSON object keys must be strings")
            _check_json(child)
    elif type(value) is list:
        for child in value:
            _check_json(child)
    elif value is not None and type(value) not in (str, int, float, bool):
        raise TypeError("Value is not a JSON value")


def canonical(value: object) -> bytes:
    """Encode strict JSON with stable key order and no insignificant whitespace."""
    try:
        _check_json(value)
        return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except RecursionError as exc:
        raise ValueError("JSON nesting is too deep or cyclic") from exc


def _kind_bytes(kind: str) -> bytes:
    if type(kind) is not str or not kind.strip():
        raise ValueError("Document kind must be nonempty text")
    encoded = kind.encode("utf-8")
    if len(encoded) > _MAX_KIND_BYTES:
        raise ValueError("Document kind is too long")
    return encoded


def _body_bytes(body: dict) -> bytes:
    if type(body) is not dict:
        raise ValueError("Document body must be a JSON object")
    encoded = canonical(body)
    if len(encoded) > _MAX_BODY_BYTES:
        raise ValueError("Document body is too large")
    return encoded


def _message(kind: bytes, body: bytes) -> bytes:
    # Length framing prevents kind/body boundary ambiguity, including embedded NULs.
    return _DOMAIN + len(kind).to_bytes(4, "big") + kind + body


def sign_document(private_key: Ed25519PrivateKey, kind: str, body: dict) -> dict:
    """Sign a detached JSON body with a purpose-specific Ed25519 message."""
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("An Ed25519 private key is required")
    try:
        kind_bytes = _kind_bytes(kind)
        body_bytes = _body_bytes(body)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("Invalid signed document") from exc
    return {
        "kind": kind,
        "body": json.loads(body_bytes),
        "signature": base64.b64encode(private_key.sign(_message(kind_bytes, body_bytes))).decode("ascii"),
    }


def verify_document(public_key: Ed25519PublicKey | bytes, document: dict, kind: str) -> dict | None:
    """Return a detached verified body; reject malformed or untrusted envelopes."""
    try:
        kind_bytes = _kind_bytes(kind)
        if type(document) is not dict or set(document) != {"kind", "body", "signature"}:
            return None
        if type(document["kind"]) is not str or document["kind"] != kind:
            return None
        signature = document["signature"]
        if type(signature) is not str or len(signature) != 88:
            return None
        signature_bytes = base64.b64decode(signature, validate=True)
        if len(signature_bytes) != 64:
            return None
        if type(public_key) is bytes:
            public_key = Ed25519PublicKey.from_public_bytes(public_key)
        if not isinstance(public_key, Ed25519PublicKey):
            return None
        body_bytes = _body_bytes(document["body"])
        public_key.verify(signature_bytes, _message(kind_bytes, body_bytes))
        return json.loads(body_bytes)
    except (InvalidSignature, TypeError, ValueError, OverflowError, RecursionError):
        return None


def _positive_device_id(value: object) -> bool:
    return type(value) is int and value > 0


def _public_bytes(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class DeviceIdentity:
    """A randomly provisioned signing key with a public, non-secret RF identifier."""

    __slots__ = ("__device_id", "__private_key")

    def __init__(self, device_id: int):
        if not _positive_device_id(device_id):
            raise ValueError("Device ID must be a positive integer")
        self.__device_id = device_id
        self.__private_key = Ed25519PrivateKey.generate()

    @property
    def device_id(self) -> int:
        return self.__device_id

    @property
    def key_id(self) -> str:
        return sha256(self.public_key_bytes).hexdigest()

    @property
    def radio_profile_id(self) -> str:
        return "radio-" + str(self.device_id)

    @property
    def public_key_bytes(self) -> bytes:
        return _public_bytes(self.__private_key)

    def sign(self, kind: str, body: dict) -> dict:
        return sign_document(self.__private_key, kind, body)

    def __repr__(self) -> str:
        return f"DeviceIdentity(device_id={self.device_id})"


def _text(value):
    return type(value) is str and bool(value.strip()) and len(value) <= 256


def _valid_time(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


class LicenseAuthority:
    """Controlled provisioning and revocation, never an online self-enrollment API."""

    issuer_id = "LAB-AUTHORITY"

    def __init__(self, experiment_id: str):
        if not _text(experiment_id):
            raise ValueError("experiment_id must be nonempty text")
        self.experiment_id = experiment_id
        self.__private_key = Ed25519PrivateKey.generate()
        self.__devices: dict[int, tuple[bytes, str, str]] = {}
        self.__issued: set[str] = set()
        self.__revoked: set[str] = set()

    @property
    def public_key_bytes(self) -> bytes:
        return _public_bytes(self.__private_key)

    def register(self, device: DeviceIdentity) -> None:
        if not isinstance(device, DeviceIdentity):
            raise ValueError("explicit device identity required")
        value = (device.public_key_bytes, device.key_id, device.radio_profile_id)
        previous = self.__devices.get(device.device_id)
        if previous is not None and previous != value:
            raise ValueError("a registered device key cannot be replaced")
        self.__devices[device.device_id] = value

    def public_key(self, device_id: int) -> Ed25519PublicKey | None:
        value = self.__devices.get(device_id) if _positive_device_id(device_id) else None
        return Ed25519PublicKey.from_public_bytes(value[0]) if value else None

    def issue(self, device_id, software_id, software_version, permissions,
              valid_from_s, valid_until_s) -> dict:
        if (not _positive_device_id(device_id) or device_id not in self.__devices
                or not _text(software_id) or not _text(software_version)
                or type(permissions) not in (list, tuple) or not permissions
                or not all(_text(item) for item in permissions)
                or len(permissions) > 32 or len(set(permissions)) != len(permissions)
                or not _valid_time(valid_from_s) or not _valid_time(valid_until_s)
                or valid_from_s >= valid_until_s):
            raise ValueError("invalid controlled license provisioning")
        _, key_id, radio_id = self.__devices[device_id]
        license_id = "license-" + uuid4().hex
        body = dict(license_id=license_id, experiment_id=self.experiment_id,
                    device_id=device_id, device_key_id=key_id, radio_profile_id=radio_id,
                    software_id=software_id, software_version=software_version,
                    permissions=list(permissions), valid_from_s=float(valid_from_s),
                    valid_until_s=float(valid_until_s), issuer_id=self.issuer_id)
        self.__issued.add(license_id)
        return sign_document(self.__private_key, "SOFTWARE_LICENSE", body)

    def revoke(self, license_id: str) -> None:
        if not _text(license_id) or license_id not in self.__issued:
            raise ValueError("unknown license")
        self.__revoked.add(license_id)

    def validate(self, license, now_s, software_id, software_version, permission):
        if not _valid_time(now_s):
            raise ValueError("simulation time must be finite and nonnegative")
        if license is None:
            return False, "LICENSE_MISSING", None
        body = verify_document(self.public_key_bytes, license, "SOFTWARE_LICENSE")
        if body is None:
            return False, "LICENSE_SIGNATURE_INVALID", None
        fields = {"license_id", "experiment_id", "device_id", "device_key_id", "radio_profile_id",
                  "software_id", "software_version", "permissions", "valid_from_s", "valid_until_s", "issuer_id"}
        if (set(body) != fields or not _positive_device_id(body["device_id"])
                or any(not _text(body[key]) for key in fields - {"device_id", "permissions", "valid_from_s", "valid_until_s"})
                or type(body["permissions"]) is not list or not body["permissions"]
                or not all(_text(item) for item in body["permissions"])
                or len(body["permissions"]) > 32
                or len(set(body["permissions"])) != len(body["permissions"])
                or not _valid_time(body["valid_from_s"]) or not _valid_time(body["valid_until_s"])
                or body["valid_from_s"] >= body["valid_until_s"]):
            return False, "LICENSE_INVALID", None
        reason = "PASS"
        if body["experiment_id"] != self.experiment_id:
            reason = "EXPERIMENT_MISMATCH"
        elif body["issuer_id"] != self.issuer_id:
            reason = "LICENSE_SIGNATURE_INVALID"
        elif body["device_id"] not in self.__devices:
            reason = "DEVICE_UNKNOWN"
        elif (body["device_key_id"], body["radio_profile_id"]) != self.__devices[body["device_id"]][1:]:
            reason = "DEVICE_KEY_MISMATCH"
        elif body["software_id"] != software_id or body["software_version"] != software_version:
            reason = "SOFTWARE_MISMATCH"
        elif now_s < body["valid_from_s"]:
            reason = "LICENSE_NOT_YET_VALID"
        elif now_s >= body["valid_until_s"]:
            reason = "LICENSE_EXPIRED"
        elif body["license_id"] in self.__revoked:
            reason = "LICENSE_REVOKED"
        elif permission not in body["permissions"]:
            reason = "PERMISSION_DENIED"
        return reason == "PASS", reason, body if reason == "PASS" else None
