"""A license or bearer receipt alone must never grant task execution."""

from copy import deepcopy
from hashlib import sha256
import importlib
import importlib.util

import pytest

from swarm_sim.rff import RffIdentificationResult


@pytest.fixture
def env():
    assert importlib.util.find_spec("swarm_sim.software_authorization"), "authorization service not implemented"
    core = importlib.import_module("swarm_sim.software_license")
    module = importlib.import_module("swarm_sim.software_authorization")
    owner, clone, receiver = [core.DeviceIdentity(i) for i in (1, 2, 3)]
    authority = core.LicenseAuthority("experiment-1")
    for identity in (owner, clone, receiver):
        authority.register(identity)
    license = authority.issue(1, "mission", "1.0", ["NETWORK_JOIN", "MISSION_EXECUTE"], 0, 300)
    service = module.SoftwareAuthorizer(authority, receiver, "mission", "1.0")
    return module, core, owner, clone, receiver, authority, license, service


def rff(claim=1, predicted=1, result="MATCH", quality=.95):
    return RffIdentificationResult(result, predicted, claim, .1, 3., .9, quality, "TEST_OBSERVATION")


def join(env, device=None, result=None):
    module, core, owner, clone, receiver, authority, license, service = env
    request = service.begin(license, 1, 0)
    proof = (device or owner).sign("AUTH_PROOF", request["challenge"]["body"])
    return service.finish(request["request_id"], proof, .1, rff_result=result or rff())


def operation(env, grant, device=None, **changes):
    module, core, owner, clone, receiver, authority, license, service = env
    body = dict(experiment_id="experiment-1", authorization_session_id=grant["authorization_session_id"],
                device_id=1, software_id="mission", verifier_id=3, target_id=3,
                operation_id="command-1", operation_digest=sha256(b"original frame").hexdigest(), counter=1)
    body.update(changes)
    return (device or owner).sign("AUTH_USE", body)


def test_valid_join_returns_authenticated_scoped_session(env):
    module, core, owner, clone, receiver, authority, license, service = env
    result = join(env)
    assert result["authorization_state"] == "AUTHORIZED"
    assert result["key_proof_result"] == "PASS"
    assert result["rff_identity_result"] == "MATCH"
    signed = core.verify_document(receiver.public_key_bytes, result["signed_result"], "AUTH_RESULT")
    assert signed["authorization_session_id"] == result["authorization_session_id"]
    assert signed["expires_at_s"] == pytest.approx(60.1)


def test_copied_license_cannot_prove_original_key(env):
    result = join(env, device=env[3])
    assert result["authorization_state"] == "DENIED"
    assert result["reason_code"] == "PROOF_INVALID"


def test_rff_registered_clone_is_not_a_software_license(env):
    result = env[-1].begin(env[-2], 2, 0)
    assert result["authorization_state"] == "DENIED"
    assert result["reason_code"] == "DEVICE_KEY_MISMATCH"


def test_local_start_rejects_copied_license_but_allows_owner(env):
    module, core, owner, clone, receiver, authority, license, service = env
    assert module.check_local_license(owner, license, authority, 0, "mission", "1.0")["allowed"]
    result = module.check_local_license(clone, license, authority, 0, "mission", "1.0")
    assert not result["allowed"]
    assert result["reason_code"] == "DEVICE_KEY_MISMATCH"


def test_missing_license_never_enrolls_requester(env):
    result = env[-1].begin(None, 2, 0)
    assert result["reason_code"] == "LICENSE_MISSING"
    assert result["authorization_state"] == "DENIED"


@pytest.mark.parametrize("when,reason", [(5., "CHALLENGE_EXPIRED"), (6., "CHALLENGE_EXPIRED")])
def test_expired_challenge_cannot_create_session(env, when, reason):
    service = env[-1]
    request = service.begin(env[-2], 1, 0)
    proof = env[2].sign("AUTH_PROOF", request["challenge"]["body"])
    result = service.finish(request["request_id"], proof, when, rff_result=rff())
    assert result["reason_code"] == reason
    assert result["authorization_session_id"] is None


def test_consumed_proof_cannot_open_second_session(env):
    service = env[-1]
    request = service.begin(env[-2], 1, 0)
    proof = env[2].sign("AUTH_PROOF", request["challenge"]["body"])
    first = service.finish(request["request_id"], proof, .1, rff_result=rff())
    repeated = service.finish(request["request_id"], proof, .2, rff_result=rff())
    assert first["authorization_state"] == "AUTHORIZED"
    assert repeated["reason_code"] == "CHALLENGE_USED"
    assert repeated["authorization_session_id"] is None


def test_altered_challenge_context_is_rejected_even_with_valid_device_signature(env):
    request = env[-1].begin(env[-2], 1, 0)
    body = deepcopy(request["challenge"]["body"])
    body["verifier_id"] = 2
    result = env[-1].finish(request["request_id"], env[2].sign("AUTH_PROOF", body), .1, rff_result=rff())
    assert result["reason_code"] == "PROOF_INVALID"


@pytest.mark.parametrize("observation", [rff(predicted=2, result="MISMATCH"), rff(quality=.1)])
def test_matching_signature_does_not_override_required_rf_evidence(env, observation):
    result = join(env, result=observation)
    assert result["authorization_state"] != "AUTHORIZED"


def test_low_quality_allows_bounded_retry_without_claiming_attack(env):
    service = env[-1]
    request = service.begin(env[-2], 1, 0)
    proof = env[2].sign("AUTH_PROOF", request["challenge"]["body"])
    low = service.finish(request["request_id"], proof, .1, rff_result=rff(result="LOW_QUALITY", predicted=None, quality=.1))
    assert low["authorization_state"] == "AUTH_PENDING"
    assert low["reason_code"] == "RFF_UNVERIFIED"
    good = service.finish(request["request_id"], proof, .2, rff_result=rff())
    assert good["authorization_state"] == "AUTHORIZED"


def test_repeated_unverified_observation_exhausts_proof_attempts(env):
    service = env[-1]
    request = service.begin(env[-2], 1, 0)
    proof = env[2].sign("AUTH_PROOF", request["challenge"]["body"])
    for when in (.1, .2, .3):
        result = service.finish(request["request_id"], proof, when, rff_result=None)
    assert result["authorization_state"] == "DENIED"
    assert result["reason_code"] == "AUTH_ATTEMPTS_EXHAUSTED"


def test_valid_operation_requires_real_signature_and_matching_frame_digest(env):
    grant = join(env)
    proof = operation(env, grant)
    result = env[-1].authorize_operation(grant["authorization_session_id"], proof, 1,
        operation_id="command-1", operation_digest=sha256(b"original frame").hexdigest(), source_id=1, target_id=3)
    assert result["allowed"]


@pytest.mark.parametrize("change", ["clone_key", "changed_frame", "wrong_target", "bearer_only"])
def test_session_receipt_cannot_authorize_other_holder_or_content(env, change):
    grant = join(env)
    proof = operation(env, grant, device=env[3] if change == "clone_key" else None)
    digest = sha256(b"modified frame" if change == "changed_frame" else b"original frame").hexdigest()
    result = env[-1].authorize_operation(grant["authorization_session_id"], None if change == "bearer_only" else proof, 1,
        operation_id="command-1", operation_digest=digest, source_id=1, target_id=2 if change == "wrong_target" else 3)
    assert not result["allowed"]


def test_operation_replay_is_rejected(env):
    grant = join(env)
    proof = operation(env, grant)
    arguments = dict(operation_id="command-1", operation_digest=sha256(b"original frame").hexdigest(), source_id=1, target_id=3)
    assert env[-1].authorize_operation(grant["authorization_session_id"], proof, 1, **arguments)["allowed"]
    assert env[-1].authorize_operation(grant["authorization_session_id"], proof, 2, **arguments)["reason_code"] == "OPERATION_REPLAY"


@pytest.mark.parametrize("change,reason", [("expiry", "SESSION_EXPIRED"), ("revocation", "LICENSE_REVOKED")])
def test_operation_cannot_outlive_session_or_revocation(env, change, reason):
    grant = join(env)
    if change == "revocation":
        env[5].revoke(env[-2]["body"]["license_id"])
    result = env[-1].authorize_operation(grant["authorization_session_id"], operation(env, grant), 61 if change == "expiry" else 1,
        operation_id="command-1", operation_digest=sha256(b"original frame").hexdigest(), source_id=1, target_id=3)
    assert not result["allowed"]
    assert result["reason_code"] == reason


def test_untrusted_request_cannot_edit_cached_license(env):
    request = env[-1].begin(env[-2], 1, 0)
    env[-2]["body"]["valid_until_s"] = 999999
    result = env[-1].finish(request["request_id"], env[2].sign("AUTH_PROOF", request["challenge"]["body"]), .1, rff_result=rff())
    assert result["expires_at_s"] == pytest.approx(60.1)


def test_pending_request_capacity_is_bounded(env):
    service = env[0].SoftwareAuthorizer(env[5], env[4], "mission", "1.0", max_pending=1)
    assert service.begin(env[-2], 1, 0)["authorization_state"] == "AUTH_PENDING"
    assert service.begin(env[-2], 1, .1)["reason_code"] == "AUTH_CAPACITY_EXCEEDED"


@pytest.mark.parametrize("now", [float("nan"), float("inf"), -1, True])
def test_invalid_time_is_rejected(env, now):
    with pytest.raises(ValueError):
        env[-1].begin(env[-2], 1, now)


def test_verifier_cannot_replace_registered_key_by_reusing_id(env):
    module, core, owner, clone, receiver, authority, license, service = env
    with pytest.raises(ValueError):
        module.SoftwareAuthorizer(authority, core.DeviceIdentity(3), "mission", "1.0")


def test_successful_renewal_retires_previous_device_session(env):
    first = join(env)
    service = env[-1]
    request = service.begin(env[-2], 1, 1)
    proof = env[2].sign("AUTH_PROOF", request["challenge"]["body"])
    renewed = service.finish(request["request_id"], proof, 1.1, rff_result=rff())
    assert renewed["authorization_state"] == "AUTHORIZED"
    assert renewed["authorization_session_id"] != first["authorization_session_id"]
    old = service.authorize_operation(first["authorization_session_id"], operation(env, first), 2,
        operation_id="command-1", operation_digest=sha256(b"original frame").hexdigest(), source_id=1, target_id=3)
    assert not old["allowed"]


def test_failed_renewal_does_not_revoke_existing_valid_session(env):
    first = join(env)
    service = env[-1]
    request = service.begin(env[-2], 1, 1)
    proof = env[3].sign("AUTH_PROOF", request["challenge"]["body"])
    assert service.finish(request["request_id"], proof, 1.1, rff_result=rff())["authorization_state"] == "DENIED"
    assert service.authorize_operation(first["authorization_session_id"], operation(env, first), 2,
        operation_id="command-1", operation_digest=sha256(b"original frame").hexdigest(), source_id=1, target_id=3)["allowed"]
