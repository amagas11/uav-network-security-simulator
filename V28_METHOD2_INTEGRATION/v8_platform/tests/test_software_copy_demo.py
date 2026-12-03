"""Copy protection must gate real task updates, not merely a report label."""

from copy import deepcopy
import importlib
import importlib.util

import pytest

from swarm_sim.waypoint_demo import WaypointRuntime


@pytest.fixture
def module():
    assert importlib.util.find_spec("swarm_sim.software_copy_demo"), "copy runtime not implemented"
    return importlib.import_module("swarm_sim.software_copy_demo")


def test_licensed_node_executes_original_waypoint_handler(module):
    runtime = module.build_copy_runtime()
    assert runtime.startup(1)["allowed"]
    assert runtime.authenticate(1)["authorization_state"] == "AUTHORIZED"
    frame = runtime.create("B", encrypted=True)
    emission = runtime.send_authorized(frame, actual_sender=1)
    runtime.advance(.1)
    assert runtime.emissions[emission]["receive_status"] == "ACCEPTED"
    assert runtime.states[3].current_waypoint == "B"
    assert runtime.nodes[3].target_position_xyz_m == tuple(runtime.config.waypoints["B"])
    assert runtime.emissions[emission]["encryption_status"] == "AES_GCM_PASS"


def test_missing_license_cannot_start_or_execute(module):
    runtime = module.build_copy_runtime()
    assert not runtime.startup(2)["allowed"]
    assert runtime.authenticate(2)["reason_code"] == "LICENSE_MISSING"
    before = deepcopy(runtime.states[3])
    emission = runtime.send_authorized(runtime.create("X"), actual_sender=2)
    runtime.advance(.1)
    assert runtime.states[3] == before
    assert runtime.emissions[emission]["receive_status"] == "REJECTED"


def test_copying_license_and_id_cannot_create_session(module):
    runtime = module.build_copy_runtime()
    license = deepcopy(runtime.licenses[1])
    assert runtime.startup(2, presented_license=license)["reason_code"] == "DEVICE_KEY_MISMATCH"
    result = runtime.authenticate(2, presented_license=license, claimed_device_id=1, skip_local_check=True)
    assert result["reason_code"] == "PROOF_INVALID"
    assert result["authorization_session_id"] is None


def test_existing_rff_template_does_not_grant_software_rights(module):
    runtime = module.build_copy_runtime()
    assert runtime.rff.template_store.is_whitelisted(3, 2)
    assert runtime.authenticate(2)["reason_code"] == "LICENSE_MISSING"


def test_copied_grant_cannot_execute_owner_frame_from_other_identity(module):
    runtime = module.build_copy_runtime()
    runtime.authenticate(1)
    frame = runtime.create("X")
    emission = runtime.send_authorized(frame, actual_sender=2, grant_from=1)
    runtime.advance(.1)
    assert runtime.emissions[emission]["receive_status"] == "REJECTED"
    assert runtime.states[3].current_waypoint is None


def test_plain_send_cannot_bypass_software_gate(module):
    runtime = module.build_copy_runtime()
    runtime.authenticate(1)
    emission = runtime.send(runtime.create("B"), actual_sender=1)
    runtime.advance(.1)
    assert runtime.emissions[emission]["receive_status"] == "REJECTED"
    assert runtime.states[3].current_waypoint is None


def test_permission_check_at_arrival_catches_session_expiration(module):
    runtime = module.build_copy_runtime()
    runtime.authenticate(1)
    emission = runtime.send_authorized(runtime.create("B"), actual_sender=1, delay=61)
    runtime.advance(62)
    assert runtime.emissions[emission]["receive_status"] == "REJECTED"
    assert runtime.states[3].current_waypoint is None


def test_receiver_license_revocation_blocks_local_sensitive_function(module):
    runtime = module.build_copy_runtime()
    runtime.authenticate(1)
    runtime.authority.revoke(runtime.licenses[3]["body"]["license_id"])
    emission = runtime.send_authorized(runtime.create("B"), actual_sender=1)
    runtime.advance(.1)
    assert runtime.emissions[emission]["receive_status"] == "REJECTED"
    assert runtime.states[3].current_waypoint is None


def test_transient_management_loss_retries_without_granting_early(module):
    runtime = module.build_copy_runtime()
    result = runtime.authenticate(1, loss_attempts=1)
    assert result["authorization_state"] == "AUTHORIZED"
    assert any(e["event_type"] == "AUTH_LINK_LOST" for e in runtime.events)


def test_excessive_loss_and_low_quality_remain_unverified(module):
    runtime = module.build_copy_runtime()
    assert runtime.authenticate(1, loss_attempts=3)["authorization_state"] != "AUTHORIZED"
    assert runtime.authenticate(1, measurement_quality=.1)["authorization_state"] != "AUTHORIZED"


def test_existing_packet_encoding_is_unchanged(module):
    original = WaypointRuntime()
    runtime = module.build_copy_runtime()
    original_id = original.create("B", encrypted=True)
    new_id = runtime.create("B", encrypted=True)
    assert original.frames[original_id]["wire_b64"] == runtime.frames[new_id]["wire_b64"]


def test_copy_suite_exports_real_decisions_without_private_material(module, tmp_path):
    report = module.run_copy_suite(tmp_path)
    assert report["checks_passed"]
    assert report["scenario_count"] >= 10
    assert (tmp_path / "summary.json").exists()
    import json
    encoded = json.dumps(report)
    assert "PRIVATE KEY" not in encoded
    assert "private_key_pem" not in encoded


def test_receiver_join_permission_is_not_execution_permission(module):
    runtime = module.build_copy_runtime()
    runtime.licenses[3] = runtime.authority.issue(3, module.SOFTWARE_ID, module.SOFTWARE_VERSION,
        ["NETWORK_JOIN"], 0, 300)
    assert runtime.authenticate(1)["authorization_state"] == "AUTHORIZED"
    emission = runtime.send_authorized(runtime.create("B"), actual_sender=1)
    runtime.advance(.1)
    assert runtime.emissions[emission]["security_verdict"] == "SOFTWARE_PERMISSION_DENIED"
    assert runtime.states[3].current_waypoint is None


def test_software_grant_does_not_bypass_original_hmac_check(module):
    runtime = module.build_copy_runtime()
    runtime.authenticate(1)
    frame = runtime.decode(runtime.create("B"))
    frame.protected_payload["waypoint_id"] = "X"
    frame.protected_payload["waypoint_coordinates"] = deepcopy(runtime.config.waypoints["X"])
    fid = runtime.register(frame, "malicious")
    emission = runtime.send_authorized(fid, actual_sender=1)
    runtime.advance(.1)
    assert runtime.emissions[emission]["security_verdict"] == "HMAC_FAIL"
    assert runtime.states[3].current_waypoint is None


def test_changing_packet_type_cannot_skip_sensitive_task_gate(module):
    runtime = module.build_copy_runtime()
    frame = runtime.decode(runtime.create("X"))
    frame.packet_type = "OTHER"
    fid = runtime.register(frame, "malicious")
    emission = runtime.send(fid, actual_sender=2)
    runtime.advance(.1)
    assert runtime.emissions[emission]["security_verdict"] == "SOFTWARE_SESSION_UNKNOWN"
    assert runtime.states[3].current_waypoint is None


def test_other_receiver_cannot_crash_or_use_this_verifiers_session(module):
    runtime = module.build_copy_runtime()
    runtime.authenticate(1)
    emission = runtime.send_authorized(runtime.create("B", receiver=4), actual_sender=1)
    runtime.advance(.1)
    assert runtime.emissions[emission]["security_verdict"] == "SOFTWARE_OPERATION_INVALID"
    assert runtime.states[4].current_waypoint is None


def test_software_session_cannot_sign_for_a_different_business_source(module):
    runtime = module.build_copy_runtime()
    runtime.licenses[2] = runtime.authority.issue(2, module.SOFTWARE_ID, module.SOFTWARE_VERSION,
        ["NETWORK_JOIN", "MISSION_EXECUTE"], 0, 300)
    assert runtime.authenticate(2)["authorization_state"] == "AUTHORIZED"
    emission = runtime.send_authorized(runtime.create("X", sender=1), actual_sender=2)
    runtime.advance(.1)
    assert runtime.emissions[emission]["security_verdict"] == "SOFTWARE_OPERATION_INVALID"
    assert runtime.states[3].current_waypoint is None


def test_operation_report_reaches_center_with_verified_final_business_outcome(module):
    runtime = module.build_copy_runtime()
    runtime.authenticate(1)
    emission = runtime.send_authorized(runtime.create("B"), actual_sender=1)
    runtime.advance(.1)
    exported = runtime.export()["software_authorization"]
    reports = exported["center_reports"]
    report = next(item for item in reports if item["body"]["report_type"] == "SOFTWARE_OPERATION")
    verified = module.verify_document(runtime.authority.public_key(3), report, "AUTH_REPORT")
    assert verified["result"]["emission_id"] == emission
    assert verified["result"]["receive_status"] == "ACCEPTED"
    assert verified["result"]["authorization_allowed"] is True
    assert verified["result"]["business_action"] == "TASK_ACTIVATED"


def test_rejection_report_never_claims_task_execution(module):
    runtime = module.build_copy_runtime()
    emission = runtime.send(runtime.create("X"), actual_sender=2)
    runtime.advance(.1)
    report = runtime.export()["software_authorization"]["center_reports"][-1]
    result = report["body"]["result"]
    assert result["emission_id"] == emission
    assert result["authorization_allowed"] is False
    assert result["receive_status"] == "REJECTED"
    assert result["business_action"] == "KEEP_CURRENT"


def test_reauthentication_recovers_after_session_expiry(module):
    runtime = module.build_copy_runtime()
    runtime.authenticate(1)
    runtime.advance(61)
    rejected = runtime.send_authorized(runtime.create("B"), actual_sender=1)
    runtime.advance(.1)
    assert runtime.emissions[rejected]["security_verdict"] == "SOFTWARE_SESSION_EXPIRED"
    assert runtime.authenticate(1)["authorization_state"] == "AUTHORIZED"
    accepted = runtime.send_authorized(runtime.create("B", encrypted=True), actual_sender=1)
    runtime.advance(.1)
    assert runtime.emissions[accepted]["receive_status"] == "ACCEPTED"


def test_controlled_reissue_recovers_from_wrong_version(module):
    runtime = module.build_copy_runtime()
    runtime.licenses[1] = runtime.authority.issue(1, module.SOFTWARE_ID, "0.9",
        ["NETWORK_JOIN", "MISSION_EXECUTE"], 0, 300)
    assert runtime.authenticate(1)["reason_code"] == "SOFTWARE_MISMATCH"
    runtime.licenses[1] = runtime.authority.issue(1, module.SOFTWARE_ID, module.SOFTWARE_VERSION,
        ["NETWORK_JOIN", "MISSION_EXECUTE"], 0, 300)
    assert runtime.authenticate(1)["authorization_state"] == "AUTHORIZED"
    emission = runtime.send_authorized(runtime.create("B"), actual_sender=1)
    runtime.advance(.1)
    assert runtime.emissions[emission]["receive_status"] == "ACCEPTED"
