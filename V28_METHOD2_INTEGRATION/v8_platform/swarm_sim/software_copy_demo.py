"""Opt-in copy experiments using the original waypoint receive/execute path.

Only this subclass enforces software licensing. Original packets, demo data,
Person-A SKG, HMAC and encryption implementations remain unchanged.
"""

import base64
from copy import deepcopy
from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path

from .rff import RffService
from .simulation import RNGRegistry
from .software_authorization import SoftwareAuthorizer, check_local_license
from .software_license import DeviceIdentity, LicenseAuthority, verify_document
from .waypoint_demo import WaypointRuntime


SOFTWARE_ID = "uav-mission-service"
SOFTWARE_VERSION = "1.0"


class LicensedWaypointRuntime(WaypointRuntime):
    def __init__(self, authority, identities, licenses, config=None, *, rff_required=True):
        super().__init__(config)
        self.protected = True
        self.authority, self.identities = authority, dict(identities)
        self.licenses = deepcopy(licenses)
        self.software_id, self.software_version = SOFTWARE_ID, SOFTWARE_VERSION
        self.authorizer = SoftwareAuthorizer(authority, identities[self.config.receiver],
                                             SOFTWARE_ID, SOFTWARE_VERSION, rff_required=rff_required)
        self.rff = RffService(RNGRegistry(self.config.seed))
        for device in self.nodes:
            self.rff.register_device(device)
            self.rff.enroll(receiver_id=self.config.receiver, device_id=device)
        self._grants, self._client_counters, self._operation_records = {}, {}, {}
        self._center_reports = []
        self.last_exchange = None

    def _report(self, report_type, result, source_event_id):
        body = dict(experiment_id=self.authority.experiment_id, verifier_id=self.config.receiver,
                    report_type=report_type, sim_time_s=self.time,
                    source_event_ids=[source_event_id], result=deepcopy(result))
        signed = self.identities[self.config.receiver].sign("AUTH_REPORT", body)
        sent_id = self.event("AUTH_REPORT_SENT", sender=self.config.receiver,
            receiver_role="AUTHORITY_CENTER", message_type="AUTH_REPORT", payload=signed,
            source_event_ids=[source_event_id], transport="SIMULATED_TRUSTED_REPORT_BUS")
        # The first version models a trusted zero-delay reporting bus, not a radio hop.
        verified = verify_document(self.authority.public_key(self.config.receiver), signed, "AUTH_REPORT")
        if verified is None:
            raise RuntimeError("receiver report failed pinned-key verification")
        self._center_reports.append(deepcopy(signed))
        self.event("AUTH_REPORT_RECEIVED", receiver_role="AUTHORITY_CENTER",
                   source_event_ids=[sent_id], payload=deepcopy(signed))

    def startup(self, device_id, *, presented_license=None):
        license = self.licenses.get(device_id) if presented_license is None else presented_license
        result = check_local_license(self.identities[device_id], license, self.authority,
                                     self.time, SOFTWARE_ID, SOFTWARE_VERSION)
        self.event("SOFTWARE_START_CHECKED", node_id=device_id, **result)
        return result

    def _management(self, sender, receiver, kind, payload, *, lost=False):
        sent_id = self.event("AUTH_MESSAGE_SENT", sender=sender, receiver=receiver,
                             message_type=kind, payload=deepcopy(payload))
        self.advance(self.config.link_latency_s)
        received_id = self.event("AUTH_LINK_LOST" if lost else "AUTH_MESSAGE_RECEIVED",
                                 sender=sender, receiver=receiver, message_type=kind,
                                 source_event_ids=[sent_id], payload=deepcopy(payload))
        return not lost, received_id

    def _rf(self, actual_device_id, claimed_device_id, event_id, quality=.95):
        observation = self.rff.observe(actual_device_id=actual_device_id, receiver_id=self.config.receiver,
            sim_time_s=self.time, sinr_db=25., measurement_quality=quality, sample_id=event_id)
        result = self.rff.identify(self.config.receiver, claimed_device_id, observation)
        self.event("AUTH_RFF_OBSERVED", receiver_id=self.config.receiver,
                   source_event_ids=[event_id], observation=observation.to_online_dict(),
                   identity=result.to_security_state())
        return result

    def authenticate(self, actual_device_id, *, presented_license=None, claimed_device_id=None,
                     skip_local_check=False, loss_attempts=0, measurement_quality=.95):
        if type(loss_attempts) is not int or not 0 <= loss_attempts <= 3:
            raise ValueError("loss_attempts must be in 0..3")
        license = self.licenses.get(actual_device_id) if presented_license is None else presented_license
        local = self.startup(actual_device_id, presented_license=license)
        if not local["allowed"] and not skip_local_check:
            return dict(local, authorization_session_id=None)
        claim = actual_device_id if claimed_device_id is None else claimed_device_id
        receiver = self.config.receiver
        response = None
        for attempt in range(1, 4):
            delivered, event_id = self._management(actual_device_id, receiver, "LICENSE_PRESENT",
                {"license": license, "claimed_device_id": claim, "software_id": SOFTWARE_ID},
                lost=attempt <= loss_attempts)
            if not delivered:
                continue
            request = self.authorizer.begin(license, claim, self.time)
            if request["authorization_state"] != "AUTH_PENDING":
                response = request
                break
            challenge = request["challenge"]
            self._management(receiver, actual_device_id, "AUTH_CHALLENGE", challenge)
            challenge_body = verify_document(self.identities[receiver].public_key_bytes, challenge, "AUTH_CHALLENGE")
            if challenge_body is None:
                raise RuntimeError("trusted receiver challenge failed verification")
            proof = self.identities[actual_device_id].sign("AUTH_PROOF", challenge_body)
            _, evidence_id = self._management(actual_device_id, receiver, "AUTH_PROOF", proof)
            rf_result = self._rf(actual_device_id, claim, evidence_id, measurement_quality)
            response = self.authorizer.finish(request["request_id"], proof, self.time, rff_result=rf_result)
            self.last_exchange = {"request": deepcopy(request), "proof": deepcopy(proof)}
            # Retry observation with the same bounded challenge, never fabricate MATCH.
            while response["authorization_state"] == "AUTH_PENDING":
                _, evidence_id = self._management(actual_device_id, receiver, "AUTH_PROOF", proof)
                rf_result = self._rf(actual_device_id, claim, evidence_id, measurement_quality)
                response = self.authorizer.finish(request["request_id"], proof, self.time, rff_result=rf_result)
            break
        if response is None:
            response = dict(authorization_state="DENIED", reason_code="AUTH_TRANSPORT_TIMEOUT",
                            reason_zh="授权管理消息在重试额度内未送达", authorization_session_id=None)
        self._management(receiver, actual_device_id, "AUTH_RESULT", response)
        result_id = self.event("SOFTWARE_AUTHORIZATION_RESULT", source_event_ids=[event_id], **deepcopy(response))
        self._report("SOFTWARE_AUTHORIZATION", response, result_id)
        if response["authorization_state"] == "AUTHORIZED":
            signed = verify_document(self.identities[receiver].public_key_bytes, response["signed_result"], "AUTH_RESULT")
            if signed is None or signed["authorization_session_id"] != response["authorization_session_id"]:
                raise RuntimeError("invalid receiver authorization result")
            self._grants[actual_device_id] = deepcopy(response)
            self._client_counters[actual_device_id] = 0
        return deepcopy(response)

    def send_authorized(self, fid, *, actual_sender, grant_from=None, proof=None, session_id=None, **kwargs):
        grant = self._grants.get(actual_sender if grant_from is None else grant_from)
        if session_id is None:
            session_id = grant["authorization_session_id"] if grant else None
        if proof is None and grant:
            counter = self._client_counters.get(actual_sender, 0) + 1
            self._client_counters[actual_sender] = counter
            frame = self.decode(fid)
            body = dict(experiment_id=self.authority.experiment_id, authorization_session_id=session_id,
                        device_id=grant["device_id"], software_id=SOFTWARE_ID,
                        verifier_id=self.config.receiver, target_id=frame.claimed_dst_id,
                        operation_id=frame.message_id, counter=counter,
                        operation_digest=sha256(base64.b64decode(self.frames[fid]["wire_b64"])).hexdigest())
            proof = self.identities[actual_sender].sign("AUTH_USE", body)
        emission = super().send(fid, actual_sender=actual_sender, **kwargs)
        self._operation_records[emission] = {"session_id": session_id, "proof": deepcopy(proof)}
        self.event("AUTH_OPERATION_ATTACHED", emission_id=emission, frame_id=fid,
                   authorization_session_id=session_id, proof=deepcopy(proof))
        return emission

    def receive(self, eid, arrival, ordinal):
        emission = self.emissions[eid]
        try:
            frame = self.decode(emission["frame_id"])
        except (ValueError, TypeError, KeyError):
            return super().receive(eid, arrival, ordinal)
        if frame.packet_type == "FLOOD":
            return super().receive(eid, arrival, ordinal)
        record = self._operation_records.get(eid, {})
        # Receiver-local software use must remain licensed as well as the sender.
        receiver = self.config.receiver
        local = check_local_license(self.identities[receiver], self.licenses.get(receiver),
            self.authority, self.time, SOFTWARE_ID, SOFTWARE_VERSION, permission="MISSION_EXECUTE")
        if frame.claimed_dst_id != receiver:
            decision = dict(allowed=False, reason_code="OPERATION_INVALID", reason_zh="目标不属于本验证节点")
        elif not local["allowed"]:
            decision = dict(local, allowed=False)
        else:
            decision = self.authorizer.authorize_operation(record.get("session_id"), record.get("proof"), self.time,
                operation_id=frame.message_id, source_id=frame.claimed_src_id, target_id=frame.claimed_dst_id,
                operation_digest=sha256(base64.b64decode(self.frames[emission["frame_id"]]["wire_b64"])).hexdigest())
        checked_id = self.event("SOFTWARE_OPERATION_CHECKED", emission_id=eid, frame_id=emission["frame_id"], **decision)
        if not decision["allowed"]:
            self.counts[f"{emission['side']}_arrived"] += 1
            self.event("LINK_ARRIVED", emission_id=eid, frame_id=emission["frame_id"], arrival_order=[arrival, ordinal])
            self.reject(emission, "SOFTWARE_" + decision["reason_code"])
        else:
            super().receive(eid, arrival, ordinal)
        self._report("SOFTWARE_OPERATION", dict(emission_id=eid, frame_id=emission["frame_id"],
            authorization_allowed=decision["allowed"], authorization_reason=decision["reason_code"],
            receive_status=emission["receive_status"], security_verdict=emission["security_verdict"],
            business_action=emission["business_action"]), checked_id)

    def export(self):
        result = super().export()
        result["software_authorization"] = dict(version="SOFTWARE-COPY-1", software_id=SOFTWARE_ID,
            experiment_id=self.authority.experiment_id, protected_operations=["MISSION_COMMAND"],
            simulated_key_boundary=True, rff_required=self.authorizer.rff_required,
            center_reports=deepcopy(self._center_reports),
            authority_public_key_b64=base64.b64encode(self.authority.public_key_bytes).decode(),
            device_public_keys={str(i): base64.b64encode(item.public_key_bytes).decode() for i, item in self.identities.items()},
            licenses=deepcopy(self.licenses), rff_templates=[asdict(item) for item in
                self.rff.template_store.templates_for_receiver(self.config.receiver)])
        return result


def build_copy_runtime():
    """Explicit experiment setup; calling online startup never registers licenses."""
    identities = {i: DeviceIdentity(i) for i in (1, 2, 3)}
    authority = LicenseAuthority("software-copy-experiment-v1")
    for identity in identities.values():
        authority.register(identity)
    licenses = {i: authority.issue(i, SOFTWARE_ID, SOFTWARE_VERSION,
        ["NETWORK_JOIN", "MISSION_EXECUTE"], 0, 300) for i in (1, 3)}
    return LicensedWaypointRuntime(authority, identities, licenses)


def run_copy_suite(output_dir):
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    cases = ("VALID", "COPY_PROGRAM", "COPY_LICENSE", "FORGED_ID", "MODIFIED_LICENSE",
             "OLD_RESPONSE", "COPIED_SESSION", "KNOWN_RF_NO_LICENSE", "LOSS_RETRY",
             "LOW_QUALITY", "SESSION_EXPIRED", "REVOKED", "WRONG_VERSION")
    summaries = []
    for name in cases:
        runtime = build_copy_runtime()
        actual = 1 if name in {"VALID", "LOSS_RETRY", "LOW_QUALITY", "SESSION_EXPIRED", "REVOKED"} else 2
        license = deepcopy(runtime.licenses[1])
        kwargs = {}
        if name in {"COPY_LICENSE", "FORGED_ID", "MODIFIED_LICENSE", "WRONG_VERSION"}:
            kwargs["presented_license"] = license
        if name == "FORGED_ID":
            kwargs.update(claimed_device_id=1, skip_local_check=True)
        if name == "MODIFIED_LICENSE":
            license["body"]["permissions"].append("UNAUTHORIZED_FEATURE")
        if name == "WRONG_VERSION":
            kwargs["presented_license"] = runtime.authority.issue(2, SOFTWARE_ID, "0.9", ["NETWORK_JOIN"], 0, 300)
        if name == "LOSS_RETRY":
            kwargs["loss_attempts"] = 1
        if name == "LOW_QUALITY":
            kwargs["measurement_quality"] = .1
        if name in {"OLD_RESPONSE", "COPIED_SESSION"}:
            result = runtime.authenticate(1)
            if name == "OLD_RESPONSE":
                exchange = runtime.last_exchange
                result = runtime.authorizer.finish(exchange["request"]["request_id"], exchange["proof"], runtime.time)
        else:
            result = runtime.authenticate(actual, **kwargs)
        if name == "SESSION_EXPIRED":
            runtime.advance(61)
        if name == "REVOKED":
            runtime.authority.revoke(runtime.licenses[1]["body"]["license_id"])
        frame = runtime.create("B", encrypted=True)
        emission = runtime.send_authorized(frame, actual_sender=actual, grant_from=1 if name == "COPIED_SESSION" else None)
        runtime.advance(.1)
        accepted = runtime.emissions[emission]["receive_status"] == "ACCEPTED"
        expected = name in {"VALID", "LOSS_RETRY"}
        task_changed = runtime.states[3].current_waypoint == "B"
        summary = dict(scenario=name, expected_task=expected, task_accepted=accepted, task_changed=task_changed,
            authorization_reason=result["reason_code"], task_verdict=runtime.emissions[emission]["security_verdict"],
            check_passed=accepted == expected and task_changed == expected)
        run = runtime.export()
        run["evaluation"] = summary
        (output / (name.lower() + ".json")).write_text(json.dumps(run, ensure_ascii=False, indent=2), encoding="utf-8")
        summaries.append(summary)
    report = dict(version="SOFTWARE-COPY-1", scenario_count=len(summaries),
                  checks_passed=all(item["check_passed"] for item in summaries), scenarios=summaries,
                  scope="Protected-key simulation; not physical TPM, source secrecy or whole-host anti-copy")
    (output / "summary.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return report
