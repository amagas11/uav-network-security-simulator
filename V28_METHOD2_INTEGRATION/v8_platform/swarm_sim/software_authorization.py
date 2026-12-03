"""Software-use authorization, independent of SKG, HMAC and packet encryption.

The authority, receiver and device identity objects are simulation trust boundaries,
not TPMs. Only receiver-owned RFF results belong at the finish() boundary.
"""

from collections import deque
from copy import deepcopy
import math
import secrets
from uuid import uuid4

from .rff import RffIdentificationResult
from .software_license import canonical, verify_document


REASONS_ZH = {
    "PASS": "授权检查通过", "AUTH_PENDING": "等待设备身份验证",
    "LICENSE_MISSING": "缺少软件许可证", "LICENSE_SIGNATURE_INVALID": "许可证签名无效",
    "LICENSE_INVALID": "许可证格式或内容无效", "EXPERIMENT_MISMATCH": "不属于当前实验",
    "DEVICE_UNKNOWN": "设备未受控登记", "DEVICE_KEY_MISMATCH": "许可证与设备密钥不符",
    "SOFTWARE_MISMATCH": "软件或版本不在许可范围", "LICENSE_EXPIRED": "许可证已过期",
    "LICENSE_NOT_YET_VALID": "许可证尚未生效", "LICENSE_REVOKED": "许可证已撤销",
    "PERMISSION_DENIED": "没有对应功能权限", "CHALLENGE_EXPIRED": "本次认证挑战已过期",
    "CHALLENGE_USED": "认证挑战已使用", "CHALLENGE_UNKNOWN": "没有对应的认证挑战",
    "PROOF_INVALID": "设备签名或请求绑定无效", "RFF_MISMATCH": "射频来源与许可设备不符",
    "RFF_UNVERIFIED": "射频身份尚未可靠确认", "AUTH_ATTEMPTS_EXHAUSTED": "本次认证尝试已用尽",
    "AUTH_CAPACITY_EXCEEDED": "待认证请求达到上限", "SESSION_UNKNOWN": "授权会话不存在",
    "SESSION_EXPIRED": "授权会话已到期", "OPERATION_REPLAY": "操作编号或计数已使用",
    "OPERATION_INVALID": "操作证明或内容绑定无效", "LOCAL_KEY_UNAVAILABLE": "本设备无法完成密钥证明",
}


def _time(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
        raise ValueError("simulation time must be finite and nonnegative")
    return float(value)


def _positive_int(value):
    return type(value) is int and value > 0


def check_local_license(identity, license, authority, now_s, software_id, software_version, *, permission="NETWORK_JOIN"):
    now = _time(now_s)
    valid, reason, body = authority.validate(license, now, software_id, software_version, permission)
    if valid:
        if body["device_id"] != identity.device_id or body["device_key_id"] != identity.key_id:
            reason = "DEVICE_KEY_MISMATCH"
        else:
            challenge = {"experiment_id": authority.experiment_id, "license_id": body["license_id"],
                         "software_id": software_id, "nonce": secrets.token_hex(32)}
            proof = identity.sign("LOCAL_START", challenge)
            if verify_document(authority.public_key(identity.device_id), proof, "LOCAL_START") != challenge:
                reason = "LOCAL_KEY_UNAVAILABLE"
    return {"allowed": reason == "PASS", "authorization_state": "LOCAL_READY" if reason == "PASS" else "DENIED",
            "reason_code": reason, "reason_zh": REASONS_ZH.get(reason, reason), "event": "PROGRAM_START"}


class SoftwareAuthorizer:
    """A direct receiver verifies signed licenses and bounded fresh challenges."""

    def __init__(self, authority, verifier, software_id, software_version, *,
                 rff_required=True, challenge_ttl_s=5., session_ttl_s=60.,
                 max_pending=16, max_attempts=3):
        if not isinstance(rff_required, bool):
            raise ValueError("rff_required must be boolean")
        if (type(software_id) is not str or not software_id.strip()
                or type(software_version) is not str or not software_version.strip()
                or not _positive_int(max_pending) or not _positive_int(max_attempts)):
            raise ValueError("invalid authorization configuration")
        self.challenge_ttl_s, self.session_ttl_s = _time(challenge_ttl_s), _time(session_ttl_s)
        if not self.challenge_ttl_s or not self.session_ttl_s:
            raise ValueError("lifetimes must be positive")
        verifier_key = authority.public_key(verifier.device_id)
        if verifier_key is None or verifier_key.public_bytes_raw() != verifier.public_key_bytes:
            raise ValueError("verifier must be explicitly registered")
        self.authority, self.verifier = authority, verifier
        self.software_id, self.software_version = software_id, software_version
        self.rff_required, self.max_pending, self.max_attempts = rff_required, max_pending, max_attempts
        self._pending, self._sessions = {}, {}
        self._used_requests = deque(maxlen=4096)
        self._last_time = 0.

    def _clock(self, value):
        now = _time(value)
        if now < self._last_time:
            raise ValueError("simulation time cannot go backwards")
        self._last_time = now
        return now

    def _result(self, state, reason, request_id, now, *, license_result="NOT_RUN",
                key_result="NOT_RUN", rff_result="NOT_RUN", challenge=None, session=None):
        body = dict(experiment_id=self.authority.experiment_id, request_id=request_id,
                    verifier_id=self.verifier.device_id, authorization_state=state,
                    reason_code=reason, reason_zh=REASONS_ZH.get(reason, reason),
                    license_result=license_result, key_proof_result=key_result,
                    rff_identity_result=rff_result, authorization_session_id=None,
                    permissions=[], expires_at_s=None, sim_time_s=now)
        if session:
            body.update({key: deepcopy(session[key]) for key in (
                "authorization_session_id", "device_id", "device_key_id", "software_id",
                "license_id", "permissions", "expires_at_s")})
        result = deepcopy(body)
        result["signed_result"] = self.verifier.sign("AUTH_RESULT", body)
        result["challenge"] = deepcopy(challenge)
        return result

    def begin(self, license, claimed_device_id, now_s):
        now = self._clock(now_s)
        request_id = "auth-" + uuid4().hex
        valid, reason, body = self.authority.validate(license, now, self.software_id, self.software_version, "NETWORK_JOIN")
        if not valid:
            return self._result("DENIED", reason, request_id, now, license_result="FAIL")
        if not _positive_int(claimed_device_id) or claimed_device_id != body["device_id"]:
            return self._result("DENIED", "DEVICE_KEY_MISMATCH", request_id, now, license_result="PASS")
        # Retire expired work before admitting new management requests.
        for key, item in list(self._pending.items()):
            if now >= item["challenge"]["expires_at_s"]:
                del self._pending[key]
        for key, item in list(self._sessions.items()):
            if now >= item["expires_at_s"]:
                del self._sessions[key]
        if len(self._pending) >= self.max_pending:
            return self._result("DENIED", "AUTH_CAPACITY_EXCEEDED", request_id, now, license_result="PASS")
        challenge = dict(experiment_id=self.authority.experiment_id, request_id=request_id,
                         challenge_id="challenge-" + uuid4().hex, nonce=secrets.token_hex(32),
                         device_id=body["device_id"], device_key_id=body["device_key_id"],
                         license_id=body["license_id"], software_id=self.software_id,
                         software_version=self.software_version, verifier_id=self.verifier.device_id,
                         issued_at_s=now, expires_at_s=now + self.challenge_ttl_s)
        self._pending[request_id] = dict(license=deepcopy(license), body=deepcopy(body),
                                        challenge=challenge, attempts=0)
        return self._result("AUTH_PENDING", "AUTH_PENDING", request_id, now, license_result="PASS",
                            challenge=self.verifier.sign("AUTH_CHALLENGE", challenge))

    def _consume(self, request_id):
        self._pending.pop(request_id, None)
        self._used_requests.append(request_id)

    def finish(self, request_id, proof, now_s, *, rff_result=None):
        now = self._clock(now_s)
        pending = self._pending.get(request_id) if isinstance(request_id, str) else None
        if pending is None:
            reason = "CHALLENGE_USED" if request_id in self._used_requests else "CHALLENGE_UNKNOWN"
            return self._result("DENIED", reason, request_id if isinstance(request_id, str) else None, now)
        if now >= pending["challenge"]["expires_at_s"]:
            self._consume(request_id)
            return self._result("DENIED", "CHALLENGE_EXPIRED", request_id, now, license_result="PASS")
        valid, reason, body = self.authority.validate(pending["license"], now, self.software_id, self.software_version, "NETWORK_JOIN")
        if not valid:
            self._consume(request_id)
            return self._result("DENIED", reason, request_id, now, license_result="FAIL")
        public_key = self.authority.public_key(body["device_id"])
        received = verify_document(public_key, proof, "AUTH_PROOF")
        if received is None or canonical(received) != canonical(pending["challenge"]):
            self._consume(request_id)
            return self._result("DENIED", "PROOF_INVALID", request_id, now, license_result="PASS", key_result="FAIL")
        pending["attempts"] += 1
        rf_status = "NOT_REQUIRED"
        if self.rff_required:
            rf_status = rff_result.identity_result if isinstance(rff_result, RffIdentificationResult) else "UNAVAILABLE"
            usable = (isinstance(rff_result, RffIdentificationResult)
                      and isinstance(rff_result.quality, (float, int)) and not isinstance(rff_result.quality, bool)
                      and math.isfinite(rff_result.quality) and .45 <= rff_result.quality <= 1)
            matched = (usable and rf_status == "MATCH" and rff_result.predicted_device_id == body["device_id"]
                       and rff_result.claimed_link_sender_id == body["device_id"]
                       and isinstance(rff_result.distance, (int, float)) and math.isfinite(rff_result.distance)
                       and 0 <= rff_result.distance <= rff_result.threshold)
            if not matched:
                mismatch = usable and (rf_status == "MISMATCH" or (rf_status == "MATCH" and rff_result.predicted_device_id != body["device_id"]))
                exhausted = pending["attempts"] >= self.max_attempts
                if mismatch or exhausted:
                    self._consume(request_id)
                return self._result("DENIED" if mismatch or exhausted else "AUTH_PENDING",
                    "RFF_MISMATCH" if mismatch else "AUTH_ATTEMPTS_EXHAUSTED" if exhausted else "RFF_UNVERIFIED",
                    request_id, now, license_result="PASS", key_result="PASS", rff_result=rf_status)
        session_id = "license-session-" + uuid4().hex
        session = dict(authorization_session_id=session_id, experiment_id=self.authority.experiment_id,
                       device_id=body["device_id"], device_key_id=body["device_key_id"],
                       software_id=self.software_id, license_id=body["license_id"],
                       permissions=deepcopy(body["permissions"]), verifier_id=self.verifier.device_id,
                       expires_at_s=min(now + self.session_ttl_s, body["valid_until_s"]),
                       license=deepcopy(pending["license"]), highest_counter=0, used_operations=set())
        # One live lease per device at this verifier; failed renewals do not retire it.
        for key, previous in list(self._sessions.items()):
            if previous["device_id"] == body["device_id"]:
                del self._sessions[key]
        self._sessions[session_id] = session
        self._consume(request_id)
        return self._result("AUTHORIZED", "PASS", request_id, now, license_result="PASS", key_result="PASS",
                            rff_result=rf_status, session=session)

    def authorize_operation(self, session_id, proof, now_s, *, operation_id, operation_digest,
                            source_id, target_id):
        now = self._clock(now_s)
        session = self._sessions.get(session_id) if isinstance(session_id, str) else None
        reason = "SESSION_UNKNOWN"
        if session:
            reason = "SESSION_EXPIRED" if now >= session["expires_at_s"] else "PASS"
        if reason == "PASS":
            valid, reason, _ = self.authority.validate(session["license"], now, self.software_id, self.software_version, "MISSION_EXECUTE")
        if reason == "PASS":
            body = verify_document(self.authority.public_key(session["device_id"]), proof, "AUTH_USE")
            expected = dict(experiment_id=self.authority.experiment_id, authorization_session_id=session_id,
                            device_id=session["device_id"], software_id=self.software_id,
                            verifier_id=self.verifier.device_id, target_id=target_id,
                            operation_id=operation_id, operation_digest=operation_digest)
            if (not isinstance(body, dict) or set(body) != set(expected) | {"counter"}
                    or not isinstance(operation_id, str) or not operation_id or len(operation_id) > 256
                    or not isinstance(operation_digest, str) or len(operation_digest) != 64
                    or not _positive_int(source_id) or source_id != session["device_id"]
                    or not _positive_int(target_id) or target_id != self.verifier.device_id
                    or not _positive_int(body.get("counter"))
                    or any(body.get(key) != value for key, value in expected.items())):
                reason = "OPERATION_INVALID"
            elif body["counter"] <= session["highest_counter"] or operation_id in session["used_operations"]:
                reason = "OPERATION_REPLAY"
            elif len(session["used_operations"]) >= 4096:
                reason = "AUTH_CAPACITY_EXCEEDED"
            else:
                session["highest_counter"] = body["counter"]
                session["used_operations"].add(operation_id)
        return dict(allowed=reason == "PASS", reason_code=reason, reason_zh=REASONS_ZH.get(reason, reason),
                    authorization_session_id=session_id, operation_id=operation_id, sim_time_s=now)
