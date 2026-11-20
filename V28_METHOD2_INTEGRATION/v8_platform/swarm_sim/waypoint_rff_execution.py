"""RFF extension of V27 receive flow; original rejection/arbitration/motion inherited.

Default hooks reproduce the original full Run byte-for-byte. Method1 continues
to import the untouched waypoint_demo.py; this adapter never replaces it.
"""
import base64,json
from copy import deepcopy
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .security import ReplayWindow
from .waypoint_demo import WaypointRuntime

class AdaptableWaypointRuntime(WaypointRuntime):
    def security_enforced(self):
        return self.protected

    def admit_ingress(self, em, f):
        # Receiver pre-ingress observes raw traffic BEFORE filtering.
        flood = f.packet_type == 'FLOOD'
        if flood:
            self._flood_arrivals.append((self.time,em['emission_id']))
        rate = self.observed_rate()
        em['dos_observation'] = {'configured_pps':self.config.flood_pps,'observed_pps':rate,
             'threshold_pps':self.config.dos_threshold_pps,'window_s':self.config.rate_window_s,
             'raw_arrival_emission_ids':[x[1] for x in self._flood_arrivals], 'threshold_reached':rate >= self.config.dos_threshold_pps}
        if flood:
            self.event('FLOOD_OBSERVED',emission_id=em['emission_id'],**em['dos_observation'])
            if self.config.family == 'DOS' and not self.protected and rate >= self.config.dos_threshold_pps:
                self.enter_dos_hold(em['emission_id'], rate)
            if self.protected:
                self.reject(em,'PRE_INGRESS_FLOOD_FILTER')
                return False
            em.update(receive_status='LOAD_OBSERVED',business_action='NO_WAYPOINT')
            return False
        if self.config.family == 'DOS' and rate >= self.config.dos_threshold_pps and not self.protected:
            self.reject(em,'DOS_BINARY_BUSINESS_BLOCK',blocked=True)
            return False
        return True

    def security_rejection(self, em, timed_out, auth, authorized, scope, fresh):
        return 'SECURITY_TIMEOUT' if timed_out else 'HMAC_FAIL' if auth != 'PASS' else 'UNAUTHORIZED_DESTINATION' if not authorized or not scope else 'REPLAY_FAIL' if fresh != 'PASS' else None

    def trusted_payload(self, em, auth, authorized, scope, fresh):
        return auth == 'PASS' and authorized and scope and fresh == 'PASS'

    def receive(self, eid, arrival, ordinal):
        em = self.emissions[eid]
        self.counts[f"{em['side']}_arrived"] += 1
        em.update(receive_status='LINK_ARRIVED',arrival_order=[arrival,ordinal])
        self.event('LINK_ARRIVED',emission_id=eid,frame_id=em['frame_id'],actual_sender_id=em['actual_sender_id'],arrival_order=[arrival,ordinal],side=em['side'])
        try:
            f = self.decode(em['frame_id'])
            em['crc_status'] = 'PASS'
        except (ValueError,TypeError,KeyError):
            em['crc_status'] = 'FAIL'
            return self.reject(em,'FORMAT_OR_CRC_FAIL')
        if not self.admit_ingress(em, f):
            return
        self.counts[f"{em['side']}_business_received"] += 1
        self.event('BUSINESS_RECEIVED',emission_id=eid,side=em['side'])
        p = deepcopy(f.protected_payload)
        crypto = 'PLAINTEXT'
        try:
            if f.encrypted:
                p = json.loads(AESGCM(self._aes_key).decrypt(base64.b64decode(f.nonce_b64),base64.b64decode(p['ciphertext_b64']),f.message_id.encode()))
                crypto = 'AES_GCM_PASS'
            verification = self.auth.verify(f,p)
            auth = verification.result
            key = (f.claimed_src_id,f.claimed_dst_id,f.session_id)
            w = self.replay_windows.setdefault(key,ReplayWindow())
            age = self.time-f.created_time_s
            fresh = 'DUPLICATE' if f.sequence_no in w.seen else 'STALE' if f.sequence_no < w.highest-32 or age > self.config.freshness_s or age < 0 else 'PASS'
            authorized = f.claimed_src_id in self.config.authorized_senders.get(f.claimed_dst_id,[])
            scope = p.get('destination_id') == f.claimed_dst_id and p.get('session_binding') == f.session_id
            valid = p.get('command_type') == 'XYZ_POS' and p.get('coordinate_system') == 'LOCAL_XYZ_METRES' and p.get('cmd') == 'FLY_TO' and p.get('waypoint_id') in self.config.waypoints and p.get('waypoint_coordinates') == self.config.waypoints.get(p.get('waypoint_id')) and bool(p.get('task_id'))
            timed_out = self.config.simulated_security_delay_s > self.config.security_timeout_s
            em.update(hmac_status=auth,freshness_status=fresh,encryption_status=crypto,authorization_status='PASS' if authorized and scope else 'FAIL')
            self.event('SECURITY_CHECKED',emission_id=eid,enforced=self.security_enforced(),**{k:em[k] for k in ('hmac_status','freshness_status','encryption_status','authorization_status')},timed_out=timed_out)
            if not valid:
                return self.reject(em,'INVALID_WAYPOINT_PAYLOAD')
            if self.protected:
                reason = self.security_rejection(em, timed_out, auth, authorized, scope, fresh)
                if reason:
                    return self.reject(em,reason)
            # Observe accepted historical authenticated frames even with enforcement OFF.
            if auth == 'PASS' and authorized and scope:
                w.seen.add(f.sequence_no)
                w.highest = max(w.highest,f.sequence_no)
                w.seen = {x for x in w.seen if x >= w.highest-32}
        except Exception as exc:
            em['encryption_status'] = 'FAIL' if f.encrypted else crypto
            self.event('SECURITY_CHECKED',emission_id=eid,enforced=self.security_enforced(),error=type(exc).__name__)
            return self.reject(em,'SECURITY_EXCEPTION')
        s = self.states[f.claimed_dst_id]
        trusted = self.trusted_payload(em, auth, authorized, scope, fresh)
        if s.dos_hold and (not trusted or p['waypoint_id'] != 'B'):
            return self.reject(em,'DOS_HOLD_REQUIRES_TRUSTED_B')
        em['previous_active_waypoint'] = s.current_waypoint
        if s.active_attack_takeover and em['side'] == 'legitimate':
            em.update(receive_status='SUPPRESSED',security_verdict='PASS' if self.protected else 'BYPASSED',business_action='LEGITIMATE_SUPPRESSED_BY_ACTIVE_TAKEOVER')
            self.counts['takeover_suppressed'] += 1
            self.event('TASK_SUPPRESSED',emission_id=eid,reason=em['business_action'],waypoint_id=p['waypoint_id'],active_task=s.current_task_id)
            return
        em.update(receive_status='ACCEPTED',security_verdict='PASS' if self.protected else 'BYPASSED',business_action='TASK_ACTIVATED',decoded_payload=deepcopy(p))
        self.counts[f"{em['side']}_accepted"] += 1
        if self.phase in ('PROTECTED','RECOVERY') and em['side'] == 'legitimate':
            self.counts['recovered_legitimate_accepted'] += 1
        self.event('PACKET_ACCEPTED',emission_id=eid,waypoint_id=p['waypoint_id'],side=em['side'])
        trusted = self.trusted_payload(em, auth, authorized, scope, fresh)
        self.activate(f.claimed_dst_id,p,em['actual_sender_id'],em['side'],eid,trusted)

