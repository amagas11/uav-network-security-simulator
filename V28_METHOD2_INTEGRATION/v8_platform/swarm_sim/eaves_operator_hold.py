"""V22.1 Eaves profile. V22 WaypointRuntime remains reproducible unchanged.

Encryption changes confidentiality only. A separate, auditable operator action
cancels the local follow task. No radio control or automatic AES stop is modeled.
"""
from copy import deepcopy
from .waypoint_demo import WaypointRuntime, WaypointConfig

VERSION = 'V24-EAVES-ROLE-LAYOUT-1'


class EavesOperatorHoldRuntime(WaypointRuntime):
    def __init__(self, config=None):
        super().__init__(config or WaypointConfig(family='EAVESDROPPING'))
        if self.config.family != 'EAVESDROPPING':
            raise ValueError('This profile is only for Eavesdropping')
        self.run_id += '-operator-hold-v1.1'
        self._record_event_cursor = 0
        self._last_plain_capture = None
        self.stop_event_id = None

    def set_phase(self, phase):
        # Do not call V22's RECOVERY follow-stop: HOLD is already established.
        if phase not in ('NORMAL', 'ATTACK', 'PROTECTED', 'RECOVERY'):
            raise ValueError('Unknown phase')
        was_encrypted = self.protected
        self.phase = phase
        self.protected = phase in ('PROTECTED', 'RECOVERY')
        self.attack_active = phase in ('ATTACK', 'PROTECTED')
        self.event('PHASE_CHANGED', protection=self.protected, attack_active=self.attack_active)
        if self.protected and not was_encrypted:
            self.event('ENCRYPTION_ENABLED', sender_id=self.config.sender,
                       receiver_id=self.config.receiver, algorithm='AES-GCM',
                       scope='CONFIDENTIALITY_ONLY_NO_MOTION_COMMAND')

    def capture(self, emission_id):
        # Base capture has a V22 automatic local-follow side effect. Suppress it;
        # the V22.1 operator profile starts a local task from captured data below.
        active = self.attack_active
        self.attack_active = False
        try:
            cid = super().capture(emission_id)
        finally:
            self.attack_active = active
        cap = self.captures[cid]
        encrypted = not cap['readable']
        cap.update(encryption_status='AES_GCM' if encrypted else 'PLAINTEXT',
                   capture_status='CIPHERTEXT_CAPTURED' if encrypted else 'PLAINTEXT_CAPTURED',
                   plaintext_status='UNAVAILABLE' if encrypted else 'AVAILABLE',
                   decrypt_status='NOT_ATTEMPTED_NO_KEY' if encrypted else 'NOT_REQUIRED')
        self.event('EAVES_CAPTURE_RESULT', **cap)
        if cap['known_waypoint']:
            p = cap['observed_payload']
            self._knowledge[p['waypoint_id']] = deepcopy(p['waypoint_coordinates'])
            self._last_plain_capture = cid
            self.event('EAVES_PLAINTEXT_READ', capture_id=cid, node_id=self.config.attacker,
                       waypoint_id=p['waypoint_id'])
        return cid

    def start_follow(self):
        if self.stop_event_id:
            raise ValueError('Explicit new operator authorization required after HOLD')
        if not self._last_plain_capture:
            raise ValueError('No captured plaintext to follow')
        cid = self._last_plain_capture
        p = deepcopy(self.captures[cid]['observed_payload'])
        p['task_id'] = self.uid('local-follow-task')
        self.activate(self.config.attacker, p, self.config.attacker,
                      'LOCAL_EAVES_FOLLOW', None, False, cid)
        self.nodes[self.config.attacker].flight_state = 'FOLLOWING'
        self.event('FOLLOWING_STARTED', node_id=self.config.attacker,
                   task_id=p['task_id'], waypoint_id=p['waypoint_id'], capture_id=cid)

    def operator_stop_follow(self, operator_id):
        """Shared online/offline business command; never called by AES code."""
        s = self.states[self.config.attacker]
        n = self.nodes[self.config.attacker]
        if not operator_id.startswith('operator:') or not operator_id[9:].strip():
            raise ValueError('An explicit operator identity is required')
        if not self.protected:
            raise ValueError('Enable encryption before this demonstration command')
        if n.flight_state != 'FOLLOWING' or s.current_task_status != 'EXECUTING':
            raise ValueError('Target UAV is not FOLLOWING')
        position = list(n.position_xyz_m)
        self.stop_event_id = self.event('OPERATOR_STOP_FOLLOW', operator_id=operator_id,
            target_uav_id=self.config.attacker, previous_task_id=s.current_task_id,
            previous_waypoint=s.current_waypoint, position_at_stop=position,
            stop_reason='ENCRYPTION_PROTECTION_STAGE', result='APPLIED')
        s.task_history[-1].update(status='CANCELLED_BY_OPERATOR', cancelled_at=self.time,
                                 cancellation_event_id=self.stop_event_id)
        s.current_waypoint = None
        s.current_task_id = None
        s.current_task_source = None
        s.current_task_status = 'HOLDING'
        s.direction = [0., 0., 0.]
        n.target_position_xyz_m = n.position_xyz_m
        n.flight_state = 'HOLDING'
        self.event('ATTACKER_ENTER_HOLDING', node_id=self.config.attacker, target_uav_id=self.config.attacker,
                   operator_event_id=self.stop_event_id, position=position,
                   motion_target=None, status='HOLDING')
        self.sample()
        return deepcopy(self.events[-2:])

    def snapshot(self):
        value = super().snapshot()
        for key, state in value['nodes'].items():
            state['motion_state'] = self.nodes[int(key)].flight_state
        return value

    def sample(self):
        super().sample()
        for key, state in self.samples[-1]['nodes'].items():
            state['motion_state'] = self.nodes[int(key)].flight_state

    def send(self, fid, **kwargs):
        eid = super().send(fid, **kwargs)
        if self.decode(fid).encrypted:
            self.event('ENCRYPTED_C_SENT', emission_id=eid, sender_id=self.config.sender)
        return eid

    def activate(self, node_id, p, source, side, eid, trusted, capture_id=None):
        encrypted = eid and self.emissions[eid].get('encryption_status') == 'AES_GCM_PASS'
        if encrypted:
            self.event('RECEIVER_DECRYPT_C', emission_id=eid, node_id=self.config.receiver,
                       decrypt_status='SUCCESS', waypoint_id=p['waypoint_id'])
        super().activate(node_id, p, source, side, eid, trusted, capture_id)
        if encrypted:
            self.event('RECEIVER_EXECUTE_C', emission_id=eid, node_id=self.config.receiver, waypoint_id=p['waypoint_id'],
                       task_id=self.states[self.config.receiver].current_task_id)

    def step_demo(self):
        index = len(self.records)
        if index >= 20:
            raise ValueError('Scenario complete')
        start_event, start_sample = self._record_event_cursor, len(self.samples)-1
        before = self.snapshot()
        phase = 'NORMAL' if index < 4 else 'ATTACK' if index < 10 else 'PROTECTED' if index < 16 else 'RECOVERY'
        if phase != self.phase or index == 0:
            self.set_phase(phase)
        if index == 4:
            self.start_follow()
        if index == 10 and self.stop_event_id is None:
            # Deterministic demo operator, invoking the SAME public business command
            # as /operator-stop-follow; explicitly independent of encryption.
            self.operator_stop_follow('operator:demo-script')
        eid = self.legitimate('C' if self.protected else 'B', encrypted=self.protected,
                              capture=phase != 'RECOVERY')
        self.advance(2.)
        if index == 19:
            self.advance(45.)
        em = self.emissions[eid]
        f = self.decode(em['frame_id'])
        p = em['decoded_payload']
        s = self.states[self.config.receiver]
        tid = self.uid('trajectory')
        self.trajectories[tid] = deepcopy(self.samples[start_sample:])
        cap = self.captures.get(em['capture_ref'], {})
        after = self.snapshot()
        record = dict(demo_record_id=f'{self.run_id}-record-{index+1:02d}', global_index=0,
            family='EAVESDROPPING',family_index=index+1,phase=phase,source_run_id=self.run_id,
            sim_time=em['sent_at'],event_ids=[e['event_id'] for e in self.events[start_event:]],
            message_id=f.message_id,emission_id=eid,frame_id=em['frame_id'],
            actual_sender_id=em['actual_sender_id'],claimed_sender_id=f.claimed_src_id,
            receiver_id=f.claimed_dst_id,packet_type=f.packet_type,waypoint_id=p['waypoint_id'],
            payload_snapshot=deepcopy(p),original_packet_ref=None,capture_ref=em['capture_ref'],
            modified_fields={},sequence_no=f.sequence_no,timestamp=f.created_time_s,session_id=f.session_id,
            hmac_status=em['hmac_status'],freshness_status=em['freshness_status'],crc_status=em['crc_status'],
            encryption_status=em['encryption_status'],capture_status=cap.get('capture_status'),
            plaintext_status=cap.get('plaintext_status'),decrypt_status=cap.get('decrypt_status'),
            receive_status=em['receive_status'],security_verdict=em['security_verdict'],business_action=em['business_action'],
            previous_active_waypoint=before['nodes'][str(self.config.receiver)]['current_waypoint'],
            new_active_waypoint=s.current_waypoint,task_status=s.current_task_status,
            previous_position=before['nodes'][str(self.config.attacker)]['position'],
            current_position=after['nodes'][str(self.config.attacker)]['position'],
            current_waypoint=after['nodes'][str(self.config.attacker)]['current_waypoint'],
            operator_stop_event_id=self.stop_event_id,trajectory_ref=tid,evidence_refs=[eid,em['frame_id']],
            before=before,after=after,dos_observation=em['dos_observation'],wire_sha256=self.frames[em['frame_id']]['wire_sha256'])
        self.records.append(record)
        self._record_event_cursor = len(self.events)
        return record

    def export(self):
        value = super().export()
        value['version'] = VERSION
        return value
