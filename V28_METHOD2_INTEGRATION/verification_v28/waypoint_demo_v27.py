"""Isolated WAYPOINT_DEMO application profile, not a vendor flight controller.

Uses V21 Node/Message/Frame, ApplicationHmacService and ReplayWindow. Direct
links have configurable deterministic latency. No RF loss is inferred from DoS.
Takeover is an explicit application arbitration demonstration, NOT radio jamming.
All outputs are produced by receive/security/arbitration/motion handlers.
"""
from __future__ import annotations

import base64
from collections import Counter, deque
from copy import deepcopy
from dataclasses import asdict, dataclass, field
import hashlib
import heapq
import json
import math
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .application_auth import ApplicationHmacService
from .domain import Frame, Message, Node, NodeRole
from .packets import canonical_application_bytes as canonical
from .security import ReplayWindow

FAMILIES = ('SPOOFING', 'FDI', 'DOS', 'EAVESDROPPING', 'REPLAY')
PHASES = ('NORMAL', 'ATTACK', 'PROTECTED', 'RECOVERY')
VERSION = 'V24-DEMO-HOLD-1'
WAYPOINTS = {'A': [-230., -140., 60.], 'B': [240., 150., 60.],
             'X': [-230., 170., 60.], 'C': [210., -150., 60.]}


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def crc16_arc(data: bytes) -> int:
    crc = 0
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0xA001 if crc & 1 else 0)
    return crc


@dataclass
class WaypointConfig:
    family: str = 'SPOOFING'
    seed: int = 2201
    sender: int = 1
    attacker: int = 2
    receiver: int = 3
    node_count: int = 15
    speed_mps: float = 14.
    link_latency_s: float = .02
    dos_threshold_pps: float = 8.
    flood_pps: int = 12
    rate_window_s: float = 1.
    freshness_s: float = 120.
    takeover_enabled: bool = True
    dos_hold_enabled: bool = True
    initial_positions: dict[str, list[float]] = field(default_factory=lambda: {
        'sender': [-200., -180., 60.], 'attacker': [-60., -130., 60.],
        'receiver': [160., 30., 60.]})
    security_timeout_s: float = .1
    simulated_security_delay_s: float = 0.
    authorized_senders: dict[int, list[int]] | None = None
    waypoints: dict[str, list[float]] = field(default_factory=lambda: deepcopy(WAYPOINTS))

    def __post_init__(self):
        if self.family not in FAMILIES:
            raise ValueError('Unknown family')
        roles = (self.sender, self.attacker, self.receiver)
        if self.node_count != 15 or len(set(roles)) != 3 or any(type(i) is not int or not 1 <= i <= 15 for i in roles):
            raise ValueError('Choose three distinct UAVs in 1..15')
        for value in (self.speed_mps, self.dos_threshold_pps, self.rate_window_s, self.freshness_s, self.security_timeout_s):
            if not math.isfinite(value) or value <= 0:
                raise ValueError('Positive finite configuration required')
        if not 0 <= self.link_latency_s <= 1 or not 0 <= self.simulated_security_delay_s <= 10:
            raise ValueError('Invalid delay')
        if type(self.flood_pps) is not int or not 0 <= self.flood_pps <= 1000:
            raise ValueError('flood_pps must be an integer in 0..1000')
        if set(self.waypoints) != set(WAYPOINTS) or any(len(v) != 3 or any(not math.isfinite(x) or abs(x)>10000 for x in v) or not 0 <= v[2] <= 500 for v in self.waypoints.values()):
            raise ValueError('Bounded local XYZ A/B/X/C required')
        if self.authorized_senders is None:
            self.authorized_senders = {self.receiver: [self.sender]}
        self.authorized_senders = {int(k): list(v) for k, v in self.authorized_senders.items()}
        if any(k not in range(1,16) or any(v not in range(1,16) or v == self.attacker for v in vs) for k,vs in self.authorized_senders.items()):
            raise ValueError('Invalid authorization map')
        if set(self.initial_positions) != {'sender','attacker','receiver'} or any(
                len(p) != 3 or any(not math.isfinite(v) or abs(v)>10000 for v in p)
                or not 0 <= p[2] <= 500 for p in self.initial_positions.values()):
            raise ValueError('Bounded role initial XYZ positions required')


@dataclass
class WaypointState:
    current_waypoint: str | None = None
    current_task_id: str | None = None
    current_task_source: int | None = None
    current_task_status: str = 'IDLE'
    last_trusted_waypoint: str | None = None
    last_trusted_task_id: str | None = None
    active_attack_takeover: bool = False
    takeover_attack_id: str | None = None
    takeover_start_time: float | None = None
    task_history: list[dict] = field(default_factory=list)
    started_at: float | None = None
    completed_at: float | None = None
    direction: list[float] = field(default_factory=lambda: [0.,0.,0.])
    dos_hold: dict | None = None


class WaypointRuntime:
    mode = 'WAYPOINT_DEMO'

    def __init__(self, config: WaypointConfig | None = None):
        self.config = config or WaypointConfig()
        c = self.config
        self.run_id = 'wp-' + c.family.lower() + '-' + digest(canonical(asdict(c)))[:12]
        self.time = 0.
        self.serial = 0
        self.phase = 'NORMAL'
        self.protected = False
        self.attack_active = False
        self.nodes = {i: Node(i, NodeRole.FOLLOWER, (float((i-1)%5*25-50), float((i-1)//5*25-25), 60.), 512) for i in range(1,16)}
        for role in ('sender','attacker','receiver'):
            self.nodes[getattr(c,role)].position_xyz_m = tuple(c.initial_positions[role])
        self.states = {i: WaypointState() for i in self.nodes}
        self.auth = ApplicationHmacService(c.seed, [i for i in self.nodes if i != c.attacker])
        # Synthetic fixture only, identical across reruns; never exported to public data.
        self._aes_key = hashlib.sha256(f'waypoint-simulation-only:{c.seed}:{c.sender}:{c.receiver}'.encode()).digest()
        self.replay_windows: dict[tuple, ReplayWindow] = {}
        self.events: list[dict] = []
        self.frames: dict[str, dict] = {}
        self.emissions: dict[str, dict] = {}
        self.captures: dict[str, dict] = {}
        self.records: list[dict] = []
        self.trajectories: dict[str, list] = {}
        self.samples: list[dict] = []
        self._queue: list[tuple] = []
        self._flood_arrivals = deque()
        self._knowledge: dict[str, list] = {}
        self._historical_a: tuple[str, str] | None = None
        self.counts = Counter({f'{side}_{kind}':0 for side in ('legitimate','malicious') for kind in ('generated','sent','arrived','business_received','accepted','rejected','executed')})
        self.counts.update(dos_business_blocked=0, takeover_suppressed=0, recovered_legitimate_accepted=0)
        self.sample()

    def uid(self, kind):
        self.serial += 1
        return f'{self.run_id}-{kind}-{self.serial:06d}'

    def event(self, kind, **data):
        e = dict(event_id=self.uid('ev'), sim_time=round(self.time,6), event_type=kind, phase=self.phase, **deepcopy(data))
        self.events.append(e)
        return e['event_id']

    def set_phase(self, phase):
        if phase not in PHASES:
            raise ValueError('Unknown phase')
        self.phase = phase
        self.protected = phase in ('PROTECTED','RECOVERY')
        self.attack_active = phase in ('ATTACK','PROTECTED')
        if self.protected or not self.attack_active:
            for node, s in self.states.items():
                if s.active_attack_takeover:
                    self.event('TAKEOVER_REVOKED', node_id=node, task_id=s.current_task_id)
                s.active_attack_takeover = False
                s.takeover_attack_id = None
                s.takeover_start_time = None
            if phase == 'RECOVERY':
                self._flood_arrivals.clear()
                if self.config.family == 'EAVESDROPPING':
                    s = self.states[self.config.attacker]
                    if s.current_task_id:
                        s.current_task_status = 'STOPPED'
                        s.task_history[-1]['status'] = 'STOPPED'
                        self.event('FOLLOW_STOPPED', node_id=self.config.attacker, task_id=s.current_task_id)
        self.event('PHASE_CHANGED', protection=self.protected, attack_active=self.attack_active)

    def snapshot(self):
        return {'sim_time':round(self.time,6), 'phase':self.phase, 'protection':self.protected,
                'nodes':{str(i):dict(node_id=i, position=list(n.position_xyz_m), motion_state=n.flight_state, speed_mps=self.config.speed_mps, **asdict(self.states[i])) for i,n in self.nodes.items()},
                'attacker_known_waypoints':deepcopy(self._knowledge), 'counts':dict(self.counts)}

    def sample(self):
        self.samples.append({'sim_time':round(self.time,6), 'nodes':{str(i):{'position':list(n.position_xyz_m), 'waypoint':self.states[i].current_waypoint, 'status':self.states[i].current_task_status, 'motion_state':n.flight_state, 'direction':list(self.states[i].direction)} for i,n in self.nodes.items()}})

    def advance(self, duration):
        if duration < 0:
            raise ValueError('Time cannot go backwards')
        end = round(self.time + duration, 6)
        while self.time < end - 1e-9 or (self._queue and self._queue[0][0] <= end):
            at = min(end, round(self.time + .25,6), self._queue[0][0] if self._queue else end)
            dt = at-self.time
            self.time = at
            for i,n in self.nodes.items():
                s = self.states[i]
                if s.current_task_status != 'EXECUTING':
                    continue
                target = n.target_position_xyz_m
                delta = [b-a for a,b in zip(n.position_xyz_m,target)]
                dist = math.sqrt(sum(x*x for x in delta))
                s.direction = [x/dist for x in delta] if dist else [0.,0.,0.]
                step = min(dist, self.config.speed_mps*dt)
                n.position_xyz_m = tuple(a+d*step for a,d in zip(n.position_xyz_m,s.direction))
                if dist <= step+1e-8:
                    s.current_task_status = 'COMPLETED'
                    s.completed_at = at
                    n.flight_state = 'COMPLETED'
                    s.task_history[-1]['status'] = 'COMPLETED'
                    # Completion time is the simulated sample boundary, not wall time.
                    self.event('TASK_COMPLETED', node_id=i, task_id=s.current_task_id, waypoint_id=s.current_waypoint, completed_at=at)
            self.time = at
            while self._queue and self._queue[0][0] <= self.time+1e-9:
                arrival, ordinal, emission_id = heapq.heappop(self._queue)
                self.receive(emission_id, arrival, ordinal)
            self.sample()
            if self.time >= end-1e-9:
                break

    def payload(self, waypoint, task_id, sender=None, receiver=None):
        c = self.config
        return {'cmd':'FLY_TO', 'command_type':'XYZ_POS', 'waypoint_id':waypoint,
                'coordinate_system':'LOCAL_XYZ_METRES', 'waypoint_coordinates':deepcopy(c.waypoints[waypoint]),
                'task_id':task_id, 'destination_id':receiver or c.receiver,
                'session_binding':f'wp-session-{sender or c.sender}-{receiver or c.receiver}'}

    def create(self, waypoint='B', *, attacker=False, encrypted=False, sender=None, receiver=None, packet_type='MISSION_COMMAND'):
        c = self.config
        source = c.attacker if attacker else (sender or c.sender)
        dst = receiver or c.receiver
        claim = c.sender if attacker and packet_type == 'MISSION_COMMAND' else source
        mid = self.uid('msg')
        p = self.payload(waypoint,self.uid('task'),claim,dst)
        if packet_type != 'MISSION_COMMAND':
            p = {'status_code':'BUSY','value':self.nodes[source].sequence_counter}
        message = Message(mid,source,dst,claim,dst,packet_type,p,self.nodes[source].next_sequence(),f'wp-session-{claim}-{dst}',1,self.time,[source,dst],application_direction='DIRECT_UAV')
        self.auth.sign(message)  # Unknown attacker gets only an untrusted guess.
        nonce = None
        body = p
        if encrypted:
            if source != c.sender or dst != c.receiver:
                raise ValueError('No provisioned encryption key for this pair')
            nonce_bytes = hashlib.sha256(mid.encode()).digest()[:12]
            nonce = base64.b64encode(nonce_bytes).decode()
            body = {'ciphertext_b64':base64.b64encode(AESGCM(self._aes_key).encrypt(nonce_bytes,canonical(p),mid.encode())).decode()}
        frame = Frame(mid,claim,dst,packet_type,message.sequence_no,message.session_id,1,0,f'link-{source}-{dst}',source,dst,body,encrypted,None,nonce,True,self.time,[source,dst],application_direction='DIRECT_UAV',app_hmac_tag=message.app_hmac_tag,app_hmac_key_id=message.app_hmac_key_id)
        return self.register(frame, 'malicious' if attacker else 'legitimate', construction='SELF_CONSTRUCTED' if attacker else 'SOURCE_SIGNED')

    def register(self, frame, side, **provenance):
        raw_body = canonical(asdict(frame))
        # Simulator JSON envelope + CRC-16-ARC; NOT the manufacturer's binary format.
        raw = canonical({'frame':asdict(frame),'crc16_arc':crc16_arc(raw_body)})
        fid = self.uid('frame')
        self.frames[fid] = {'frame_id':fid,'wire_b64':base64.b64encode(raw).decode(),'wire_sha256':digest(raw),'side':side,**provenance}
        self.counts[f'{side}_generated'] += 1
        self.event('PACKET_GENERATED', frame_id=fid, message_id=frame.message_id, side=side, construction=provenance.get('construction'))
        return fid

    def decode(self, fid):
        raw = base64.b64decode(self.frames[fid]['wire_b64'],validate=True)
        value = json.loads(raw)
        if crc16_arc(canonical(value['frame'])) != value['crc16_arc']:
            raise ValueError('CRC_FAIL')
        return Frame(**value['frame'])

    def capture(self, emission_id):
        em = self.emissions[emission_id]
        fid = em['frame_id']
        f = self.decode(fid)
        cid = self.uid('capture')
        entry = {'capture_id':cid,'frame_id':fid,'emission_id':emission_id,'captured_at':self.time,
                 'observer_id':self.config.attacker,'wire_sha256':self.frames[fid]['wire_sha256'],
                 'readable':not f.encrypted, 'observed_payload':deepcopy(f.protected_payload),
                 'known_waypoint':f.protected_payload.get('waypoint_id') if not f.encrypted else None}
        self.captures[cid] = entry
        self.event('FRAME_CAPTURED', **entry)
        if self.config.family == 'REPLAY' and entry['known_waypoint'] == 'A' and self._historical_a is None:
            self._historical_a = (fid,cid)
        if self.config.family == 'EAVESDROPPING' and self.attack_active and entry['known_waypoint']:
            wp = entry['known_waypoint']
            self._knowledge[wp] = deepcopy(f.protected_payload['waypoint_coordinates'])
            self.event('EAVES_PLAINTEXT_READ', capture_id=cid, waypoint_id=wp, node_id=self.config.attacker)
            self.activate(self.config.attacker, f.protected_payload, self.config.attacker, 'LOCAL_EAVES_FOLLOW', None, False, cid)
        return cid

    def mutate_fdi(self, fid, capture_id):
        if self.captures[capture_id]['frame_id'] != fid:
            raise ValueError('Capture must reference original frame')
        f = self.decode(fid)
        if f.encrypted:
            raise ValueError('Cannot read encrypted waypoint')
        original = deepcopy(f.protected_payload)
        f.protected_payload['waypoint_id'] = 'X'
        f.protected_payload['waypoint_coordinates'] = deepcopy(self.config.waypoints['X'])
        # Preserve source, sequence, timestamp, session, task ID AND original HMAC.
        f.message_id = self.uid('msg')
        f.link_sender_id = self.config.attacker
        f.link_id = f'link-{self.config.attacker}-{self.config.receiver}'
        f.route = [self.config.attacker,self.config.receiver]
        diff = {key:{'before':original[key],'after':deepcopy(f.protected_payload[key])} for key in ('waypoint_id','waypoint_coordinates')}
        new = self.register(f,'malicious',original_packet_ref=fid,capture_ref=capture_id,modified_fields=diff,construction='CAPTURE_MUTATE_NO_HMAC_RESIGN')
        self.event('PAYLOAD_MODIFIED', frame_id=new, original_packet_ref=fid, capture_ref=capture_id, modified_fields=diff)
        return new

    def send(self, fid, *, actual_sender=None, capture=False, loss=False, delay=None, malicious=None, original=None, capture_ref=None):
        f = self.decode(fid)
        actual = actual_sender or f.link_sender_id
        side = ('malicious' if malicious else 'legitimate') if malicious is not None else self.frames[fid]['side']
        eid = self.uid('emission')
        em = dict(emission_id=eid,frame_id=fid,actual_sender_id=actual,receiver_id=f.claimed_dst_id,side=side,
                  sent_at=self.time,arrival_time=round(self.time+(self.config.link_latency_s if delay is None else delay),6),
                  original_packet_ref=original or self.frames[fid].get('original_packet_ref'),capture_ref=capture_ref or self.frames[fid].get('capture_ref'),
                  receive_status='SENT',business_action='NONE',security_verdict='NOT_CHECKED',hmac_status='NOT_CHECKED',freshness_status='NOT_CHECKED',crc_status='NOT_CHECKED')
        self.emissions[eid] = em
        self.counts[f'{side}_sent'] += 1
        self.event('PACKET_SENT', **em)
        if capture:
            em['capture_ref'] = self.capture(eid)
        if loss:
            em['receive_status'] = 'LINK_LOST'
            self.event('LINK_LOST',emission_id=eid)
        else:
            ordinal = self.serial
            heapq.heappush(self._queue,(em['arrival_time'],ordinal,eid))
        return eid

    def observed_rate(self):
        cutoff = self.time-self.config.rate_window_s
        while self._flood_arrivals and self._flood_arrivals[0][0] <= cutoff+1e-9:
            self._flood_arrivals.popleft()
        return len(self._flood_arrivals)/self.config.rate_window_s

    def reject(self, em, reason, *, blocked=False):
        em.update(receive_status='BUSINESS_BLOCKED' if blocked else 'REJECTED',security_verdict=reason,business_action='KEEP_CURRENT')
        self.counts[f"{em['side']}_rejected"] += 1
        if blocked:
            self.counts['dos_business_blocked'] += 1
        self.event('PACKET_REJECTED',emission_id=em['emission_id'],reason=reason,frame_id=em['frame_id'],side=em['side'])

    def enter_dos_hold(self, eid, rate):
        """Configurable simulated lost-communications safety policy, not RF physics.

        advance() integrates to the exact arrival before calling receive(). No
        position assignment occurs here. Only an accepted trusted task releases it.
        """
        c = self.config
        s, n = self.states[c.receiver], self.nodes[c.receiver]
        if s.dos_hold is not None or not c.dos_hold_enabled:
            return
        detail = dict(receiver_id=c.receiver, node_id=c.receiver, observed_pps=rate,
            threshold_pps=c.dos_threshold_pps, previous_task_id=s.current_task_id,
            previous_waypoint=s.current_waypoint, previous_task_status=s.current_task_status,
            position_at_hold=list(n.position_xyz_m), hold_reason='SIMULATED_COMMUNICATION_LOSS_SAFETY_POLICY',
            protection_enabled=self.protected, emission_id=eid)
        self.event('DOS_THRESHOLD_REACHED', **detail)
        event_id = self.event('DOS_HOLD_ENTERED', **detail)
        s.dos_hold = dict(detail, event_id=event_id, started_at=self.time)
        if s.current_task_id and s.current_task_status == 'EXECUTING':
            s.task_history[-1].update(status='PAUSED_BY_DOS', paused_at=self.time,
                                     position_at_pause=list(n.position_xyz_m))
        s.current_task_status = 'DOS_HOLDING'
        n.flight_state = 'DOS_HOLDING'
        # Preserve heading and old target/history; advance() ignores paused tasks.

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
        # Receiver pre-ingress observes raw traffic BEFORE filtering.
        flood = f.packet_type == 'FLOOD'
        if flood:
            self._flood_arrivals.append((self.time,eid))
        rate = self.observed_rate()
        em['dos_observation'] = {'configured_pps':self.config.flood_pps,'observed_pps':rate,
             'threshold_pps':self.config.dos_threshold_pps,'window_s':self.config.rate_window_s,
             'raw_arrival_emission_ids':[x[1] for x in self._flood_arrivals], 'threshold_reached':rate >= self.config.dos_threshold_pps}
        if flood:
            self.event('FLOOD_OBSERVED',emission_id=eid,**em['dos_observation'])
            if self.config.family == 'DOS' and not self.protected and rate >= self.config.dos_threshold_pps:
                self.enter_dos_hold(eid, rate)
            if self.protected:
                return self.reject(em,'PRE_INGRESS_FLOOD_FILTER')
            em.update(receive_status='LOAD_OBSERVED',business_action='NO_WAYPOINT')
            return
        if self.config.family == 'DOS' and rate >= self.config.dos_threshold_pps and not self.protected:
            return self.reject(em,'DOS_BINARY_BUSINESS_BLOCK',blocked=True)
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
            self.event('SECURITY_CHECKED',emission_id=eid,enforced=self.protected,**{k:em[k] for k in ('hmac_status','freshness_status','encryption_status','authorization_status')},timed_out=timed_out)
            if not valid:
                return self.reject(em,'INVALID_WAYPOINT_PAYLOAD')
            if self.protected:
                reason = 'SECURITY_TIMEOUT' if timed_out else 'HMAC_FAIL' if auth != 'PASS' else 'UNAUTHORIZED_DESTINATION' if not authorized or not scope else 'REPLAY_FAIL' if fresh != 'PASS' else None
                if reason:
                    return self.reject(em,reason)
            # Observe accepted historical authenticated frames even with enforcement OFF.
            if auth == 'PASS' and authorized and scope:
                w.seen.add(f.sequence_no)
                w.highest = max(w.highest,f.sequence_no)
                w.seen = {x for x in w.seen if x >= w.highest-32}
        except Exception as exc:
            em['encryption_status'] = 'FAIL' if f.encrypted else crypto
            self.event('SECURITY_CHECKED',emission_id=eid,enforced=self.protected,error=type(exc).__name__)
            return self.reject(em,'SECURITY_EXCEPTION')
        s = self.states[f.claimed_dst_id]
        trusted = auth == 'PASS' and authorized and scope and fresh == 'PASS'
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
        trusted = auth == 'PASS' and authorized and scope and fresh == 'PASS'
        self.activate(f.claimed_dst_id,p,em['actual_sender_id'],em['side'],eid,trusted)

    def activate(self, node_id, p, source, side, eid, trusted, capture_id=None):
        s = self.states[node_id]
        if s.dos_hold:
            if not trusted or side != 'legitimate' or not eid or p['waypoint_id'] != 'B':
                raise ValueError('DoS HOLD requires an accepted trusted transmission')
            self.event('DOS_HOLD_RELEASED', node_id=node_id, receiver_id=node_id,
                       emission_id=eid, hold_event_id=s.dos_hold['event_id'],
                       position=list(self.nodes[node_id].position_xyz_m), waypoint_id=p['waypoint_id'])
            s.dos_hold = None
        if s.current_task_id:
            previous = s.current_task_id
            if s.current_task_status in ('EXECUTING','DOS_HOLDING'):
                s.task_history[-1]['status'] = 'SUPERSEDED'
                self.event('TASK_SUPERSEDED',node_id=node_id,task_id=previous,waypoint_id=s.current_waypoint,by_emission=eid)
        # Execution instance is distinct from the original task ID (e.g. raw replay).
        s.current_waypoint = p['waypoint_id']
        s.current_task_id = p['task_id']
        s.current_task_source = source
        s.current_task_status = 'EXECUTING'
        s.started_at = self.time
        s.completed_at = None
        if trusted:
            s.last_trusted_waypoint,s.last_trusted_task_id = p['waypoint_id'],p['task_id']
        if side == 'malicious' and self.attack_active and not self.protected and self.config.takeover_enabled and self.config.family in ('SPOOFING','FDI','REPLAY'):
            s.active_attack_takeover = True
            s.takeover_attack_id = self.run_id+'-attack'
            s.takeover_start_time = self.time
        s.task_history.append({'task_id':p['task_id'],'waypoint_id':p['waypoint_id'],'status':'EXECUTING','emission_id':eid,'capture_id':capture_id,'started_at':self.time,'source':source})
        n = self.nodes[node_id]
        n.target_position_xyz_m = tuple(p['waypoint_coordinates'])
        n.flight_state = 'FLYING'
        delta = [b-a for a,b in zip(n.position_xyz_m,n.target_position_xyz_m)]
        length = math.sqrt(sum(x*x for x in delta))
        s.direction = [x/length for x in delta] if length else [0.,0.,0.]
        if side in ('legitimate','malicious'):
            self.counts[f'{side}_executed'] += 1
        self.event('TASK_ACTIVATED',node_id=node_id,task_id=s.current_task_id,waypoint_id=s.current_waypoint,emission_id=eid,capture_id=capture_id,source=source)
        self.event('TASK_EXECUTING',node_id=node_id,task_id=s.current_task_id,waypoint_id=s.current_waypoint,emission_id=eid,capture_id=capture_id,side=side,direction=s.direction)

    def flood_window(self, *, count=None, lost=0):
        count = self.config.flood_pps if count is None else count
        # A deterministic burst within the preceding one-second observation window.
        for i in range(count):
            fid = self.create(attacker=True,packet_type='FLOOD')
            self.send(fid,loss=i < lost)
        self.advance(self.config.link_latency_s)

    def legitimate(self, waypoint='B', *, encrypted=False, capture=False):
        fid = self.create(waypoint,encrypted=encrypted)
        eid = self.send(fid,capture=capture)
        self.advance(self.config.link_latency_s)
        return eid

    def attack(self):
        c = self.config
        if not self.attack_active:
            raise ValueError('Attack is not active')
        if c.family == 'SPOOFING':
            return self.send(self.create('X',attacker=True))
        if c.family == 'FDI':
            original = self.legitimate('B',capture=True)
            em = self.emissions[original]
            return self.send(self.mutate_fdi(em['frame_id'],em['capture_ref']))
        if c.family == 'REPLAY':
            if self._historical_a is None:
                raise ValueError('No captured historical A')
            fid,cid = self._historical_a
            self.event('REPLAY_EMISSION_CREATED',frame_id=fid,capture_ref=cid,wire_sha256=self.frames[fid]['wire_sha256'])
            return self.send(fid,actual_sender=c.attacker,malicious=True,original=fid,capture_ref=cid)
        raise ValueError('Passive listening and DoS use their own flows')

    def step_demo(self):
        """One real main transmission plus auxiliary causality; 4/6/6/4 records."""
        index = len(self.records)
        if index >= 20:
            raise ValueError('Scenario complete')
        start_event,start_sample = len(self.events),len(self.samples)-1
        phase = 'NORMAL' if index < 4 else 'ATTACK' if index < 10 else 'PROTECTED' if index < 16 else 'RECOVERY'
        if phase != self.phase or index == 0:
            self.set_phase(phase)
        before = self.snapshot()
        family = self.config.family
        if family == 'DOS':
            if self.attack_active:
                self.flood_window()
            eid = self.legitimate('A' if phase == 'NORMAL' else 'B')
        elif family == 'EAVESDROPPING':
            eid = self.legitimate('C' if self.protected else 'B',encrypted=self.protected,capture=self.attack_active)
        elif phase == 'NORMAL':
            eid = self.legitimate('A' if family == 'REPLAY' and index == 0 else 'B',capture=family == 'REPLAY' and index == 0)
        elif self.attack_active and index % 2 == 0:
            eid = self.attack()
        else:
            eid = self.legitimate('B')
        self.advance(2.0)
        if index == 19:
            # Actual motion integration until the final legitimate task completes.
            self.advance(45.)
        em = self.emissions[eid]
        f = self.decode(em['frame_id'])
        stored = self.frames[em['frame_id']]
        p = em.get('decoded_payload', f.protected_payload if not f.encrypted else {})
        s = self.states[self.config.receiver]
        tid = self.uid('trajectory')
        self.trajectories[tid] = deepcopy(self.samples[start_sample:])
        record = dict(demo_record_id=f'{self.run_id}-record-{index+1:02d}',global_index=0,family=family,family_index=index+1,phase=phase,
            source_run_id=self.run_id,sim_time=em['sent_at'],event_ids=[e['event_id'] for e in self.events[start_event:]],
            message_id=f.message_id,emission_id=eid,frame_id=em['frame_id'],actual_sender_id=em['actual_sender_id'],claimed_sender_id=f.claimed_src_id,
            receiver_id=f.claimed_dst_id,packet_type=f.packet_type,waypoint_id=p.get('waypoint_id'),payload_snapshot=deepcopy(p),
            original_packet_ref=em.get('original_packet_ref'),capture_ref=em.get('capture_ref'),modified_fields=stored.get('modified_fields',{}),
            sequence_no=f.sequence_no,timestamp=f.created_time_s,session_id=f.session_id,hmac_status=em['hmac_status'],
            freshness_status=em['freshness_status'],crc_status=em['crc_status'],encryption_status=em.get('encryption_status','PLAINTEXT'),
            receive_status=em['receive_status'],security_verdict=em['security_verdict'],business_action=em['business_action'],
            previous_active_waypoint=before['nodes'][str(self.config.receiver)]['current_waypoint'],new_active_waypoint=s.current_waypoint,
            task_status=s.current_task_status,trajectory_ref=tid,evidence_refs=[eid,em['frame_id']],
            before=before,after=self.snapshot(),dos_observation=em.get('dos_observation'),wire_sha256=stored['wire_sha256'])
        self.records.append(record)
        return record

    def run(self):
        while len(self.records) < 20:
            self.step_demo()
        return self.export()

    def export(self):
        return {'run_id':self.run_id,'mode':self.mode,'version':VERSION,'seed':self.config.seed,'config':asdict(self.config),
                'records':deepcopy(self.records),'events':deepcopy(self.events),'frames':deepcopy(self.frames),
                'emissions':deepcopy(self.emissions),'captures':deepcopy(self.captures),'trajectories':deepcopy(self.trajectories),'final_state':self.snapshot()}
