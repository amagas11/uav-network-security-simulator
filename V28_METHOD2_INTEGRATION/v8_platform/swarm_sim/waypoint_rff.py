"""Pinned feature-level RFF adapter; V27 owns rejection, arbitration and motion.

All 15 UAVs are enrolled, including the designated attacker. Direct UAV frames
have an application source assertion and a simulator link_sender field; we test
the source assertion, preserving both fields, without rewriting any wire bytes.
Self-claiming enrolled hardware (including FLOOD) is intentionally a blind spot.
"""
from collections import deque
from copy import deepcopy
from dataclasses import asdict
from .waypoint_demo import WaypointRuntime, WaypointConfig, digest, canonical
from .waypoint_rff_execution import AdaptableWaypointRuntime
from .rff import RffService
from .rff_policy import RffIngressPolicy
from .simulation import RNGRegistry

SOURCE_COMMIT='94e8f15051ac897da7add4d3ebdd88d2d0c51655'
RFF_FAMILIES=('SPOOFING','FDI','DOS','REPLAY')


class RffWaypointRuntime(AdaptableWaypointRuntime):
    def __init__(self, config=None, *, sinr_db=25., measurement_quality=.95):
        super().__init__(config)
        if self.config.family not in RFF_FAMILIES:
            raise ValueError('Passive eavesdropping is outside RFF scope')
        self.rff_config=dict(detector_id='RFF_METHOD2',source_commit=SOURCE_COMMIT,
            sinr_db=sinr_db,measurement_quality=measurement_quality,
            channel_model='Controlled feature-level channel; fixed SINR/quality, stochastic seeded noise and drift; not measured RF',
            claim_semantics='DIRECT_UAV application origin assertion; original Frame.link_sender_id is separately preserved',
            registered_devices=list(range(1,16)),whitelist=list(range(1,16)),
            enrollment_samples=20,quality_threshold=.45,distance_threshold=3.,min_identity_margin=.5,
            queue_model='Synchronous admission, no pending service queue; queue_ratio=0; pressure uses total arrivals',
            rate_window_s=self.config.rate_window_s)
        self.run_id='rff-'+self.config.family.lower()+'-'+digest(canonical([asdict(self.config),self.rff_config]))[:12]
        self.rff=RffService(RNGRegistry(self.config.seed))
        self.templates=[]
        for node in self.nodes:
            self.rff.register_device(node)
            self.templates.append(asdict(self.rff.enroll(receiver_id=self.config.receiver,device_id=node)))
        self.template_version=digest(canonical(self.templates))
        self.policy=RffIngressPolicy(rate_threshold_pps=self.config.dos_threshold_pps)
        self._all_arrivals=deque();self._admitted_flood=deque();self._admitted=deque()

    def _window(self, values):
        while values and values[0][0] <= self.time-self.config.rate_window_s+1e-9:
            values.popleft()
        return len(values)/self.config.rate_window_s

    def admit_ingress(self, em, f):
        eid=em['emission_id'];flood=f.packet_type=='FLOOD'
        self._all_arrivals.append((self.time,eid))
        if flood:self._flood_arrivals.append((self.time,eid))
        raw=self.observed_rate();total=self._window(self._all_arrivals)
        observation=self.rff.observe(actual_device_id=em['actual_sender_id'],receiver_id=em['receiver_id'],
            sim_time_s=self.time,sinr_db=self.rff_config['sinr_db'],measurement_quality=self.rff_config['measurement_quality'],sample_id=eid+'-rff')
        # Classifier receives only observation, receiver and claim; no actual ID,
        # packet side, payload, authentication/freshness verdict or attack label.
        identity=self.rff.identify(em['receiver_id'],f.claimed_src_id,observation)
        self.policy.policy_mode='ENFORCE' if self.protected else 'OBSERVE_ONLY'
        policy=self.policy.evaluate(sim_time_s=self.time,identification=identity,
            claimed_is_whitelisted=self.rff.template_store.is_whitelisted(em['receiver_id'],f.claimed_src_id),
            predicted_is_whitelisted=self.rff.template_store.is_whitelisted(em['receiver_id'],identity.predicted_device_id),
            queue_ratio=0.,packet_rate_pps=total)
        if not policy.drop:
            self._admitted.append((self.time,eid))
            if flood:self._admitted_flood.append((self.time,eid))
        effective=self._window(self._admitted_flood)
        em['dos_observation']=dict(configured_pps=self.config.flood_pps,observed_pps=raw,
            threshold_pps=self.config.dos_threshold_pps,window_s=self.config.rate_window_s,
            raw_arrival_emission_ids=[x[1] for x in self._flood_arrivals],threshold_reached=raw>=self.config.dos_threshold_pps,
            total_arrival_pps=total,effective_flood_pps=effective,admitted_pps=self._window(self._admitted),queue_ratio=0.)
        if flood:self.event('FLOOD_OBSERVED',emission_id=eid,**em['dos_observation'])
        em['detector_id']='RFF_METHOD2'
        em['rff']=dict(observation=observation.to_online_dict(),identity=identity.to_security_state(),
            policy=asdict(policy),template_version=self.template_version,
            claimed_application_sender=f.claimed_src_id,original_frame_link_sender=f.link_sender_id,
            detector_id='RFF_METHOD2',enforced=self.protected,
            countermeasure=dict(called=policy.drop,action='DROP_PACKET' if policy.drop else 'NONE',executed=False),
            load=deepcopy(em['dos_observation']))
        self.event('RFF_CHECKED',emission_id=eid,frame_id=em['frame_id'],packet_type=f.packet_type,**em['rff'])
        if policy.drop:
            # The existing reject handler owns the receive outcome and counters.
            self.reject(em,policy.reason)
            em['rff']['countermeasure']['executed']=True
            self.event('SHARED_COUNTERMEASURE_EXECUTED',emission_id=eid,detector_id='RFF_METHOD2',
                action='DROP_PACKET',executed=True,reason=policy.reason)
            return False
        if self.config.family=='DOS' and effective>=self.config.dos_threshold_pps:
            self.enter_dos_hold(eid,effective)
            if not flood:
                self.reject(em,'DOS_BINARY_BUSINESS_BLOCK',blocked=True)
                return False
        if flood:
            em.update(receive_status='LOAD_OBSERVED',business_action='NO_WAYPOINT')
            return False
        return True

    def security_enforced(self):
        return False  # Application HMAC/freshness diagnostics are not RFF enforcement.

    def security_rejection(self, em, timed_out, auth, authorized, scope, fresh):
        # HMAC/freshness stay diagnostic only. Payload validity, destination and
        # decoder errors remain shared protocol checks, NOT RFF detections.
        em['shared_protocol_checks']=dict(authorized=authorized,scope=scope,timed_out=timed_out,
            hmac_enforced=False,freshness_enforced=False)
        self.event('SHARED_PROTOCOL_CHECKED',emission_id=em['emission_id'],**em['shared_protocol_checks'])
        return 'SECURITY_TIMEOUT' if timed_out else 'UNAUTHORIZED_DESTINATION' if not authorized or not scope else None

    def trusted_payload(self, em, auth, authorized, scope, fresh):
        return em['rff']['identity']['rff_identity_result']=='MATCH' and authorized and scope

    def step_demo(self):
        record=super().step_demo()
        record['detector_id']='RFF_METHOD2'
        record['rff']=deepcopy(self.emissions[record['emission_id']]['rff'])
        return record

    def export(self):
        data=super().export()
        data.update(version='V28-RFF-1',detector_id='RFF_METHOD2',rff_config=self.rff_config,
            rff_templates=self.templates,template_version=self.template_version)
        return data
