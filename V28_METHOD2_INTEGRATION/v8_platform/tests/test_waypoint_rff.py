import importlib.util
from pathlib import Path
from dataclasses import replace
import pytest
from swarm_sim.waypoint_demo import WaypointConfig,WaypointRuntime,canonical
from swarm_sim.waypoint_rff_execution import AdaptableWaypointRuntime
from swarm_sim.waypoint_rff import RffWaypointRuntime,RFF_FAMILIES

@pytest.mark.parametrize('family',RFF_FAMILIES)
def test_method1_exact_run_equivalence(family):
    path=Path(__file__).resolve().parents[2]/'verification_v28/waypoint_demo_v27.py'
    spec=importlib.util.spec_from_file_location('swarm_sim._v27_reference',path)
    import sys
    module=importlib.util.module_from_spec(spec);sys.modules[spec.name]=module;spec.loader.exec_module(module)
    assert canonical(AdaptableWaypointRuntime(WaypointConfig(family=family)).run())==canonical(module.WaypointRuntime(module.WaypointConfig(family=family)).run())

@pytest.mark.parametrize('family',RFF_FAMILIES)
@pytest.mark.parametrize('roles',[(1,2,3),(4,7,15),(9,12,6)])
def test_real_runs_and_independence(family,roles):
    rt=RffWaypointRuntime(WaypointConfig(family=family,sender=roles[0],attacker=roles[1],receiver=roles[2]))
    run=rt.run();assert len(run['records'])==20
    assert len(run['rff_templates'])==15 # attacker not artificially excluded
    assert all(e['rff']['observation']['sample_id']==k+'-rff' for k,e in run['emissions'].items())
    if family!='DOS':
        attacks=[e for e in run['emissions'].values() if e['side']=='malicious' and e['rff']['enforced']]
        assert attacks and all(e['rff']['identity']['rff_identity_result']=='MISMATCH' for e in attacks)
        assert all(e['receive_status']=='REJECTED' and e['rff']['countermeasure']['executed'] for e in attacks)
    else:
        protected=[r for r in run['records'] if r['phase']=='PROTECTED']
        assert all(r['receive_status']=='BUSINESS_BLOCKED' for r in protected)
        assert all(r['task_status']=='DOS_HOLDING' for r in protected)
        held=[r['after']['nodes'][str(roles[2])]['position'] for r in run['records'] if r['task_status']=='DOS_HOLDING']
        assert held and all(p==held[0] for p in held)
        release=next(e for e in run['events'] if e['event_type']=='DOS_HOLD_RELEASED')
        accepted=next(e for e in run['events'] if e['event_type']=='PACKET_ACCEPTED' and e['emission_id']==release['emission_id'])
        assert accepted['waypoint_id']=='B' and release['phase']=='RECOVERY'
    assert run['final_state']['nodes'][str(roles[2])]['current_task_status']=='COMPLETED'
    if family=='REPLAY':
        for em in run['emissions'].values():
            if em.get('original_packet_ref'):
                assert run['frames'][em['frame_id']]['wire_b64']==run['frames'][em['original_packet_ref']]['wire_b64']

def test_matching_malicious_hardware_is_not_hmac_detection():
    rt=RffWaypointRuntime();rt.set_phase('PROTECTED')
    fid=rt.create('X',attacker=True)
    eid=rt.send(fid,actual_sender=rt.config.sender)
    rt.advance(.02)
    em=rt.emissions[eid]
    assert em['hmac_status']!='PASS' and em['rff']['identity']['rff_identity_result']=='MATCH'
    assert em['receive_status']=='ACCEPTED' # HMAC cannot be counted as RFF detection
    assert all(not e['enforced'] for e in rt.events if e['event_type']=='SECURITY_CHECKED')

@pytest.mark.parametrize('arrived',[0,7,8,9,20])
def test_rff_self_claiming_flood_uses_effective_arrivals(arrived):
    rt=RffWaypointRuntime(WaypointConfig(family='DOS'))
    rt.legitimate('A');rt.advance(2);rt.set_phase('PROTECTED')
    rt.flood_window(count=arrived)
    assert (rt.states[3].current_task_status=='DOS_HOLDING')==(arrived>=8)
    eid=rt.legitimate('B')
    assert (rt.emissions[eid]['receive_status']=='BUSINESS_BLOCKED')==(arrived>=8)

def test_loss_does_not_turn_configured_rate_into_arrival_evidence():
    rt=RffWaypointRuntime(WaypointConfig(family='DOS',flood_pps=12))
    rt.legitimate('A');rt.advance(2);rt.set_phase('PROTECTED');rt.flood_window(lost=6)
    eid=rt.legitimate('B');em=rt.emissions[eid]
    assert em['dos_observation']['observed_pps']==6 and em['receive_status']=='ACCEPTED'

def test_filtered_flood_can_release_only_on_accepted_b():
    rt=RffWaypointRuntime(WaypointConfig(family='DOS'))
    rt.legitimate('A');rt.advance(2);rt.set_phase('ATTACK');rt.flood_window()
    hold=list(rt.nodes[3].position_xyz_m);assert rt.states[3].current_task_status=='DOS_HOLDING'
    rt.advance(1.1);rt.set_phase('PROTECTED')
    for _ in range(12):
        # Unknown unregistered external radio is a separate boundary fixture,
        # not the default enrolled-UAV02 demonstration.
        rt.send(rt.create(attacker=True,packet_type='FLOOD'),actual_sender=99)
    rt.advance(.02);assert list(rt.nodes[3].position_xyz_m)==hold
    assert rt.states[3].current_task_status=='DOS_HOLDING'
    eid=rt.legitimate('B');assert rt.emissions[eid]['receive_status']=='ACCEPTED'
    assert list(rt.nodes[3].position_xyz_m)==hold
    rt.advance(1);assert list(rt.nodes[3].position_xyz_m)!=hold

def test_low_quality_no_forced_detection_and_no_passive_scope():
    rt=RffWaypointRuntime(measurement_quality=.1);rt.set_phase('PROTECTED')
    eid=rt.attack();rt.advance(.02)
    assert rt.emissions[eid]['rff']['identity']['rff_identity_result']=='LOW_QUALITY'
    assert not rt.emissions[eid]['rff']['countermeasure']['called']
    assert rt.emissions[eid]['receive_status']=='ACCEPTED'
    with pytest.raises(ValueError):RffWaypointRuntime(WaypointConfig(family='EAVESDROPPING'))
