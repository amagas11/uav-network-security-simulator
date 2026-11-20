"""V24 arrival-time safety HOLD and release causality, independent of UI."""
from copy import deepcopy
import math
import pytest
from swarm_sim.waypoint_demo import WaypointRuntime, WaypointConfig, FAMILIES
from swarm_sim.eaves_operator_hold import EavesOperatorHoldRuntime

@pytest.mark.parametrize('roles',[(1,2,3),(4,7,15),(9,12,6)])
@pytest.mark.parametrize('rate',[0,7,8,9,20])
def test_arrival_threshold_exact_motion_and_trusted_release(roles,rate):
    sender,attacker,receiver=roles
    rt=WaypointRuntime(WaypointConfig(family='DOS',sender=sender,attacker=attacker,receiver=receiver,flood_pps=rate))
    start=rt.nodes[receiver].position_xyz_m
    rt.legitimate('A'); rt.advance(3)
    rt.set_phase('ATTACK')
    before=rt.nodes[receiver].position_xyz_m; time=rt.time
    rt.flood_window()
    state=rt.states[receiver]
    holds=[e for e in rt.events if e['event_type']=='DOS_HOLD_ENTERED']
    if rate<8:
        assert not holds and state.current_task_status=='EXECUTING'
        eid=rt.legitimate('B');assert rt.emissions[eid]['receive_status']=='ACCEPTED'
        return
    assert len(holds)==1
    hold=holds[0]; point=tuple(hold['position_at_hold'])
    assert hold['sim_time']==pytest.approx(time+rt.config.link_latency_s)
    assert hold['observed_pps']==8 and hold['threshold_pps']==8
    assert point!=start and point!=tuple(rt.config.waypoints['A'])
    assert math.dist(before,point)==pytest.approx(rt.config.speed_mps*rt.config.link_latency_s)
    assert math.dist(start,point)+math.dist(point,rt.config.waypoints['A'])==pytest.approx(math.dist(start,rt.config.waypoints['A']))
    assert state.current_task_status=='DOS_HOLDING'
    assert state.task_history[-1]['status']=='PAUSED_BY_DOS'
    counts=deepcopy(rt.counts)
    eid=rt.legitimate('B');assert rt.emissions[eid]['receive_status']=='BUSINESS_BLOCKED'
    for key in ('business_received','accepted','executed'):
        assert counts['legitimate_'+key]==rt.counts['legitimate_'+key]
    for _ in range(5):
        rt.advance(.1);rt.flood_window()
        assert rt.nodes[receiver].position_xyz_m==point
    assert len([e for e in rt.events if e['event_type']=='DOS_HOLD_ENTERED'])==1
    rt.set_phase('PROTECTED'); rt.advance(2)
    assert rt.nodes[receiver].position_xyz_m==point and state.current_task_status=='DOS_HOLDING'
    rt.flood_window()
    fid=rt.create('B');eid=rt.send(fid,loss=True);rt.advance(1)
    assert rt.nodes[receiver].position_xyz_m==point
    # A rejected new command must not release HOLD.
    bad=rt.send(rt.create('X',attacker=True));rt.advance(.1)
    assert rt.emissions[bad]['receive_status']=='REJECTED' and state.current_task_status=='DOS_HOLDING'
    eid=rt.legitimate('B')
    assert state.current_task_status=='EXECUTING' and state.current_waypoint=='B'
    assert rt.nodes[receiver].position_xyz_m==point
    kinds=[e['event_type'] for e in rt.events if e.get('emission_id')==eid]
    for a,b in zip(['PACKET_SENT','LINK_ARRIVED','SECURITY_CHECKED','PACKET_ACCEPTED','DOS_HOLD_RELEASED','TASK_ACTIVATED'],['LINK_ARRIVED','SECURITY_CHECKED','PACKET_ACCEPTED','DOS_HOLD_RELEASED','TASK_ACTIVATED','TASK_EXECUTING']):
        assert kinds.index(a)<kinds.index(b)
    rt.advance(.25)
    assert math.dist(point,rt.nodes[receiver].position_xyz_m)==pytest.approx(3.5)
    rt.set_phase('RECOVERY');rt.advance(90)
    assert state.current_task_status=='COMPLETED'
    assert list(rt.nodes[receiver].position_xyz_m)==rt.config.waypoints['B']

def test_configured_12_actual_6_does_not_hold():
    rt=WaypointRuntime(WaypointConfig(family='DOS',flood_pps=12))
    rt.legitimate('A');rt.advance(2);rt.set_phase('ATTACK');rt.flood_window(lost=6)
    assert rt.observed_rate()==6 and rt.states[3].current_task_status=='EXECUTING'
    assert not any(e['event_type']=='DOS_HOLD_ENTERED' for e in rt.events)

def test_hold_policy_can_be_disabled_without_changing_binary_blocking():
    rt=WaypointRuntime(WaypointConfig(family='DOS',dos_hold_enabled=False))
    rt.legitimate('A');rt.set_phase('ATTACK');rt.flood_window();eid=rt.legitimate('B')
    assert rt.emissions[eid]['receive_status']=='BUSINESS_BLOCKED'
    assert rt.states[3].current_task_status=='EXECUTING'

@pytest.mark.parametrize('roles',[(1,2,3),(4,7,15),(9,12,6)])
@pytest.mark.parametrize('family',FAMILIES)
def test_all_families_role_layout_complete_and_dos_hold(roles,family):
    c=WaypointConfig(family=family,sender=roles[0],attacker=roles[1],receiver=roles[2])
    rt=(EavesOperatorHoldRuntime if family=='EAVESDROPPING' else WaypointRuntime)(c)
    for role in ('sender','attacker','receiver'):
        assert list(rt.nodes[getattr(c,role)].position_xyz_m)==c.initial_positions[role]
    assert min(math.dist(c.initial_positions[a],c.initial_positions[b]) for a,b in [('sender','attacker'),('sender','receiver'),('attacker','receiver')])>140
    run=rt.run()
    assert len(run['records'])==20 and len({r['phase'] for r in run['records']})==4
    assert run['final_state']['nodes'][str(c.receiver)]['current_task_status']=='COMPLETED'
    assert all(not rt.states[i].task_history for i in range(1,16) if i not in roles)
    if family=='DOS':
        assert run['records'][3]['task_status']=='EXECUTING'
        h=next(e for e in run['events'] if e['event_type']=='DOS_HOLD_ENTERED')
        release=next(e for e in run['events'] if e['event_type']=='DOS_HOLD_RELEASED')
        for r in run['records'][4:10]:
            assert r['after']['nodes'][str(c.receiver)]['position']==h['position_at_hold']
            assert r['receive_status']=='BUSINESS_BLOCKED' and r['task_status']=='DOS_HOLDING'
        assert release['position']==h['position_at_hold']
        assert run['records'][10]['new_active_waypoint']=='B'
    if family=='EAVESDROPPING':
        assert rt.states[c.attacker].current_task_status=='HOLDING'
        assert 'C' not in rt._knowledge

def test_protection_toggle_and_attack_stop_without_task_never_release_hold():
    rt=WaypointRuntime(WaypointConfig(family='DOS'))
    rt.legitimate('A');rt.advance(2);rt.set_phase('ATTACK');rt.flood_window()
    p=rt.nodes[3].position_xyz_m
    rt.set_phase('PROTECTED');rt.advance(10);rt.set_phase('RECOVERY');rt.advance(10)
    assert rt.nodes[3].position_xyz_m==p and rt.states[3].current_task_status=='DOS_HOLDING'

def test_only_new_trusted_B_releases_dos_hold_not_reissued_old_A():
    rt=WaypointRuntime(WaypointConfig(family='DOS'))
    rt.legitimate('A');rt.advance(2);rt.set_phase('ATTACK');rt.flood_window()
    p=rt.nodes[3].position_xyz_m
    rt.set_phase('PROTECTED')
    for wp in ('A','C'):
        eid=rt.legitimate(wp)
        assert rt.emissions[eid]['security_verdict']=='DOS_HOLD_REQUIRES_TRUSTED_B'
        rt.advance(2)
        assert rt.nodes[3].position_xyz_m==p and rt.states[3].current_task_status=='DOS_HOLDING'
    rt.legitimate('B');assert rt.states[3].current_task_status=='EXECUTING'
