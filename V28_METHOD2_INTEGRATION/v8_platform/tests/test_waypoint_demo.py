from copy import deepcopy
import base64
import json
import math
import pytest
from swarm_sim.waypoint_demo import WaypointConfig, WaypointRuntime, FAMILIES, crc16_arc, canonical


def target(rt):
    return rt.states[rt.config.receiver]


@pytest.mark.parametrize('family',FAMILIES)
def test_four_phases_exclusive_real_motion_completion(family):
    rt = WaypointRuntime(WaypointConfig(family=family))
    run = rt.run()
    assert len(run['records'])==20
    assert {r['phase'] for r in run['records']}=={'NORMAL','ATTACK','PROTECTED','RECOVERY'}
    assert target(rt).current_task_status=='COMPLETED'
    assert not target(rt).active_attack_takeover
    for r in run['records']:
        s = r['after']['nodes'][str(rt.config.receiver)]
        assert sum(t['status']=='EXECUTING' for t in s['task_history']) <= 1
        trajectory = run['trajectories'][r['trajectory_ref']]
        assert trajectory[-1]['nodes'][str(rt.config.receiver)]['position']==s['position']
        for a,b in zip(trajectory,trajectory[1:]):
            distance = math.dist(a['nodes']['3']['position'],b['nodes']['3']['position'])
            assert distance <= rt.config.speed_mps*(b['sim_time']-a['sim_time'])+1e-6
    if family in ('SPOOFING','FDI','REPLAY'):
        evil = 'A' if family=='REPLAY' else 'X'
        assert all(r['new_active_waypoint']==evil for r in run['records'][4:10])
        assert run['records'][5]['business_action']=='LEGITIMATE_SUPPRESSED_BY_ACTIVE_TAKEOVER'
        assert all(r['receive_status']=='REJECTED' for r in run['records'][10:16:2])
        assert all(r['new_active_waypoint']=='B' for r in run['records'][11:])
        assert any(e['event_type']=='TASK_SUPERSEDED' for e in run['events'])
        directions = [r['after']['nodes']['3']['direction'] for r in run['records']]
        assert sum(a*b for a,b in zip(directions[3],directions[4])) < .5


def test_normal_last_accepted_wins_and_one_active():
    rt = WaypointRuntime()
    rt.legitimate('A')
    rt.legitimate('B')
    assert target(rt).current_waypoint=='B'
    assert target(rt).task_history[0]['status']=='SUPERSEDED'
    assert rt.counts['legitimate_executed']==2


@pytest.mark.parametrize('protected',[False,True])
def test_lost_attack_cannot_change_target(protected):
    rt = WaypointRuntime()
    rt.legitimate('B')
    rt.set_phase('PROTECTED' if protected else 'ATTACK')
    rt.send(rt.create('X',attacker=True),loss=True)
    rt.advance(2)
    assert target(rt).current_waypoint=='B'
    assert rt.counts['malicious_arrived']==0 and rt.counts['malicious_executed']==0


def test_spoof_self_constructed_no_legitimate_key():
    rt = WaypointRuntime()
    rt.set_phase('ATTACK')
    eid = rt.attack()
    em = rt.emissions[eid]
    f = rt.decode(em['frame_id'])
    assert em['actual_sender_id']==2 and f.claimed_src_id==1
    assert rt.config.attacker not in rt.auth._keys
    assert not rt.captures and rt.frames[em['frame_id']]['construction']=='SELF_CONSTRUCTED'
    assert rt.auth.verify(f,f.protected_payload).result=='FAIL'
    rt.advance(1)
    assert target(rt).current_waypoint=='X'


def test_fdi_capture_difference_preserves_auth_and_crc():
    rt = WaypointRuntime(WaypointConfig(family='FDI'))
    rt.set_phase('ATTACK')
    eid = rt.attack()
    em = rt.emissions[eid]
    f,old = rt.decode(em['frame_id']),rt.decode(em['original_packet_ref'])
    assert em['capture_ref'] in rt.captures
    for key in ('claimed_src_id','sequence_no','session_id','created_time_s','app_hmac_tag'):
        assert getattr(f,key)==getattr(old,key)
    assert old.protected_payload['waypoint_id']=='B' and f.protected_payload['waypoint_id']=='X'
    rt.advance(1)
    assert em['crc_status']=='PASS' and em['hmac_status']=='FAIL'
    rt.set_phase('PROTECTED')
    eid2=rt.attack()
    rt.advance(1)
    assert rt.emissions[eid2]['security_verdict']=='HMAC_FAIL'
    assert target(rt).current_waypoint=='B'


@pytest.mark.parametrize('rate,blocked',[(0,False),(7,False),(8,True),(9,True),(20,True)])
@pytest.mark.parametrize('protected',[False,True])
def test_dos_binary_threshold_and_recovery(rate,blocked,protected):
    rt = WaypointRuntime(WaypointConfig(family='DOS',flood_pps=rate,dos_threshold_pps=8))
    rt.legitimate('A')
    rt.set_phase('PROTECTED' if protected else 'ATTACK')
    rt.flood_window()
    before=deepcopy(rt.counts)
    e=rt.legitimate('B')
    em=rt.emissions[e]
    assert em['dos_observation']['observed_pps']==rate
    blocked = blocked and not protected
    assert target(rt).current_waypoint==('A' if blocked else 'B')
    for kind in ('business_received','accepted','executed'):
        assert rt.counts['legitimate_'+kind]-before['legitimate_'+kind]==(0 if blocked else 1)
    if blocked:
        rt.set_phase('PROTECTED')
        rt.flood_window()
        rt.legitimate('B')
        assert target(rt).current_waypoint=='B' and rt.counts['recovered_legitimate_accepted']==1


def test_dos_uses_arrivals_not_config_and_drop_not_recovery():
    rt = WaypointRuntime(WaypointConfig(family='DOS',flood_pps=12))
    rt.set_phase('ATTACK')
    rt.flood_window(lost=6)
    e=rt.legitimate('B')
    assert rt.emissions[e]['dos_observation']['observed_pps']==6
    assert rt.counts['malicious_sent']==12 and rt.counts['malicious_arrived']==6
    rt.set_phase('PROTECTED')
    rt.advance(1.1)
    rt.flood_window()
    assert rt.observed_rate()==12
    assert rt.counts['malicious_rejected']==12
    assert rt.counts['recovered_legitimate_accepted']==0


def test_eaves_plain_follow_and_ciphertext_does_not_disclose_C():
    rt = WaypointRuntime(WaypointConfig(family='EAVESDROPPING'))
    rt.set_phase('ATTACK')
    rt.legitimate('B',capture=True)
    rt.advance(2)
    assert rt.states[2].current_waypoint=='B'
    assert rt.nodes[2].position_xyz_m != (-30.,-40.,60.)
    rt.set_phase('PROTECTED')
    e=rt.legitimate('C',encrypted=True,capture=True)
    em=rt.emissions[e]
    cap=rt.captures[em['capture_ref']]
    assert em['encryption_status']=='AES_GCM_PASS' and target(rt).current_waypoint=='C'
    assert cap['readable'] is False and cap['known_waypoint'] is None
    assert set(rt._knowledge)=={'B'} and rt.states[2].current_waypoint=='B'
    assert rt.counts['malicious_sent']==0
    assert any(e['event_type']=='TASK_ACTIVATED' and e.get('capture_id') for e in rt.events)


def test_replay_original_bytes_hmac_pass_freshness_fail():
    rt = WaypointRuntime(WaypointConfig(family='REPLAY'))
    a=rt.legitimate('A',capture=True)
    rt.legitimate('B')
    rt.set_phase('ATTACK')
    e=rt.attack()
    rt.advance(.1)
    assert target(rt).current_waypoint=='A'
    assert rt.emissions[a]['frame_id']==rt.emissions[e]['frame_id']
    assert a!=e
    rt.set_phase('PROTECTED')
    rt.legitimate('B')
    e2=rt.attack()
    rt.advance(.1)
    assert rt.emissions[e2]['hmac_status']=='PASS'
    assert rt.emissions[e2]['freshness_status']=='DUPLICATE'
    assert rt.emissions[e2]['security_verdict']=='REPLAY_FAIL'
    assert target(rt).current_waypoint=='B'


@pytest.mark.parametrize('roles',[(4,7,15),(15,1,8)])
@pytest.mark.parametrize('family',FAMILIES)
def test_role_selection_and_clean_scenario(roles,family):
    rt=WaypointRuntime(WaypointConfig(family=family,sender=roles[0],attacker=roles[1],receiver=roles[2]))
    run=rt.run()
    assert len(rt.nodes)==15
    assert all(r['receiver_id']==roles[2] and r['claimed_sender_id']==roles[0] for r in run['records'])
    assert all(r['actual_sender_id'] in roles[:2] for r in run['records'])
    other=WaypointRuntime(WaypointConfig(family=family))
    assert target(other).current_waypoint is None and not other.captures and not other._queue


@pytest.mark.parametrize('roles',[(1,1,3),(0,2,3),(1,2,16)])
def test_conflicting_roles_rejected(roles):
    with pytest.raises(ValueError):
        WaypointConfig(sender=roles[0],attacker=roles[1],receiver=roles[2])


def test_hmac_valid_sender_still_needs_destination_authorization():
    rt=WaypointRuntime()
    rt.set_phase('PROTECTED')
    e=rt.send(rt.create('X',sender=4))
    rt.advance(.1)
    assert rt.emissions[e]['hmac_status']=='PASS'
    assert rt.emissions[e]['security_verdict']=='UNAUTHORIZED_DESTINATION'
    assert target(rt).current_waypoint is None


def test_configured_multi_sender_authorization():
    rt=WaypointRuntime(WaypointConfig(authorized_senders={3:[1,4]}))
    rt.set_phase('PROTECTED')
    rt.legitimate('A')
    rt.send(rt.create('B',sender=4))
    rt.advance(.1)
    assert target(rt).current_waypoint=='B' and target(rt).current_task_source==4


def test_timeout_fails_closed_keeps_trusted_target():
    rt=WaypointRuntime()
    rt.legitimate('B')
    rt.set_phase('PROTECTED')
    rt.config.simulated_security_delay_s=1
    e=rt.legitimate('X')
    assert rt.emissions[e]['security_verdict']=='SECURITY_TIMEOUT'
    assert target(rt).current_waypoint=='B'


def test_simultaneous_arrival_stable_ordinal():
    def run():
        rt=WaypointRuntime()
        rt.set_phase('ATTACK')
        a=rt.send(rt.create('B'),delay=.5)
        b=rt.send(rt.create('X',attacker=True),delay=.5)
        c=rt.send(rt.create('B'),delay=.5)
        rt.advance(1)
        assert target(rt).current_waypoint=='X'
        assert rt.emissions[c]['receive_status']=='SUPPRESSED'
        assert rt.emissions[a]['arrival_order'] < rt.emissions[b]['arrival_order'] < rt.emissions[c]['arrival_order']
        return rt.export()
    assert run()==run()


def test_no_takeover_configuration_retains_last_wins():
    rt=WaypointRuntime(WaypointConfig(takeover_enabled=False))
    rt.set_phase('ATTACK')
    rt.attack()
    rt.advance(.1)
    rt.legitimate('B')
    assert target(rt).current_waypoint=='B'


def test_crc_failure_never_executes():
    rt=WaypointRuntime()
    fid=rt.create('X',attacker=True)
    e=rt.send(fid)
    entry=rt.frames[fid]
    wire=json.loads(base64.b64decode(entry['wire_b64']))
    wire['crc16_arc'] ^= 1
    entry['wire_b64']=base64.b64encode(canonical(wire)).decode()
    rt.advance(.1)
    assert rt.emissions[e]['security_verdict']=='FORMAT_OR_CRC_FAIL'
    assert target(rt).current_waypoint is None


def test_crc_arc_known_vector():
    assert crc16_arc(b'123456789')==0xBB3D


def test_sealed_dataset_and_replay_reproducibility():
    from tools.verify_waypoint_offline100 import verify
    assert verify()['records']==100


def test_encrypted_corruption_fails_closed_even_with_recomputed_crc():
    rt=WaypointRuntime(WaypointConfig(family='EAVESDROPPING'))
    rt.legitimate('B')
    rt.set_phase('PROTECTED')
    fid=rt.create('C',encrypted=True)
    f=rt.decode(fid)
    raw=bytearray(base64.b64decode(f.protected_payload['ciphertext_b64']))
    raw[0]^=1
    f.protected_payload['ciphertext_b64']=base64.b64encode(raw).decode()
    eid=rt.send(rt.register(f,'malicious'),actual_sender=2)
    rt.advance(.1)
    assert rt.emissions[eid]['crc_status']=='PASS'
    assert rt.emissions[eid]['security_verdict']=='SECURITY_EXCEPTION'
    assert target(rt).current_waypoint=='B'


@pytest.mark.parametrize('family',FAMILIES)
def test_counters_are_event_derived_and_clock_monotonic(family):
    rt=WaypointRuntime(WaypointConfig(family=family))
    rt.run()
    times=[e['sim_time'] for e in rt.events]
    assert times==sorted(times)
    mapping={'generated':'PACKET_GENERATED','sent':'PACKET_SENT','arrived':'LINK_ARRIVED',
             'business_received':'BUSINESS_RECEIVED','accepted':'PACKET_ACCEPTED',
             'rejected':'PACKET_REJECTED','executed':'TASK_EXECUTING'}
    for side in ('legitimate','malicious'):
        for suffix,kind in mapping.items():
            assert rt.counts[f'{side}_{suffix}']==sum(e['event_type']==kind and e.get('side')==side for e in rt.events)


def test_stop_attack_clears_takeover_and_legitimate_resumes():
    rt=WaypointRuntime()
    rt.legitimate('B')
    rt.set_phase('ATTACK')
    rt.attack()
    rt.advance(.1)
    assert target(rt).active_attack_takeover
    rt.set_phase('RECOVERY')
    assert not target(rt).active_attack_takeover
    assert target(rt).current_waypoint=='X'  # No fabricated frontend restoration.
    eid=rt.legitimate('B')
    assert target(rt).current_waypoint=='B'
    assert rt.emissions[eid]['receive_status']=='ACCEPTED'


def test_dataset_tampering_detected(tmp_path):
    from tools.build_waypoint_offline100 import OUTPUT
    from tools.verify_waypoint_offline100 import verify
    import shutil
    for p in OUTPUT.iterdir():
        shutil.copy2(p,tmp_path/p.name)
    p=tmp_path/'records.json'
    data=json.loads(p.read_text(encoding='utf8'))
    data[4]['hmac_status']='PASS'
    p.write_text(json.dumps(data),encoding='utf8')
    with pytest.raises(AssertionError,match='Hash mismatch'):
        verify(tmp_path)
