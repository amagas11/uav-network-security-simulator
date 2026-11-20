import base64
import json
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from app.app import app
from swarm_sim.eaves_operator_hold import EavesOperatorHoldRuntime
from swarm_sim.waypoint_demo import WaypointRuntime, WaypointConfig, canonical, digest


@pytest.fixture
def rt():
    return EavesOperatorHoldRuntime()


def follow(rt):
    for _ in range(10): rt.step_demo()


def test_normal_capture_is_passive_and_uses_actual_plaintext(rt):
    r=rt.step_demo()
    cap=rt.captures[r['capture_ref']]
    assert cap['known_waypoint']=='B' and cap['observed_payload']==r['payload_snapshot']
    assert rt._knowledge=={'B':rt.config.waypoints['B']}
    assert rt.states[2].current_task_status=='IDLE'
    assert rt.states[3].current_waypoint=='B'
    assert rt.nodes[3].position_xyz_m != (0,0,60)
    assert all(em['actual_sender_id']==1 for em in rt.emissions.values())


def test_follow_is_local_captured_task_not_injection(rt):
    for _ in range(5): rt.step_demo()
    s=rt.states[2]
    assert s.current_waypoint=='B' and rt.nodes[2].flight_state=='FOLLOWING'
    assert rt.nodes[2].position_xyz_m != (-30,-40,60)
    task=s.task_history[-1]
    assert task['emission_id'] is None and task['capture_id'] in rt.captures
    assert rt.captures[task['capture_id']]['known_waypoint']=='B'
    assert rt.counts['malicious_sent']==0


def test_encryption_alone_never_cancels_motion(rt):
    follow(rt)
    rt.set_phase('PROTECTED')
    old=rt.nodes[2].position_xyz_m
    rt.advance(.5)
    assert rt.nodes[2].position_xyz_m != old
    assert not any(e['event_type']=='OPERATOR_STOP_FOLLOW' for e in rt.events)


def test_operator_cancel_preserves_exact_position_and_history(rt):
    follow(rt)
    old=rt.nodes[2].position_xyz_m
    task=rt.states[2].current_task_id
    rt.set_phase('PROTECTED')
    events=rt.operator_stop_follow('operator:test-human')
    stop=events[0]
    assert stop['event_type']=='OPERATOR_STOP_FOLLOW'
    assert stop['operator_id']=='operator:test-human' and stop['target_uav_id']==2
    assert stop['previous_task_id']==task and stop['previous_waypoint']=='B'
    assert stop['position_at_stop']==list(old) and stop['result']=='APPLIED'
    assert rt.states[2].task_history[-1]['status']=='CANCELLED_BY_OPERATOR'
    assert rt.states[2].current_waypoint is None and rt.states[2].current_task_status=='HOLDING'
    rt.advance(100)
    assert rt.nodes[2].position_xyz_m==old
    assert rt.nodes[2].target_position_xyz_m==old
    assert rt.states[2].direction==[0,0,0]


@pytest.mark.parametrize('operator',['AES-GCM','operator:','automatic-defense'])
def test_stop_requires_explicit_operator_identity(rt,operator):
    follow(rt)
    rt.set_phase('PROTECTED')
    before=rt.snapshot()
    with pytest.raises(ValueError): rt.operator_stop_follow(operator)
    assert rt.snapshot()==before


def test_stop_rejects_non_following_and_unprotected(rt):
    with pytest.raises(ValueError):rt.operator_stop_follow('operator:test')
    rt.set_phase('PROTECTED')
    with pytest.raises(ValueError):rt.operator_stop_follow('operator:test')
    assert rt.states[2].current_task_status=='IDLE'


def test_full_event_order_stable_and_authenticated_c(rt):
    run=rt.run()
    kinds=[e['event_type'] for e in run['events']]
    expected=['ENCRYPTION_ENABLED','OPERATOR_STOP_FOLLOW','ATTACKER_ENTER_HOLDING','ENCRYPTED_C_SENT','RECEIVER_DECRYPT_C','RECEIVER_EXECUTE_C']
    indices=[kinds.index(k) for k in expected]
    assert indices==sorted(indices)
    events=[run['events'][i] for i in indices]
    assert [int(e['event_id'].split('-')[-1]) for e in events]==sorted(int(e['event_id'].split('-')[-1]) for e in events)
    for r in run['records'][10:]:
        assert r['hmac_status']=='PASS' and r['encryption_status']=='AES_GCM_PASS'
        assert r['receive_status']=='ACCEPTED' and r['new_active_waypoint']=='C'
    assert run==EavesOperatorHoldRuntime().run()


def test_ciphertext_listener_has_no_c_or_key(rt):
    run=rt.run()
    for cap in run['captures'].values():
        if not cap['readable']:
            assert cap['known_waypoint'] is None
            assert set(cap['observed_payload'])=={'ciphertext_b64'}
            assert cap['decrypt_status']=='NOT_ATTEMPTED_NO_KEY'
            assert cap['plaintext_status']=='UNAVAILABLE'
            assert cap['capture_status']=='CIPHERTEXT_CAPTURED'
    assert run['final_state']['attacker_known_waypoints']=={'B':rt.config.waypoints['B']}
    assert 2 not in rt.auth._keys
    assert base64.b64encode(rt._aes_key).decode() not in json.dumps(run)


def test_hold_entire_protection_and_recovery_no_restart(rt):
    run=rt.run()
    stop=next(e for e in run['events'] if e['event_type']=='OPERATOR_STOP_FOLLOW')
    for r in run['records'][10:]:
        s=r['after']['nodes']['2']
        assert s['position']==stop['position_at_stop']
        assert s['current_task_status']=='HOLDING' and s['current_waypoint'] is None
        for sample in run['trajectories'][r['trajectory_ref']]:
            assert sample['nodes']['2']['position']==stop['position_at_stop']
    assert run['final_state']['nodes']['3']['current_task_status']=='COMPLETED'
    with pytest.raises(ValueError):rt.start_follow()


@pytest.mark.parametrize('sender,attacker,receiver',[(1,2,3),(4,7,15)])
def test_role_selection_keeps_stop_target_and_receive_consistent(sender,attacker,receiver):
    rt=EavesOperatorHoldRuntime(WaypointConfig(family='EAVESDROPPING',sender=sender,attacker=attacker,receiver=receiver))
    run=rt.run()
    stop=next(e for e in run['events'] if e['event_type']=='OPERATOR_STOP_FOLLOW')
    assert stop['target_uav_id']==attacker
    assert all(r['actual_sender_id']==sender and r['receiver_id']==receiver for r in run['records'])
    assert rt.states[attacker].current_task_status=='HOLDING'


def test_online_operator_entry_and_no_implicit_restart():
    client=TestClient(app)
    token=client.post('/api/waypoint/runs',json={'family':'EAVESDROPPING'}).json()['token']
    url=f'/api/waypoint/runs/{token}'
    assert client.post(url+'/operator-stop-follow',json={}).status_code==409
    for _ in range(10): assert client.post(url+'/step').status_code==200
    before=client.get(url).json()['final_state']['nodes']['2']['position']
    assert client.post(url+'/operator-stop-follow',json={'operator_id':'AES'}).status_code==422
    stopped=client.post(url+'/operator-stop-follow',json={'operator_id':'operator:browser-user'})
    assert stopped.status_code==200
    assert stopped.json()['state']['nodes']['2']['position']==before
    assert stopped.json()['state']['nodes']['2']['current_task_status']=='HOLDING'
    assert client.post(url+'/operator-stop-follow',json={}).status_code==409
    for _ in range(10): assert client.post(url+'/step').status_code==200
    run=client.get(url).json()
    assert run['final_state']['nodes']['2']['position']==before
    assert run['final_state']['nodes']['3']['current_waypoint']=='C'
    assert sum(e['event_type']=='OPERATOR_STOP_FOLLOW' for e in run['events'])==1
    client.delete(url)


@pytest.mark.parametrize('family',['SPOOFING','FDI','REPLAY'])
def test_rejected_new_packet_keeps_previous_attack_task_until_real_b(family):
    rt=WaypointRuntime(WaypointConfig(family=family))
    for _ in range(10):rt.step_demo()
    rt.set_phase('PROTECTED')
    # Send an existing malicious frame without the auxiliary trusted B that the
    # normal FDI capture-and-mutate workflow delivers first. Isolate rejection.
    malicious=next(em for em in reversed(list(rt.emissions.values())) if em['side']=='malicious')
    eid=rt.send(malicious['frame_id'],actual_sender=2,malicious=True)
    rt.advance(.02)
    assert rt.emissions[eid]['receive_status']=='REJECTED'
    assert rt.states[3].current_task_source==2
    assert rt.states[3].current_waypoint==('A' if family=='REPLAY' else 'X')
    rt.legitimate('B')
    assert rt.states[3].current_waypoint=='B' and rt.states[3].current_task_source==1
    assert rt.states[3].task_history[-2]['status']=='SUPERSEDED'


def test_fdi_demo_auxiliary_trusted_b_recovers_before_rejected_mutation():
    rt=WaypointRuntime(WaypointConfig(family='FDI'))
    run=rt.run()
    rejected=run['records'][10]
    assert rejected['receive_status']=='REJECTED' and rejected['new_active_waypoint']=='B'
    kinds=[e for e in run['events'] if e['event_id'] in rejected['event_ids']]
    accepted=next(e for e in kinds if e['event_type']=='PACKET_ACCEPTED')
    failed=next(e for e in kinds if e['event_type']=='PACKET_REJECTED')
    assert kinds.index(accepted)<kinds.index(failed)


def test_replay_full_frame_application_hash_and_actual_emission():
    rt=WaypointRuntime(WaypointConfig(family='REPLAY'))
    run=rt.run()
    for r in run['records']:
        if r['actual_sender_id']!=2:continue
        original=rt.frames[r['original_packet_ref']]
        replay=rt.frames[r['frame_id']]
        assert original['wire_b64']==replay['wire_b64']
        a=rt.decode(r['original_packet_ref']);b=rt.decode(r['frame_id'])
        fields=('claimed_src_id','claimed_dst_id','protected_payload','created_time_s','sequence_no','session_id','app_hmac_tag','app_hmac_key_id')
        assert digest(canonical({k:getattr(a,k) for k in fields}))==digest(canonical({k:getattr(b,k) for k in fields}))
        assert b.link_sender_id==1 and b.route==[1,3]
        em=rt.emissions[r['emission_id']]
        assert em['actual_sender_id']==2 and em['receiver_id']==3
        arrived=next(e for e in rt.events if e['event_type']=='LINK_ARRIVED' and e['emission_id']==r['emission_id'])
        assert arrived['actual_sender_id']==2


def test_partial_update_preserves_other_80_serialized_bytes_and_files():
    root=Path(__file__).resolve().parents[2]
    relative=Path('v8_platform/UAV-project/UAV-project/public/waypoint-offline/v1')
    # V22.1 partial-update contract remains tested against the archived V23
    # dataset. V24 explicitly regenerates all five runs for the role layout.
    old=root/'history/V22'/relative;new=root/'history/V23'/relative
    for family in ('spoofing','fdi','dos','replay'):
        assert (old/f'{family}.json').read_bytes()==(new/f'{family}.json').read_bytes()
    old_records=json.loads((old/'records.json').read_text(encoding='utf8'))
    new_records=json.loads((new/'records.json').read_text(encoding='utf8'))
    assert len(new_records)==100
    for i in [*range(60),*range(80,100)]:
        assert canonical(old_records[i])==canonical(new_records[i])
        raw=json.dumps(old_records[i],ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()
        assert raw in (old/'records.json').read_bytes() and raw in (new/'records.json').read_bytes()
