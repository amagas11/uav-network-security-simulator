"""Independent integrity, cryptographic, causal and deterministic regeneration checks."""
import base64
from collections import Counter
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from tools.build_waypoint_offline100 import OUTPUT, ROOT
from swarm_sim.waypoint_demo import WaypointRuntime, WaypointConfig, FAMILIES, PHASES, digest, canonical, crc16_arc
from swarm_sim.integrations.person_a.leakage import PersonASecretLeakageAudit
from swarm_sim.eaves_operator_hold import EavesOperatorHoldRuntime, VERSION as HOLD_VERSION


def verify(output=OUTPUT):
    manifest = json.loads((output/'manifest.json').read_text(encoding='utf8'))
    for name,h in manifest['files'].items():
        assert digest((output/name).read_bytes()) == h, f'Hash mismatch {name}'
    for name,h in manifest['source_hashes'].items():
        assert digest((ROOT/name).read_bytes()) == h, f'Source changed {name}; regenerate'
    records = json.loads((output/'records.json').read_text(encoding='utf8'))
    assert len(records) == 100
    assert [r['global_index'] for r in records] == list(range(1,101))
    assert len({r['demo_record_id'] for r in records}) == 100
    assert len({r['emission_id'] for r in records}) == 100
    assert Counter(r['family'] for r in records) == {f:20 for f in FAMILIES}
    if manifest.get('partial_update'):
        baseline=ROOT.parent/'history/V22.1/v8_platform/UAV-project/UAV-project/public/waypoint-offline/v1'
        old=json.loads((baseline/'records.json').read_text(encoding='utf8'))
        preserved=[r for r in records if r['family']!='EAVESDROPPING']
        assert digest(canonical(preserved))==manifest['partial_update']['unchanged_80_sha256']
        for i in [*range(60),*range(80,100)]:
            raw=canonical(old[i])
            assert raw==canonical(records[i])
            assert raw in (baseline/'records.json').read_bytes() and raw in (output/'records.json').read_bytes()
        for family in ('spoofing','fdi','dos','replay'):
            assert (baseline/f'{family}.json').read_bytes()==(output/f'{family}.json').read_bytes()
    checked = []
    for spec in manifest['source_runs']:
        run = json.loads((output/spec['file']).read_text(encoding='utf8'))
        rs = run['records']
        assert rs == [r for r in records if r['family']==spec['family']]
        assert set(r['phase'] for r in rs)==set(PHASES)
        cfg = WaypointConfig(**run['config'])
        hold_profile = run['version'] == HOLD_VERSION
        rt = EavesOperatorHoldRuntime(cfg) if hold_profile else WaypointRuntime(cfg)
        regenerated = rt.run()
        for r,old in zip(regenerated['records'],rs):
            r['global_index']=old['global_index']
        # This re-executes HMAC, AES-GCM, CRC, receive arbitration and motion.
        assert canonical(regenerated)==canonical(run), f'Backend regeneration mismatch {spec["family"]}'
        events = {e['event_id']:e for e in run['events']}
        for fid,entry in run['frames'].items():
            raw = base64.b64decode(entry['wire_b64'])
            assert digest(raw)==entry['wire_sha256']
            wire = json.loads(raw)
            assert wire['crc16_arc']==crc16_arc(canonical(wire['frame']))
            if entry.get('original_packet_ref'):
                old = rt.decode(entry['original_packet_ref'])
                new = rt.decode(fid)
                assert new.app_hmac_tag==old.app_hmac_tag
                assert new.sequence_no==old.sequence_no and new.created_time_s==old.created_time_s
                assert new.protected_payload['waypoint_id']=='X' and old.protected_payload['waypoint_id']=='B'
                assert rt.auth.verify(new,new.protected_payload).result=='FAIL'
        for r in rs:
            assert all(e in events for e in r['event_ids'])
            assert r['trajectory_ref'] in run['trajectories']
            em = run['emissions'][r['emission_id']]
            f = rt.decode(r['frame_id'])
            assert r['hmac_status']==em['hmac_status'] and r['receive_status']==em['receive_status']
            if not f.encrypted:
                assert rt.auth.verify(f,f.protected_payload).result==r['hmac_status'] or r['receive_status']=='BUSINESS_BLOCKED'
            if r['capture_ref']:
                cap = run['captures'][r['capture_ref']]
                assert cap['emission_id'] in run['emissions']
                assert cap['captured_at'] <= em['sent_at']
            related = [events[e] for e in r['event_ids'] if events[e].get('emission_id')==r['emission_id']]
            kinds = [e['event_type'] for e in related]
            assert kinds.index('PACKET_SENT')<kinds.index('LINK_ARRIVED')
            state = r['after']['nodes'][str(cfg.receiver)]
            assert state['current_waypoint']==r['new_active_waypoint']
            assert sum(t['status']=='EXECUTING' for t in state['task_history']) <= 1
            if r['receive_status']=='ACCEPTED':
                assert 'TASK_ACTIVATED' in kinds and 'TASK_EXECUTING' in kinds
                assert kinds.index('SECURITY_CHECKED')<kinds.index('PACKET_ACCEPTED')<kinds.index('TASK_EXECUTING')
                assert r['new_active_waypoint']==r['waypoint_id']
            else:
                assert 'TASK_ACTIVATED' not in kinds
            if r['receive_status']=='BUSINESS_BLOCKED':
                assert 'BUSINESS_RECEIVED' not in kinds and 'PACKET_ACCEPTED' not in kinds
                d = r['dos_observation']
                assert d['observed_pps']==len(d['raw_arrival_emission_ids'])/d['window_s'] >= d['threshold_pps']
                assert state['current_waypoint']=='A'
                if cfg.dos_hold_enabled:
                    assert state['current_task_status']=='DOS_HOLDING'
                    assert state['position']==state['dos_hold']['position_at_hold']
            if cfg.family=='REPLAY' and r['actual_sender_id']==cfg.attacker:
                assert r['frame_id']==r['original_packet_ref']
                assert r['wire_sha256']==run['captures'][r['capture_ref']]['wire_sha256']
                assert r['hmac_status']=='PASS'
                assert r['freshness_status'] in ('DUPLICATE','STALE')
                if r['phase']=='PROTECTED':
                    assert r['receive_status']=='REJECTED'
            if cfg.family=='EAVESDROPPING' and r['phase']=='PROTECTED':
                cap = run['captures'][r['capture_ref']]
                assert cap['readable'] is False and cap['known_waypoint'] is None
                assert 'C' not in r['after']['attacker_known_waypoints']
                assert r['after']['nodes'][str(cfg.attacker)]['current_waypoint']==(None if hold_profile else 'B')
                assert r['encryption_status']=='AES_GCM_PASS'
        if hold_profile:
            stop = next(e for e in run['events'] if e['event_type']=='OPERATOR_STOP_FOLLOW')
            required = ['ENCRYPTION_ENABLED','OPERATOR_STOP_FOLLOW','ATTACKER_ENTER_HOLDING',
                        'ENCRYPTED_C_SENT','RECEIVER_DECRYPT_C','RECEIVER_EXECUTE_C']
            kinds = [e['event_type'] for e in run['events']]
            assert [kinds.index(k) for k in required] == sorted(kinds.index(k) for k in required)
            assert not any('UAV02' in kind or 'UAV03' in kind for kind in kinds)
            hold = next(e for e in run['events'] if e['event_type']=='ATTACKER_ENTER_HOLDING')
            assert hold['node_id']==hold['target_uav_id']==stop['target_uav_id']==cfg.attacker
            for e in run['events']:
                if e['event_type'] in ('RECEIVER_DECRYPT_C','RECEIVER_EXECUTE_C'):
                    assert e['node_id']==cfg.receiver and e['waypoint_id']=='C'
            for r in rs[10:]:
                a = r['after']['nodes'][str(cfg.attacker)]
                assert a['current_task_status']=='HOLDING' and a['current_waypoint'] is None
                assert a['position']==stop['position_at_stop']
                assert a['task_history'][-1]['status']=='CANCELLED_BY_OPERATOR'
                assert r['new_active_waypoint']=='C'
                for sample in run['trajectories'][r['trajectory_ref']]:
                    if sample['sim_time'] >= stop['sim_time']:
                        assert sample['nodes'][str(cfg.attacker)]['position']==stop['position_at_stop']
            assert all(c['decrypt_status']=='NOT_ATTEMPTED_NO_KEY' and c['plaintext_status']=='UNAVAILABLE'
                       for c in run['captures'].values() if not c['readable'])
        assert run['final_state']['nodes'][str(cfg.receiver)]['current_task_status']=='COMPLETED'
        assert not PersonASecretLeakageAudit.scan(run,known_secrets=[rt._aes_key,*rt.auth._keys.values()])
        assert not any(key in (output/spec['file']).read_text() for key in ('_aes_key','_keys','private_key','BEGIN PRIVATE'))
        checked.append({'family':cfg.family,'records':20,'events':len(events),'frames':len(run['frames']),'result':'PASS'})
    return {'result':'PASS','records':100,'checks':'hashes, source hashes, unique IDs, references, phases, real cryptographic regeneration, CRC, FDI diff, raw replay equality, DoS raw rate and HOLD, task exclusivity, motion and completion, no exported keys; independent operator event order, exact HOLD position, C delivery, no attacker plaintext C','runs':checked}


if __name__=='__main__':
    print(json.dumps(verify(),ensure_ascii=False,indent=2))
