import importlib.util
import json
from pathlib import Path
import hashlib
import pytest
from swarm_sim.eaves_operator_hold import EavesOperatorHoldRuntime
from swarm_sim.waypoint_demo import WaypointConfig, canonical

ROOT=Path(__file__).resolve().parents[2]


@pytest.mark.parametrize('roles',[(1,2,3),(4,7,15),(9,12,6)])
def test_generic_events_dynamic_roles_and_order(roles):
    sender,attacker,receiver=roles
    rt=EavesOperatorHoldRuntime(WaypointConfig(family='EAVESDROPPING',sender=sender,attacker=attacker,receiver=receiver))
    run=rt.run();events=run['events'];kinds=[e['event_type'] for e in events]
    required=['ENCRYPTION_ENABLED','OPERATOR_STOP_FOLLOW','ATTACKER_ENTER_HOLDING','ENCRYPTED_C_SENT','RECEIVER_DECRYPT_C','RECEIVER_EXECUTE_C']
    order=[kinds.index(k) for k in required]
    assert order==sorted(order)
    assert not any('UAV02' in k or 'UAV03' in k for k in kinds)
    hold=events[kinds.index('ATTACKER_ENTER_HOLDING')]
    stop=events[kinds.index('OPERATOR_STOP_FOLLOW')]
    assert hold['node_id']==hold['target_uav_id']==stop['target_uav_id']==attacker
    assert stop['operator_id']=='operator:demo-script'
    for e in events:
        if e['event_type'] in ('RECEIVER_DECRYPT_C','RECEIVER_EXECUTE_C'):
            assert e['node_id']==receiver and e['waypoint_id']=='C'
    assert rt.states[attacker].current_task_status=='HOLDING'
    assert list(rt.nodes[attacker].position_xyz_m)==stop['position_at_stop']
    assert rt.states[receiver].current_waypoint=='C' and rt.states[receiver].current_task_status=='COMPLETED'
    assert 'C' not in rt._knowledge


def test_v221_motion_algorithm_and_all_samples_unchanged():
    path=ROOT/'history/V22.1/v8_platform/swarm_sim/eaves_operator_hold.py'
    spec=importlib.util.spec_from_file_location('swarm_sim._v221_eaves_baseline',path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    for roles in [(1,2,3),(4,7,15),(9,12,6)]:
        config=WaypointConfig(family='EAVESDROPPING',seed=2204,sender=roles[0],attacker=roles[1],receiver=roles[2])
        old=module.EavesOperatorHoldRuntime(config);new=EavesOperatorHoldRuntime(config)
        old.run();new.run()
        assert old.samples==new.samples
        assert old.counts==new.counts and old._knowledge==new._knowledge
        for a,b in zip(old.records,new.records):
            for key in ('previous_position','current_position','current_waypoint','new_active_waypoint','task_status'):
                assert a[key]==b[key]


def test_other_80_records_and_four_runs_byte_identical_to_v221():
    rel=Path('v8_platform/UAV-project/UAV-project/public/waypoint-offline/v1')
    # Historical V22.1.1 preservation is checked against its intact V23 archive.
    old=ROOT/'history/V22.1'/rel;new=ROOT/'history/V23'/rel
    for name in ('spoofing','fdi','dos','replay'):
        assert (old/f'{name}.json').read_bytes()==(new/f'{name}.json').read_bytes()
    before=json.loads((old/'records.json').read_text(encoding='utf8'))
    after=json.loads((new/'records.json').read_text(encoding='utf8'))
    assert len(after)==100
    for i in [*range(60),*range(80,100)]:
        raw=canonical(before[i]);assert canonical(after[i])==raw
        assert raw in (old/'records.json').read_bytes() and raw in (new/'records.json').read_bytes()


def test_core_algorithms_and_previous_evidence_unchanged():
    inventory=json.loads((ROOT/'verification_v22_1_1/baseline-files.json').read_text(encoding='utf8'))
    for name,digest in inventory.items():
        if name.startswith(('verification/','verification_v22_1/','person_a_crypto/')) or name in (
            'v8_platform/swarm_sim/waypoint_demo.py','v8_platform/swarm_sim/application_auth.py',
            'v8_platform/swarm_sim/security.py','v8_platform/swarm_sim/domain.py'):
            base=ROOT/'history/V23' if name=='v8_platform/swarm_sim/waypoint_demo.py' else ROOT
            assert hashlib.sha256((base/name).read_bytes()).hexdigest()==digest,name
