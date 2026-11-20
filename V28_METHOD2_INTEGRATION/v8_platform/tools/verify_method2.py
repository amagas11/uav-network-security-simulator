"""Integrity, references, independent detector recomputation and actual rerun."""
from pathlib import Path
import sys,json,base64
from dataclasses import asdict
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from swarm_sim.waypoint_demo import WaypointConfig,digest,canonical
from swarm_sim.waypoint_rff import RffWaypointRuntime,RFF_FAMILIES,SOURCE_COMMIT
from swarm_sim.rff import RffService,RffObservation
from swarm_sim.simulation import RNGRegistry
from tools.build_method2 import OUTPUT
def verify(output=OUTPUT):
    m=json.loads((output/'manifest.json').read_text());assert m['source_commit']==SOURCE_COMMIT
    for n,h in m['files'].items():assert digest((output/n).read_bytes())==h,n
    records=json.loads((output/'records.json').read_text());assert len(records)==80
    assert [r['global_index'] for r in records]==list(range(1,81))
    report=[]
    for spec in m['source_runs']:
        run=json.loads((output/spec['file']).read_text());rs=[r for r in records if r['family']==spec['family']]
        assert len(rs)==20 and rs==run['records']
        assert {r['phase'] for r in rs}=={'NORMAL','ATTACK','PROTECTED','RECOVERY'}
        c=WaypointConfig(**run['config']);runtime=RffWaypointRuntime(c);fresh=runtime.run()
        for a,b in zip(fresh['records'],rs):a['global_index']=b['global_index']
        assert canonical(fresh)==canonical(run),'full deterministic rerun differs'
        service=RffService(RNGRegistry(c.seed))
        for i in range(1,16):service.register_device(i);service.enroll(receiver_id=c.receiver,device_id=i)
        assert digest(canonical(run['rff_templates']))==run['template_version']
        events={e['event_id']:e for e in run['events']}
        drops=0
        for eid,em in run['emissions'].items():
            if em['receive_status']=='SENT':continue
            evidence=em['rff'];o=RffObservation(**evidence['observation'])
            identity=service.identify(em['receiver_id'],evidence['claimed_application_sender'],o)
            assert identity.to_security_state()==evidence['identity']
            assert o.sample_id==eid+'-rff'
            assert any(e['event_type']=='RFF_CHECKED' and e.get('emission_id')==eid for e in events.values())
            if evidence['countermeasure']['called']:
                assert em['receive_status']=='REJECTED' and evidence['countermeasure']['executed'];drops+=1
            if em.get('original_packet_ref') and c.family=='REPLAY':
                assert run['frames'][em['frame_id']]['wire_b64']==run['frames'][em['original_packet_ref']]['wire_b64']
        for r in rs:
            assert all(e in events for e in r['event_ids'])
            assert r['frame_id'] in run['frames'] and r['trajectory_ref'] in run['trajectories']
            assert run['trajectories'][r['trajectory_ref']][-1]['sim_time']==r['after']['sim_time']
        report.append(dict(family=c.family,records=20,rff_emissions=len(run['emissions']),shared_drops=drops,
            final_status=run['final_state']['nodes'][str(c.receiver)]['current_task_status'],
            protected_blocked=sum(r['receive_status']=='BUSINESS_BLOCKED' for r in rs if r['phase']=='PROTECTED')))
    return dict(result='PASS',records=80,source_commit=SOURCE_COMMIT,runs=report)
if __name__=='__main__':print(json.dumps(verify(),ensure_ascii=False,indent=2))
