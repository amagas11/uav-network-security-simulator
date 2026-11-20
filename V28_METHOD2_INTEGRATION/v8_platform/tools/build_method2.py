"""Generate ONLY independent RFF data. Never writes method1 files."""
from pathlib import Path
import sys, json
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from swarm_sim.waypoint_rff import RffWaypointRuntime,RFF_FAMILIES,SOURCE_COMMIT
from swarm_sim.waypoint_demo import WaypointConfig,digest
OUTPUT=ROOT/'UAV-project/UAV-project/public/waypoint-offline/method2'
def write(p,value):
    p.parent.mkdir(parents=True,exist_ok=True)
    p.write_text(json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(',',':')),encoding='utf8')
def build(output=OUTPUT):
    records=[];specs=[];files={}
    for family,seed in [('SPOOFING',2201),('FDI',2202),('DOS',2203),('REPLAY',2205)]:
        run=RffWaypointRuntime(WaypointConfig(family=family,seed=seed)).run()
        for r in run['records']:
            r['global_index']=len(records)+1;records.append(r)
        name=family.lower()+'.json';write(output/name,run)
        files[name]=digest((output/name).read_bytes())
        specs.append(dict(run_id=run['run_id'],family=family,file=name,count=20))
    write(output/'records.json',records);files['records.json']=digest((output/'records.json').read_bytes())
    code=['swarm_sim/rff.py','swarm_sim/rff_policy.py','swarm_sim/waypoint_rff.py','swarm_sim/waypoint_rff_execution.py','swarm_sim/waypoint_demo.py','swarm_sim/simulation.py','tools/build_method2.py']
    manifest=dict(dataset_version='V28-RFF-1',detector_id='RFF_METHOD2',source_commit=SOURCE_COMMIT,
        record_count=80,per_family={f:20 for f in RFF_FAMILIES},source_runs=specs,files=files,
        source_hashes={p:digest((ROOT/p).read_bytes()) for p in code},
        selection_rule='First 20 actual step_demo main emissions per run: 4 NORMAL/6 ATTACK/6 PROTECTED/4 RECOVERY',
        limitations='Feature-level simulation; all 15 radios enrolled; self-claiming trusted hardware floods may pass RFF; HMAC/freshness diagnostic only; no passive eaves RFF.')
    write(output/'manifest.json',manifest)
    return manifest
if __name__=='__main__':print(json.dumps(build(),ensure_ascii=False,indent=2))
