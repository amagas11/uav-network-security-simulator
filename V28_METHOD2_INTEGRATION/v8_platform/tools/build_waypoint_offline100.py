"""Generate sealed public evidence from five independent backend runs."""
from pathlib import Path
import json
import sys
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from swarm_sim.waypoint_demo import WaypointConfig, WaypointRuntime, FAMILIES, VERSION, digest
from swarm_sim.eaves_operator_hold import EavesOperatorHoldRuntime

OUTPUT = ROOT/'UAV-project/UAV-project/public/waypoint-offline/v1'


def write(path, data):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(data,ensure_ascii=False,sort_keys=True,separators=(',',':')),encoding='utf8')


def build(output=OUTPUT):
    records, runs, files = [], [], {}
    for n,family in enumerate(FAMILIES):
        runtime_class = EavesOperatorHoldRuntime if family == 'EAVESDROPPING' else WaypointRuntime
        runtime = runtime_class(WaypointConfig(family=family,seed=2201+n))
        run = runtime.run()
        for r in run['records']:
            r['global_index'] = len(records)+1
            records.append(r)
        name = f'{family.lower()}.json'
        write(output/name,run)
        files[name] = digest((output/name).read_bytes())
        runs.append({'run_id':run['run_id'],'seed':run['seed'],'family':family,'file':name,'count':20})
    write(output/'records.json',records)
    files['records.json'] = digest((output/'records.json').read_bytes())
    code_files = ['swarm_sim/waypoint_demo.py','swarm_sim/eaves_operator_hold.py','swarm_sim/application_auth.py','swarm_sim/domain.py','swarm_sim/security.py','tools/build_waypoint_offline100.py']
    manifest = {'dataset_version':VERSION,'record_count':100,'per_family':{f:20 for f in FAMILIES},
         'generated_at':datetime.now(timezone.utc).isoformat(),'generator_version':VERSION,
         'source_hashes':{p:digest((ROOT/p).read_bytes()) for p in code_files},'source_runs':runs,'files':files,
         'dictionary':'OFFLINE100_DATA_DICTIONARY.md','selection_rule':'First 20 step_demo main emissions per independent run; phases 4/6/6/4',
         'security_scope':'Synthetic simulator keys; no keys exported. Public evidence is observer truth, not attacker knowledge.',
         'network_model':'Deterministic direct links; binary DoS with configurable simulated communication-loss HOLD, released only by a trusted accepted task; no real RF or SDK claim.',
         'regeneration_reason':'V24 role-based initial positions affect all five runs; DoS mid-flight HOLD; V23 data archived unchanged.'}
    write(output/'manifest.json',manifest)
    return manifest


if __name__ == '__main__':
    print(json.dumps(build(),ensure_ascii=False,indent=2))
