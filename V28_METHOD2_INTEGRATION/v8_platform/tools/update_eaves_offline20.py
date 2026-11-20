"""Replace ONLY Eaves records 061-080; retain V22's other run bytes and references."""
import json
from datetime import datetime, timezone
from tools.build_waypoint_offline100 import OUTPUT, ROOT, write
from swarm_sim.waypoint_demo import WaypointConfig, canonical, digest
from swarm_sim.eaves_operator_hold import EavesOperatorHoldRuntime, VERSION


def update(output=OUTPUT):
    manifest = json.loads((output/'manifest.json').read_text(encoding='utf8'))
    records = json.loads((output/'records.json').read_text(encoding='utf8'))
    old = json.loads((output/'eavesdropping.json').read_text(encoding='utf8'))
    keep = [r for r in records if r['family'] != 'EAVESDROPPING']
    protected_files = {n:digest((output/n).read_bytes()) for n in manifest['files'] if n not in ('eavesdropping.json','records.json')}
    run = EavesOperatorHoldRuntime(WaypointConfig(**old['config'])).run()
    for i, record in enumerate(run['records'],61): record['global_index'] = i
    records[60:80] = run['records']
    assert canonical(keep) == canonical([r for r in records if r['family'] != 'EAVESDROPPING'])
    write(output/'eavesdropping.json',run)
    write(output/'records.json',records)
    assert all(digest((output/n).read_bytes())==h for n,h in protected_files.items())
    manifest.update(dataset_version=VERSION, generator_version=VERSION, generated_at=datetime.now(timezone.utc).isoformat(),
                    partial_update={'indices':[61,80], 'unchanged_80_sha256':digest(canonical(keep)),
                                    'baseline_zip_sha256':'9d5af6579da8e3eac6adcac870381907ded3b0a860875a3f37394e785e6f69e4'})
    manifest['files'] = {n:digest((output/n).read_bytes()) for n in manifest['files']}
    for spec in manifest['source_runs']:
        if spec['family']=='EAVESDROPPING': spec.update(run_id=run['run_id'],version=VERSION)
    for name in ('swarm_sim/eaves_operator_hold.py','tools/update_eaves_offline20.py'):
        manifest['source_hashes'][name] = digest((ROOT/name).read_bytes())
    write(output/'manifest.json',manifest)
    return {'result':'PASS','replaced_records':20,'unchanged_records':80,'unchanged_run_hashes':protected_files,
            'unchanged_80_sha256':digest(canonical(keep))}


if __name__ == '__main__':
    print(json.dumps(update(),indent=2))
