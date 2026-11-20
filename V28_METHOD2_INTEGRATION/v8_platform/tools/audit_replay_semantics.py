"""Read-only audit of exact sealed Frame bytes and application authentication input."""
import base64, json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from tools.build_waypoint_offline100 import OUTPUT
from swarm_sim.domain import Frame
from swarm_sim.application_auth import canonical_mac_data
from swarm_sim.waypoint_demo import canonical, digest


def audit():
    run=json.loads((OUTPUT/'replay.json').read_text(encoding='utf8'))
    results=[]
    for r in run['records']:
        if r['actual_sender_id']!=run['config']['attacker']:continue
        original=base64.b64decode(run['frames'][r['original_packet_ref']]['wire_b64'])
        replay=base64.b64decode(run['frames'][r['frame_id']]['wire_b64'])
        assert original==replay
        a=Frame(**json.loads(original)['frame']);b=Frame(**json.loads(replay)['frame'])
        application_fields=('message_id','claimed_src_id','claimed_dst_id','packet_type','protected_payload',
                            'sequence_no','session_id','created_time_s','application_direction','app_hmac_tag','app_hmac_key_id')
        application=lambda f:canonical({k:getattr(f,k) for k in application_fields})
        assert application(a)==application(b)
        arrival=next(e for e in run['events'] if e['event_type']=='LINK_ARRIVED' and e['emission_id']==r['emission_id'])
        emission=run['emissions'][r['emission_id']]
        assert arrival['actual_sender_id']==emission['actual_sender_id']==2 and emission['receiver_id']==3
        results.append(dict(global_index=r['global_index'],original_frame_ref=r['original_packet_ref'],
            emission_id=r['emission_id'],arrival_event_id=arrival['event_id'],actual_sender_id=2,receiver_id=3,
            original_frame_link_sender_id=a.link_sender_id,original_frame_route=a.route,
            original_wire_sha256=digest(original),replay_wire_sha256=digest(replay),
            original_application_fields_sha256=digest(application(a)),replay_application_fields_sha256=digest(application(b)),
            original_mac_input_sha256=digest(canonical_mac_data(a,a.protected_payload)),
            replay_mac_input_sha256=digest(canonical_mac_data(b,b.protected_payload)),
            hmac=r['hmac_status'],freshness=r['freshness_status'],receive_status=r['receive_status']))
    return dict(result='PASS',model='FULL_SIMULATOR_FRAME_BYTE_IDENTICAL_REPLAY_WITH_SEPARATE_EMISSION',
        boundary='No separately serialized application packet or real L2 re-encapsulation. Application fields hash is a canonical projection; MAC-input hash is the actual authentication input.',records=results)


if __name__=='__main__':print(json.dumps(audit(),ensure_ascii=False,indent=2))
