import {test,mock} from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import {ref} from 'vue'
import {loadRffDataset} from '../src/utils/method2Integrity.ts'
import {createWaypointPlayback} from '../src/utils/waypointPlayback.ts'
import {recordTime,currentSample,visibleEvents,businessSummary} from '../src/utils/waypointScene.ts'
import {loadVerifiedDataset} from '../src/utils/offlineIntegrity.ts'
import {PresentationLayout,presentationAnchors} from '../src/utils/waypointPresentationLayout.ts'
const root=process.env.WAYPOINT_TEST_ROOT||process.cwd()
const dir=path.join(root,'public/waypoint-offline/method2')
function request(changed){return async url=>{let bytes=fs.readFileSync(path.join(dir,path.basename(url)));if(path.basename(url)===changed)bytes=Buffer.from(bytes.toString().replace('NORMAL','ATTACK'));return new Response(bytes)}}
const data=await loadRffDataset('/fixture/',request())
test('RFF dataset verifies all 80 records and all four independent sources',()=>{assert.equal(data.records.length,80);assert.equal(data.verifiedFiles,5);assert.deepEqual(Object.keys(data.manifest.per_family).sort(),['DOS','FDI','REPLAY','SPOOFING'])})
for(const name of ['records.json','dos.json','spoofing.json','fdi.json','replay.json'])test(`reject altered ${name} before playback`,async()=>{await assert.rejects(loadRffDataset('/fixture/',request(name)),/SHA-256/);const p=createWaypointPlayback(ref(6),'DOS',()=>loadRffDataset('/fixture/',request(name)));await p.load();p.play();assert(!p.verified.value&&!p.playing.value);assert.equal(p.records.value.length,0)})
for(const family of ['SPOOFING','FDI','DOS','REPLAY']){
 test(`${family} RFF task-derived display stays continuous, deterministic and reaches real final B`,()=>{
  const run=Object.values(data.runs).find(r=>r.config.family===family),a=new PresentationLayout(run),b=new PresentationLayout(run),id=String(run.config.receiver)
  for(const r of [...run.records].reverse())for(const progress of [0,.25,.5,.75,1]){assert.deepEqual(a.at(r,progress),b.at(r,progress));assert.deepEqual(a.trail(r,progress,Number(id)).at(-1),a.at(r,progress).nodes[id].display_position_xy)}
  for(let i=1;i<a.frames.length;i++){const prev=a.frames[i-1],now=a.frames[i],travel=Math.hypot(...now.sample.nodes[id].position.map((v,j)=>v-prev.sample.nodes[id].position[j]));if(travel<1e-9){assert.deepEqual(now.points[id],prev.points[id]);assert.equal(now.headings[id],prev.headings[id])}if(prev.sample.sim_time===now.sample.sim_time)assert.deepEqual(now.points[id],prev.points[id])}
  assert(Math.hypot(...a.at(run.records.at(-1),1).nodes[id].display_position_xy.map((v,i)=>v-presentationAnchors.B[i]))<1e-7)
 })
 test(`${family} source snapshots and current-time RFF events are independent`,()=>{const run=Object.values(data.runs).find(r=>r.config.family===family);for(const r of run.records){for(const p of [0,.25,.5,.75,1]){const at=recordTime(r,p),s=currentSample(r,run.trajectories[r.trajectory_ref],p,run);assert.equal(s.sim_time,at);const visible=visibleEvents(run,at,r);assert(visible.every(e=>e.sim_time<=at+1e-9));if(p===0)assert(!visible.some(e=>r.event_ids.includes(e.event_id)));if(p===1){assert.equal(s.nodes[String(r.receiver_id)].status,r.task_status);assert.equal(s.nodes[String(r.receiver_id)].waypoint,r.new_active_waypoint)}}}})
 test(`${family} two methods retain independent progress, speed and clocks`,async()=>{const one=await loadVerifiedDataset('/v1/',async url=>new Response(fs.readFileSync(path.join(root,'public/waypoint-offline/v1',path.basename(url)))));const a=createWaypointPlayback(ref(6),family,async()=>one),b=createWaypointPlayback(ref(6),family,async()=>data);await a.load();await b.load();a.seekStart(8);a.seekProgress(.25);a.seconds.value=10;b.seekStart(4);b.seekProgress(.5);assert.equal(a.index.value,8);assert.equal(a.progress.value,.25);assert.equal(b.seconds.value,6);assert.notEqual(a.evidence.value.run_id,b.evidence.value.run_id);a.pause();b.pause()})
}
test('RFF refusal does not describe HMAC or freshness as the detector',()=>{for(const family of ['SPOOFING','FDI','REPLAY']){const run=Object.values(data.runs).find(r=>r.config.family===family),r=run.records.find(r=>r.receive_status==='REJECTED');const summary=businessSummary(r,run,currentSample(r,run.trajectories[r.trajectory_ref],1,run),r.after.sim_time,run.config);assert.match(summary.detail,/RFF准入/);assert.doesNotMatch(summary.detail,/因HMAC|因新鲜度/)}})
test('registered self-claiming DoS stays held through protection and only recovers after B',()=>{const run=Object.values(data.runs).find(r=>r.config.family==='DOS');for(const r of run.records.filter(r=>r.phase==='PROTECTED')){assert.equal(r.receive_status,'BUSINESS_BLOCKED');assert.equal(r.task_status,'DOS_HOLDING');assert.equal(r.rff.policy.drop,false)}const release=run.events.find(e=>e.event_type==='DOS_HOLD_RELEASED');assert.equal(release.phase,'RECOVERY');assert(run.events.some(e=>e.event_type==='PACKET_ACCEPTED'&&e.emission_id===release.emission_id))})
test('switching caches each method, pauses deactivated view and excludes passive eaves',()=>{const wrapper=fs.readFileSync(path.join(root,'src/components/WaypointReplay.vue'),'utf8'),view=fs.readFileSync(path.join(root,'src/views/WaypointOverview.vue'),'utf8');assert.match(wrapper,/<KeepAlive>/);assert.match(wrapper,/family!=='EAVESDROPPING'/);assert.match(view,/onDeactivated\(\(\)=>store.pause\(\)\)/);assert(!wrapper.includes('api/'))})
