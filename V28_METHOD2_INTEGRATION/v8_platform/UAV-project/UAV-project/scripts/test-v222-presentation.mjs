import {test} from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import {webcrypto} from 'node:crypto'
import {loadVerifiedDataset,validateDataset} from '../src/utils/offlineIntegrity.ts'
import {recordTime,sampleAt,packetDecision,businessSummary,mapBounds,mapPoint,placeLabels} from '../src/utils/waypointScene.ts'
if(!globalThis.crypto)Object.defineProperty(globalThis,'crypto',{value:webcrypto,configurable:true})
const dir=path.join(process.env.WAYPOINT_TEST_ROOT||process.cwd(),'public/waypoint-offline/v1')
const read=n=>JSON.parse(fs.readFileSync(path.join(dir,n),'utf8'))
const manifest=read('manifest.json'),records=read('records.json'),runs=Object.fromEntries(manifest.source_runs.map(s=>[s.run_id,read(s.file)]))
const clone=x=>JSON.parse(JSON.stringify(x))
const request=async url=>new Response(fs.readFileSync(path.join(dir,url)))
test('browser loader verifies all six original byte streams before accepting 100 records',async()=>{const d=await loadVerifiedDataset('',request);assert.equal(d.records.length,100);assert.equal(d.verifiedFiles,6)})
for(const filename of ['records.json','eavesdropping.json'])test(`unchanged numbering does not hide byte tampering: ${filename}`,async()=>{
 await assert.rejects(loadVerifiedDataset('',async url=>new Response(url===filename?fs.readFileSync(path.join(dir,url),'utf8').replace('TASK_ACTIVATED','TASK_FALSIFIED'):fs.readFileSync(path.join(dir,url)))),/SHA-256/)
})
test('no Web Crypto means explicit failure, never unverified playback',async()=>{const desc=Object.getOwnPropertyDescriptor(globalThis,'crypto');Object.defineProperty(globalThis,'crypto',{value:undefined,configurable:true});try{await assert.rejects(loadVerifiedDataset('',request),/Web Crypto/)}finally{Object.defineProperty(globalThis,'crypto',desc)}})
test('source Run, family ranges and event associations are enforced',()=>{
 for(const change of [r=>r[0].source_run_id=records[20].source_run_id,r=>r[0].family='FDI',r=>r[0].event_ids=['missing'],r=>r[0].frame_id='missing',r=>r[0].trajectory_ref='missing']){const rs=clone(records);change(rs);assert.throws(()=>validateDataset(manifest,rs,runs))}
})
test('matching duplicated record cannot hide wrong emission/frame association',()=>{const rs=clone(records),rr=clone(runs);rs[0].frame_id=records[1].frame_id;rr[rs[0].source_run_id].records[0]=rs[0];assert.throws(()=>validateDataset(manifest,rs,rr),/发送关联/)})
test('missing phase and duplicate IDs are rejected',()=>{for(const mut of [m=>m.source_runs.pop(),m=>m.per_family.FDI=19]){const m=clone(manifest);mut(m);assert.throws(()=>validateDataset(m,records,runs))}})
test('all 100 start/end snapshots retain source state and never mutate data',()=>{
 const original=JSON.stringify(runs)
 for(const r of records){const run=runs[r.source_run_id],t=run.trajectories[r.trajectory_ref],at=recordTime(r,1),s=sampleAt(t,at);assert.equal(at,r.after.sim_time);assert.equal(s.nodes[String(r.receiver_id)].waypoint,r.new_active_waypoint);assert.deepEqual(s.nodes[String(r.receiver_id)].position,r.after.nodes[String(r.receiver_id)].position);for(const p of [0,.1,.5,.9])sampleAt(t,recordTime(r,p))}
 assert.equal(JSON.stringify(runs),original)
})
test('new packet result is not revealed before its receive decision',()=>{for(const r of records){const run=runs[r.source_run_id],event=run.events.find(e=>e.emission_id===r.emission_id&&['PACKET_ACCEPTED','PACKET_REJECTED','TASK_SUPPRESSED'].includes(e.event_type));assert(event);assert.equal(packetDecision(r,run,event.sim_time-1e-5),'IN_FLIGHT');assert.equal(packetDecision(r,run,event.sim_time),r.receive_status)}})
test('HOLD and target changes are discrete while normal positions interpolate',()=>{
 const t=[{sim_time:0,nodes:{'2':{position:[0,0,0],direction:[1,0,0],status:'EXECUTING',waypoint:'B'}}},{sim_time:1,nodes:{'2':{position:[1,0,0],direction:[0,0,0],status:'HOLDING',motion_state:'HOLDING',waypoint:null}}}]
 assert.equal(sampleAt(t,.9).nodes['2'].status,'EXECUTING');assert.deepEqual(sampleAt(t,.9).nodes['2'].position,[.9,0,0]);assert.equal(sampleAt(t,1).nodes['2'].status,'HOLDING')
})
test('spoofing and replay rejected new packets do not erase active old tasks',()=>{for(const i of [10,90]){const r=records[i],run=runs[r.source_run_id],result=businessSummary(r,run,sampleAt(run.trajectories[r.trajectory_ref],r.after.sim_time),r.after.sim_time,run.config);assert.match(result.detail,/此前.*仍在执行/);assert.equal(result.decision,'REJECTED')}})
test('DoS summary identifies legitimate blocked B and paused A at M (V24 revised policy)',()=>{const r=records[44],run=runs[r.source_run_id],result=businessSummary(r,run,sampleAt(run.trajectories[r.trajectory_ref],r.after.sim_time),r.after.sim_time,run.config);assert.equal(r.actual_sender_id,run.config.sender);assert.match(result.detail,/合法B未取得执行权/);assert.match(result.detail,/旧A已暂停/);assert.match(result.title,/中途悬停/)})
test('Eaves separates operator HOLD from encryption and never gives C to listener',()=>{const r=records[70],run=runs[r.source_run_id],result=businessSummary(r,run,sampleAt(run.trajectories[r.trajectory_ref],r.after.sim_time),r.after.sim_time,run.config);assert.match(result.detail,/操作人员/);assert.match(result.detail,/无法读取C/);assert(!('C' in r.after.attacker_known_waypoints))})
test('stable full extent includes all waypoint positions and every recorded node',()=>{for(const run of Object.values(runs)){const b=mapBounds(run.config);for(const t of Object.values(run.trajectories))for(const s of t)for(const n of Object.values(s.nodes)){const [x,y]=mapPoint(n.position,b);assert(x>=0&&x<=760&&y>=0&&y<=500)}}})
test('label placement changes only labels, is deterministic and keeps them in viewport',()=>{
 const labels=[{id:'a',anchor:[300,200],width:100,height:40,text:'A'},{id:'b',anchor:[302,201],width:100,height:40,text:'B'},{id:'c',anchor:[0,0],width:100,height:40,text:'C'}],before=JSON.stringify(labels),a=placeLabels(labels,[{x:300,y:200,r:20}]);assert.equal(JSON.stringify(labels),before);assert.deepEqual(a,placeLabels(labels,[{x:300,y:200,r:20}]));for(const p of Object.values(a)){assert(p.x>=0&&p.x+100<=760&&p.y>=0&&p.y+40<=500)}
})

test('Eaves recovery does not invent new ciphertext capture after listening stops',()=>{const r=records[76],run=runs[r.source_run_id],result=businessSummary(r,run,sampleAt(run.trajectories[r.trajectory_ref],r.after.sim_time),r.after.sim_time,run.config);assert.equal(r.capture_ref,null);assert.match(result.detail,/本条无新捕获/);assert.match(result.detail,/未恢复跟随/);assert(!result.detail.includes('监听者捕获密文'))})
