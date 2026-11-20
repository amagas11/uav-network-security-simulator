import {test,mock} from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import {ref} from 'vue'
import {compareTemplates,distanceText,numberText,deviceText,identityText,rffRejectionText,rffView} from '../src/utils/rffPresentation.ts'
import {loadRffDataset} from '../src/utils/method2Integrity.ts'
import {loadVerifiedDataset} from '../src/utils/offlineIntegrity.ts'
import {createWaypointPlayback} from '../src/utils/waypointPlayback.ts'
import {currentSample,recordTime} from '../src/utils/waypointScene.ts'
const root=process.env.WAYPOINT_TEST_ROOT||process.cwd()
const request=folder=>async url=>new Response(fs.readFileSync(path.join(root,'public/waypoint-offline',folder,path.basename(url))))
const data=await loadRffDataset('/fixture/',request('method2'))
const one=await loadVerifiedDataset('/fixture/',request('v1'))
const runFor=family=>Object.values(data.runs).find(r=>r.config.family===family)
const replay=runFor('REPLAY'),r=replay.records.find(r=>r.event_ids.includes('rff-replay-0983f7248b3d-ev-000166'))
test('all 230 saved RFF checks reproduce their nearest receiver-local template distance',()=>{
 let count=0
 for(const run of Object.values(data.runs))for(const e of run.events.filter(e=>e.event_type==='RFF_CHECKED')){
  const rows=compareTemplates(e.observation,run.rff_templates,run.config.receiver)
  assert.equal(rows.length,15);assert.equal(rows[0].device,e.identity.rff_predicted_device_id)
  assert(Math.abs(rows[0].distance-e.identity.rff_distance)<1e-9)
  assert(rows.every(row=>row.receiver===run.config.receiver&&row.samples===20));count++
 }
 assert.equal(count,230)
})
test('user example preserves BOTH matched UAV02 and rejected claimed UAV01 comparisons',()=>{
 const v=rffView(r,replay,1)
 assert.equal(deviceText(v.subject.device),'UAV02');assert.equal(deviceText(v.claimed.device),'UAV01')
 assert.equal(distanceText(v.identity.rff_distance,v.identity.rff_threshold),'1.391，符合匹配条件（≤3.000）')
 assert.equal(distanceText(v.claimed.distance,v.identity.rff_threshold),'53.321，不符合匹配条件（>3.000）')
 assert.equal(numberText(v.observation.quality),'0.950');assert.equal(v.action,'已丢弃本报文')
})
test('missing, unavailable and nonfinite values never become zero, NaN or a match',()=>{
 for(const value of [null,undefined,NaN,Infinity,'0']){assert.equal(numberText(value),'未记录');assert.equal(distanceText(value,3),'未计算')}
 assert.equal(numberText(0),'0.000');assert.equal(distanceText(0,3),'0.000，符合匹配条件（≤3.000）')
 assert.equal(distanceText(1,null),'1.000，匹配阈值未记录')
})
test('distance comparisons use original precision including exact threshold',()=>{
 assert.match(distanceText(3,3),/符合匹配条件（≤3.000）/)
 assert.match(distanceText(3.00001,3),/不符合匹配条件（>3.000）/)
 assert.match(distanceText(2.99999,3),/符合匹配条件（≤3.000）/)
})
test('UNKNOWN and strict refusal explain their real reason rather than inventing identity mismatch',()=>{
 assert.equal(rffRejectionText({rff_identity_result:'UNKNOWN',rff_reason:'NO_TEMPLATE_WITHIN_THRESHOLD'},{}),'没有符合匹配条件的设备模板')
 assert.match(rffRejectionText({rff_identity_result:'LOW_QUALITY'},{reason:'RFF_STRICT_UNVERIFIED'}),/接收压力较高.*样本质量不足/)
 assert.equal(identityText({rff_identity_result:'AMBIGUOUS'}),'候选身份不明确')
 assert.equal(identityText({rff_identity_result:'UNAVAILABLE'}),'观测不可用')
 assert.equal(identityText({rff_identity_result:'UNKNOWN',rff_reason:'NO_ENROLLED_TEMPLATES'}),'接收节点没有注册模板')
})
test('template receiver, schema, shape, version and saved distance must agree',()=>{
 const e=replay.events.find(e=>e.event_type==='RFF_CHECKED')
 assert.deepEqual(compareTemplates(e.observation,replay.rff_templates,99),[])
 assert.deepEqual(compareTemplates({...e.observation,feature_schema:'OTHER'},replay.rff_templates,3),[])
 assert.deepEqual(compareTemplates({...e.observation,feature_vector:[1]},replay.rff_templates,3),[])
 const bad=structuredClone(replay);bad.template_version='different';assert.equal(rffView(r,bad,1).distanceAvailable,false)
 const wrong=structuredClone(replay);wrong.events.find(e=>e.event_id==='rff-replay-0983f7248b3d-ev-000166').identity.rff_distance=999
 assert.equal(rffView(r,wrong,1).consistent,false);assert.equal(rffView(r,wrong,1).distanceAvailable,false)
})
test('quality failure does not present recomputed candidates as an actual identification',()=>{
 const run=structuredClone(replay),e=run.events.find(e=>e.event_id==='rff-replay-0983f7248b3d-ev-000166')
 e.identity={...e.identity,rff_identity_result:'LOW_QUALITY',rff_predicted_device_id:null,rff_distance:null}
 const v=rffView(r,run,1);assert.equal(v.confirmed,false);assert.equal(v.distanceAvailable,false);assert.equal(deviceText(v.identity.rff_predicted_device_id),'未识别')
})
test('decision to drop is not shown as an executed countermeasure before its event',()=>{
 const run=structuredClone(replay);run.events=run.events.filter(e=>!(e.event_type==='SHARED_COUNTERMEASURE_EXECUTED'&&e.emission_id===r.emission_id))
 const v=rffView(r,run,1);assert.equal(v.called,false);assert.equal(v.action,'已决定丢弃，尚无执行事件');assert.doesNotMatch(v.explanation,/已拒绝/)
})
test('observation-only anomaly is detected but not claimed as blocked',()=>{
 const rec=replay.records.find(r=>r.phase==='ATTACK'&&r.rff.identity.rff_identity_result==='MISMATCH')
 const v=rffView(rec,replay,1);assert.equal(v.called,false);assert.equal(v.action,'仅检测，未拦截');assert.match(v.explanation,/未拦截/)
})
test('FDI count separates current modified packet and the additional legitimate packet',()=>{
 const run=runFor('FDI'),rec=run.records.find(r=>r.phase==='PROTECTED'),v=rffView(rec,run,1)
 assert.equal(v.mainChecks,1);assert.equal(v.otherChecks,1);assert.equal(v.floods.length,0);assert.equal(v.drops.length,1)
})
test('DoS count and legitimate packet verdict are separated from the twelve flooding emissions',()=>{
 const run=runFor('DOS'),rec=run.records.find(r=>r.phase==='PROTECTED'),v=rffView(rec,run,1)
 assert.equal(v.mainChecks,1);assert.equal(v.otherChecks,0);assert.equal(v.floods.length,12)
 assert.equal(v.drops.length,0);assert.equal(v.identity.rff_predicted_device_id,1);assert.equal(rec.receive_status,'BUSINESS_BLOCKED')
 assert.equal(v.action,'未拦截本报文');assert.equal(rec.task_status,'DOS_HOLDING')
})
for(const family of ['SPOOFING','FDI','DOS','REPLAY'])test(`${family}: RFF evidence at 0/25/50/75/100% never leaks future observations or actions`,()=>{
 const run=runFor(family)
 for(const rec of run.records)for(const p of [0,.25,.5,.75,1]){
  const v=rffView(rec,run,p),at=recordTime(rec,p)
  assert([...v.checks,...v.drops].every(e=>e.sim_time<=at+1e-9&&rec.event_ids.includes(e.event_id)))
  if(p===0){assert.equal(v.current,undefined);assert.equal(v.called,false);assert.equal(v.rows.length,0)}
  if(p===1){assert(v.current);assert.equal(v.rows.length,15)}
 }
})
test('overview method1 100 and method2 80 have independent time, speed and completion',async()=>{
 const a=createWaypointPlayback(ref(3),undefined,async()=>one),b=createWaypointPlayback(ref(3),undefined,async()=>data)
 await a.load();await b.load();assert.equal(a.records.value.length,100);assert.equal(b.records.value.length,80)
 a.seekStart(60);a.seekProgress(.25);a.seconds.value=5;b.seekStart(79);b.seekProgress(1)
 assert(b.completed.value);b.play();assert.equal(b.index.value,79);assert(!b.playing.value)
 b.restart();b.pause();assert.equal(b.index.value,0);assert.equal(b.progress.value,0)
 assert.equal(a.index.value,60);assert.equal(a.progress.value,.25);assert.equal(b.seconds.value,3)
 assert(!b.records.value.some(r=>r.family==='EAVESDROPPING'))
})
test('method2 overview and subpages use identical records, samples and events',async()=>{
 const all=createWaypointPlayback(ref(3),undefined,async()=>data);await all.load()
 for(const family of ['SPOOFING','FDI','DOS','REPLAY']){
  const sub=createWaypointPlayback(ref(6),family,async()=>data);await sub.load();assert.equal(sub.records.value.length,20)
  for(let i=0;i<20;i++){
   const rec=sub.records.value[i],j=all.records.value.findIndex(r=>r.demo_record_id===rec.demo_record_id)
   all.seekStart(j);sub.seekStart(i)
   for(const p of [0,.25,.5,1]){all.seekProgress(p);sub.seekProgress(p);assert.deepEqual(all.current.value,sub.current.value);assert.deepEqual(currentSample(rec,all.trajectory.value,p,all.evidence.value),currentSample(rec,sub.trajectory.value,p,sub.evidence.value));assert.deepEqual(rffView(rec,all.evidence.value,p),rffView(rec,sub.evidence.value,p))}
  }
  sub.pause()
 }
 all.pause()
})
test('wording keeps threshold conditions and only numeric quality; legacy evidence is retained',()=>{
 const component=fs.readFileSync(path.join(root,'src/components/common/RffEvidence.vue'),'utf8')
 assert.match(component,/data-testid="rff-quality">\{\{numberText\(view.observation.quality\)\}\}/)
 assert.doesNotMatch(component,/达到最低要求|共享反制|共享丢弃/)
 assert.match(component,/distanceText\(view.distanceAvailable\?view.identity.rff_distance/)
 assert.match(component,/distanceText\(view.distanceAvailable\?view.claimed\?\.distance/)
 assert.match(component,/templates:evidence\?\.rff_templates/)
})
