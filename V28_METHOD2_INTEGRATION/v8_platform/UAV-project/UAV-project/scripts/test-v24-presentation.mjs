import {test} from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import {sampleAt,businessSummary} from '../src/utils/waypointScene.ts'
import {headingDegrees} from '../src/utils/waypointPresentation.ts'
const root=process.env.WAYPOINT_TEST_ROOT||process.cwd()
const source=n=>fs.readFileSync(path.join(root,'src',n),'utf8')
const run=JSON.parse(fs.readFileSync(path.join(root,'public/waypoint-offline/v1/dos.json'),'utf8'))
test('new demonstration headers never display development identifiers',()=>{
 for(const n of ['components/WaypointOnline.vue','views/WaypointOverview.vue','components/common/TopBar.vue']){
  const s=source(n);assert(!s.includes('wp-kicker'));assert(!s.includes('WAYPOINT_DEMO'));assert(!s.includes('V22.2'))
 }
})
test('local glyph size depends only on viewport scale, never proximity',()=>{
 const s=source('components/topology/WaypointMap.vue')
 assert.match(s,/const glyphSize=\(_id:number\)=>40\/scale.value/)
 assert(!s.includes('glyphOffsets'));assert(!s.includes('closest*.78'))
})
test('online six second default and choices are independent of offline three second default',()=>{
 const s=source('components/WaypointOnline.vue'),o=source('stores/offlinePlayback.ts')
 assert.match(s,/seconds=ref\(6\)/);assert.match(s,/\[3,5,6,8,10\]/);assert.match(s,/\(seconds.value\*1000\)/)
 assert(!s.includes('/3000'));assert.match(o,/seconds = ref\(3\)/)
})
test('phase buttons locate existing records rather than inventing phase state',()=>{
 const s=source('views/WaypointOverview.vue');assert.match(s,/findIndex\(r=>r.family===selectedFamily.value&&r.phase===phase\)/);assert.match(s,/store.playFrom\(i\)/)
})
test('DoS HOLD display freezes exact M and retains its heading at every attack record',()=>{
 const hold=run.events.find(e=>e.event_type==='DOS_HOLD_ENTERED')
 let heading
 for(const r of run.records.slice(4,10)){
  const samples=run.trajectories[r.trajectory_ref],s=sampleAt(samples,r.after.sim_time),rx=s.nodes[String(run.config.receiver)]
  assert.deepEqual(rx.position,hold.position_at_hold);assert.equal(rx.status,'DOS_HOLDING')
  const h=headingDegrees(rx.direction,String(run.config.receiver),samples,r.after.sim_time)
  if(heading===undefined)heading=h;else assert.equal(h,heading)
  assert.match(businessSummary(r,run,s,r.after.sim_time,run.config).title,/中途悬停/)
 }
})
test('no early DoS release or future B before its true acceptance',()=>{
 const r=run.records[10],samples=run.trajectories[r.trajectory_ref]
 const release=run.events.find(e=>e.event_type==='DOS_HOLD_RELEASED')
 const before=sampleAt(samples,release.sim_time-1e-6).nodes[String(run.config.receiver)]
 const after=sampleAt(samples,release.sim_time).nodes[String(run.config.receiver)]
 assert.equal(before.status,'DOS_HOLDING');assert.equal(after.status,'EXECUTING');assert.equal(after.waypoint,'B')
 assert.deepEqual(before.position,after.position)
})
test('interpolation moves up to exact hold boundary and never past M',()=>{
 const r=run.records[4],samples=run.trajectories[r.trajectory_ref],hold=run.events.find(e=>e.event_type==='DOS_HOLD_ENTERED')
 const before=sampleAt(samples,hold.sim_time-.001).nodes[String(run.config.receiver)]
 const at=sampleAt(samples,hold.sim_time).nodes[String(run.config.receiver)]
 assert.equal(before.status,'EXECUTING');assert.notDeepEqual(before.position,at.position)
 for(const t of [hold.sim_time,hold.sim_time+.1,r.after.sim_time])assert.deepEqual(sampleAt(samples,t).nodes[String(run.config.receiver)].position,hold.position_at_hold)
})
