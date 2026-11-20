import {test,mock} from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import {ref} from 'vue'
import {createWaypointPlayback} from '../src/utils/waypointPlayback.ts'
import {currentSample,recordTime,visibleEvents,packetDecision} from '../src/utils/waypointScene.ts'
const root=process.env.WAYPOINT_TEST_ROOT||process.cwd(),dir=path.join(root,'public/waypoint-offline/v1')
const read=n=>JSON.parse(fs.readFileSync(path.join(dir,n),'utf8'))
const manifest=read('manifest.json'),records=read('records.json'),runs=Object.fromEntries(manifest.source_runs.map(s=>[s.run_id,read(s.file)]))
const families=manifest.source_runs.map(s=>s.family),load=async()=>({manifest,records,runs,verifiedFiles:6})
function clock(){let now=0,id=0;const callbacks=new Map();mock.method(performance,'now',()=>now);mock.method(globalThis,'setInterval',fn=>{callbacks.set(++id,fn);return id});mock.method(globalThis,'clearInterval',i=>callbacks.delete(i));return {tick(ms){now+=ms;for(const fn of [...callbacks.values()])fn()},callbacks}}
const node=n=>({position:n.position,waypoint:n.current_waypoint,status:n.current_task_status,direction:n.direction,motion_state:n.motion_state})
for(const family of [undefined,...families])test(`${family||'overview'} completion forbids implicit restart; explicit restart can finish again`,async()=>{
 const c=clock();try{
  const p=createWaypointPlayback(ref(3),family,load);await p.load();assert.equal(p.playLabel.value,'开始播放')
  p.seekEnd(p.records.value.length-1);assert.equal(p.playLabel.value,'已完成');p.play();assert.equal(c.callbacks.size,0);assert(p.completed.value)
  p.restart();assert.equal(p.index.value,0);assert.equal(p.progress.value,0);assert.equal(p.playLabel.value,'暂停');assert.equal(c.callbacks.size,1)
  c.tick(750);p.pause();assert.equal(p.playLabel.value,'继续');c.tick(5000);assert.equal(p.progress.value,.25)
  p.seekStart(2);assert.equal(p.progress.value,0);p.play();for(let i=2;i<p.records.value.length;i++)c.tick(3000)
  assert(p.completed.value);assert.equal(c.callbacks.size,0);p.play();assert(p.completed.value);assert.equal(c.callbacks.size,0)
 }finally{mock.restoreAll()}
})
for(const family of families)test(`${family} each stage first commits real before state, then plays with one clock`,async()=>{
 const c=clock();try{
  const p=createWaypointPlayback(ref(6),family,load);await p.load()
  for(const phase of ['NORMAL','ATTACK','PROTECTED','RECOVERY']){
   const i=p.records.value.findIndex(r=>r.phase===phase),pending=p.playFrom(i)
   assert.equal(p.index.value,i);assert.equal(p.progress.value,0);assert.equal(p.playing.value,false);assert.equal(c.callbacks.size,0)
   const r=p.current.value,s=currentSample(r,p.trajectory.value,0)
   for(const [id,n] of Object.entries(r.before.nodes))assert.deepEqual(s.nodes[id],node(n))
   assert(!visibleEvents(p.evidence.value,r.before.sim_time,r).some(e=>r.event_ids.includes(e.event_id)))
   await pending;assert(p.playing.value);assert.equal(c.callbacks.size,1)
   c.tick(1500);assert.equal(p.progress.value,.25);assert.equal(recordTime(r,.25),r.before.sim_time+(r.after.sim_time-r.before.sim_time)*.25)
  }
  p.pause();assert.equal(c.callbacks.size,0)
 }finally{mock.restoreAll()}
})
for(const family of families)test(`${family} all 20 records preserve start, intermediate and final truth`,()=>{
 const before=JSON.stringify(runs),run=Object.values(runs).find(r=>r.config.family===family)
 for(const r of run.records){
  const samples=run.trajectories[r.trajectory_ref]
  for(const progress of [0,.25,.5,.75,1]){
   const at=recordTime(r,progress),s=currentSample(r,samples,progress)
   assert.equal(s.sim_time,at)
   const events=visibleEvents(run,at,r);assert(events.every(e=>e.sim_time<=at+1e-9))
   if(progress===0){for(const [id,n] of Object.entries(r.before.nodes))assert.deepEqual(s.nodes[id],node(n));assert.equal(packetDecision(r,run,at),'IN_FLIGHT')}
   if(progress===1)for(const [id,n] of Object.entries(r.after.nodes))assert.deepEqual(s.nodes[id],node(n))
   if(progress>0&&progress<1)for(const [id,n] of Object.entries(s.nodes)){
    const prev=samples.filter(t=>t.sim_time<=at+1e-9).at(-1),next=samples.find(t=>t.sim_time>at+1e-9)
    assert.equal(n.status,prev.nodes[id].status);assert.equal(n.waypoint,prev.nodes[id].waypoint)
    if(n.status!=='EXECUTING'||!next)assert.deepEqual(n.position,prev.nodes[id].position)
    else n.position.forEach((x,j)=>assert(x>=Math.min(prev.nodes[id].position[j],next.nodes[id].position[j])-1e-9&&x<=Math.max(prev.nodes[id].position[j],next.nodes[id].position[j])+1e-9))
   }
  }
 }
 assert.equal(JSON.stringify(runs),before)
})
test('rapid stage changes, repeat clicks, pause and navigation cancel pending playback',async()=>{
 const c=clock();try{
  const p=createWaypointPlayback(ref(6),'DOS',load);await p.load()
  const a=p.playFrom(4),b=p.playFrom(10),d=p.playFrom(16);await Promise.all([a,b,d]);assert.equal(p.index.value,16);assert.equal(c.callbacks.size,1)
  c.tick(1000);await p.playFrom(16);assert.equal(p.progress.value,0);assert.equal(c.callbacks.size,1)
  const pending=p.playFrom(4);p.pause();await pending;assert.equal(c.callbacks.size,0);assert(!p.playing.value)
  const pending2=p.playFrom(10);p.seekStart(8);await pending2;assert.equal(p.index.value,8);assert.equal(p.progress.value,0);assert.equal(c.callbacks.size,0)
 }finally{mock.restoreAll()}
})
test('navigation clamps boundaries, starts paused and retains speed; slider controls exact progress',async()=>{
 const c=clock();try{const p=createWaypointPlayback(ref(8),'REPLAY',load);await p.load();p.play();p.seekStart(-1);assert.equal(p.index.value,0);assert(!p.playing.value);assert.equal(c.callbacks.size,0);p.seekStart(100);assert.equal(p.index.value,19);assert.equal(p.progress.value,0);assert.equal(p.seconds.value,8)
  for(const value of [0,.25,.5,1]){p.seekProgress(value);assert.equal(p.progress.value,value);assert(!p.playing.value)}
  p.seekStart(0);p.play();c.tick(2000);assert.equal(p.progress.value,.25);p.seconds.value=10;assert.equal(p.progress.value,.25);c.tick(2500);assert.equal(p.progress.value,.5);assert.equal(c.callbacks.size,1);p.pause()
 }finally{mock.restoreAll()}
})
test('same-timestamp Eaves stop is after before snapshot and never leaks into 0%',()=>{
 const r=records[70],run=runs[r.source_run_id],samples=run.trajectories[r.trajectory_ref],id=String(run.config.attacker)
 assert.equal(currentSample(r,samples,0).nodes[id].status,'EXECUTING')
 assert(!visibleEvents(run,r.before.sim_time,r).some(e=>e.event_type==='OPERATOR_STOP_FOLLOW'))
 const s=currentSample(r,samples,.001);assert.equal(s.nodes[id].status,'HOLDING');assert.deepEqual(s.nodes[id].position,r.before.nodes[id].position)
 assert(visibleEvents(run,s.sim_time,r).some(e=>e.event_type==='OPERATOR_STOP_FOLLOW'))
})
test('overview defaults to scoped queue; children details; interactions use explicit APIs',()=>{
 const s=fs.readFileSync(path.join(root,'src/views/WaypointOverview.vue'),'utf8')
 assert.match(s,/panel=ref\(props.family\?'details':'queue'\)/);assert.match(s,/queue.value/);assert(!s.includes('document.querySelector'))
 assert.match(s,/store.completed/);assert.match(s,/store.playLabel/);assert.match(s,/store.playFrom\(i\)/);assert.match(s,/store.seekStart\(store.index-1\)/);assert.match(s,/store.seekStart\(store.index\+1\)/);assert.match(s,/store.seekProgress/);assert(!s.includes('store.seek('))
})
