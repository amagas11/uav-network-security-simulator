import {test,mock} from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import {ref} from 'vue'
import {createWaypointPlayback} from '../src/utils/waypointPlayback.ts'
import {validateDataset} from '../src/utils/offlineIntegrity.ts'
const root=process.env.WAYPOINT_TEST_ROOT||process.cwd(),dir=path.join(root,'public/waypoint-offline/v1')
const read=n=>JSON.parse(fs.readFileSync(path.join(dir,n),'utf8'))
const manifest=read('manifest.json'),records=read('records.json'),runs=Object.fromEntries(manifest.source_runs.map(s=>[s.run_id,read(s.file)]))
validateDataset(manifest,records,runs)
const data={records,runs,manifest,verifiedFiles:6},load=async()=>data
const source=n=>fs.readFileSync(path.join(root,'src',n),'utf8')
const families=manifest.source_runs.map(s=>s.family)
for(const family of families)test(`${family} shares exact 20 source records and resets independently`,async()=>{
 const overview=createWaypointPlayback(ref(3),undefined,load),child=createWaypointPlayback(ref(6),family,load)
 await overview.load();await child.load();overview.seekStart(70)
 assert.equal(child.records.value.length,20);assert.equal(child.index.value,0);assert.equal(child.progress.value,0)
 for(let i=0;i<20;i++){child.seekStart(i);const r=child.current.value;assert.deepEqual(r,overview.records.value[r.global_index-1]);assert.deepEqual(child.evidence.value.records[i],r);assert.equal(overview.index.value,70)}
 assert.deepEqual(new Set(child.records.value.map(r=>r.phase)),new Set(['NORMAL','ATTACK','PROTECTED','RECOVERY']))
 const again=createWaypointPlayback(ref(6),family,load);await again.load();assert.equal(again.index.value,0)
})
function clock(){let now=0,id=0;const callbacks=new Map();mock.method(performance,'now',()=>now);mock.method(globalThis,'setInterval',fn=>{callbacks.set(++id,fn);return id});mock.method(globalThis,'clearInterval',i=>callbacks.delete(i));return {tick(ms){now+=ms;for(const fn of [...callbacks.values()])fn()},callbacks}}
test('separate clocks, changing speed never adds timers, pause is exact',async()=>{
 const c=clock();try{const a=createWaypointPlayback(ref(3),undefined,load),b=createWaypointPlayback(ref(6),'DOS',load);await a.load();await b.load();a.play();b.play();assert.equal(c.callbacks.size,2);c.tick(3000);assert.equal(a.index.value,1);assert.equal(b.index.value,0);assert.equal(b.progress.value,.5);b.seconds.value=10;b.play();assert.equal(c.callbacks.size,2);b.pause();const saved=b.progress.value;c.tick(10000);assert.equal(b.progress.value,saved);assert.equal(c.callbacks.size,1);a.pause();assert.equal(c.callbacks.size,0)}finally{mock.restoreAll()}
})
for(const family of [undefined,...families])test(`${family||'overview'} completes every record and restart clears clock`,async()=>{
 const c=clock();try{const p=createWaypointPlayback(ref(family?6:3),family,load);await p.load();p.restart();const seen=[];for(let i=0;i<p.records.value.length;i++){seen.push(p.current.value.global_index);c.tick(p.seconds.value*1000)}assert.deepEqual(seen,p.records.value.map(r=>r.global_index));assert(p.completed.value);assert(!p.playing.value);assert.equal(c.callbacks.size,0);p.restart();assert.equal(p.index.value,0);assert.equal(p.progress.value,0);assert.equal(p.elapsed.value,0);p.pause()}finally{mock.restoreAll()}
})
test('failed verification clears data and forbids playback',async()=>{const p=createWaypointPlayback(ref(6),'DOS',async()=>{throw Error('SHA-256 mismatch')});await p.load();p.play();assert(!p.verified.value);assert(!p.playing.value);assert.equal(p.records.value.length,0);assert.match(p.error.value,/SHA-256/)})
test('five default routes use shared replay without an online mount or editable roles',()=>{
 for(const n of ['Spoofing','Fdi','Dos','Eavesdropping','Replay']){const s=source(`views/attacks/${n}View.vue`);assert.match(s,/<WaypointReplay v-if=/);assert(!s.includes('<WaypointOnline'))}
 const s=source('views/WaypointOverview.vue');assert(!s.includes('api/'));assert(!s.includes('operator-stop-follow'));assert(!s.includes('v-model.number="sender"'));assert.match(s,/createWaypointPlayback\(ref\(6\),props.family\)/)
})
test('four waypoints have the same ring/core geometry and separate M pause marker',()=>{
 const s=source('components/topology/WaypointMap.vue');for(const label of ['历史合法航点A','合法航点B','恶意航点X','加密合法航点C','中途悬停位置M'])assert(s.includes(label));assert(!s.includes('M-8-8L8'));assert.match(s,/class="waypoint-ring"/);assert.match(s,/class="waypoint-core"/);assert.match(s,/<ClusterCanvas v-if="global"/);assert.match(s,/v-show="!global" class="local-canvas"/)
})
test('cluster uses 15 symbolic nodes, no invented trails or spatial data',()=>{const s=source('components/topology/ClusterCanvas.vue');assert.match(s,/v-for="id in 15"/);assert.match(s,/集群示意，位置非实测/);assert(!s.includes('<polyline'));assert(!s.includes('data-position'));assert.match(s,/config.family!=='EAVESDROPPING'/)})
test('formal page markup has no mode/version labels',()=>{const s=source('views/WaypointOverview.vue');assert(!/在线演示|离线演示|在线场景|离线场景|WAYPOINT_DEMO|V22\.2|V23|V24|Debug|Runtime/.test(s));assert.match(source('components/common/TopBar.vue'),/v-if="route.query.mode==='legacy'" class="mode"/);assert.match(source('components/common/Sidebar.vue'),/v-if="route.query.mode==='legacy'" class="sidebar-foot"/)})
