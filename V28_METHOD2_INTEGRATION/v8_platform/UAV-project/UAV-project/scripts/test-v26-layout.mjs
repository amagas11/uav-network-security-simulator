import {test} from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import {PresentationLayout,presentationLayout,presentationAnchors as anchors} from '../src/utils/waypointPresentationLayout.ts'
import {currentSample,placeLabels} from '../src/utils/waypointScene.ts'
const root=process.env.WAYPOINT_TEST_ROOT||process.cwd(),data=path.join(root,'public/waypoint-offline/v1')
const runs=['spoofing','fdi','dos','eavesdropping','replay'].map(f=>JSON.parse(fs.readFileSync(path.join(data,f+'.json'),'utf8')))
const dist=(a,b)=>Math.hypot(...a.map((x,i)=>x-b[i])),near=(a,b)=>assert(dist(a,b)<1e-7,`${a} != ${b}`)
for(const run of runs){
 const family=run.config.family,layout=presentationLayout(run),rx=String(run.config.receiver),att=String(run.config.attacker),sender=String(run.config.sender)
 test(`${family} diagonal role anchors and four cardinal waypoints`,()=>{
  const s=layout.at(run.records[0],0);near(s.nodes[sender].display_position_xy,[90,75]);near(s.nodes[att].display_position_xy,[665,425]);near(s.nodes[rx].display_position_xy,[380,250])
  assert(anchors.A[0]<380&&anchors.A[1]===250);assert(anchors.B[0]===380&&anchors.B[1]<250);assert(anchors.X[0]>380&&anchors.X[1]===250);assert(anchors.C[0]===380&&anchors.C[1]>250)
 })
 test(`${family} all records/101 times retain exact source and deterministic random access`,()=>{
  const raw=JSON.stringify(run),fresh=new PresentationLayout(run)
  for(const r of [...run.records].reverse())for(let i=0;i<=100;i++){
   const p=i/100,s=layout.at(r,p),n=currentSample(r,run.trajectories[r.trajectory_ref],p)
   assert.deepEqual(s,fresh.at(r,p));for(const id of [sender,att,rx])assert.deepEqual(s.nodes[id].source_position_xyz,n.nodes[id].position)
   for(const node of Object.values(s.nodes)){assert(node.display_position_xy.every(Number.isFinite));assert(node.display_position_xy[0]>=90-1e-7&&node.display_position_xy[0]<=665+1e-7);assert(node.display_position_xy[1]>=75-1e-7&&node.display_position_xy[1]<=425+1e-7)}
  }
  assert.equal(JSON.stringify(run),raw);assert.equal(presentationLayout(run),layout)
 })
 test(`${family} source-zero displacements and state transitions never teleport`,()=>{
  for(let i=1;i<layout.frames.length;i++){const a=layout.frames[i-1],b=layout.frames[i];for(const id of [sender,att,rx]){
   const d=dist(a.sample.nodes[id].position,b.sample.nodes[id].position),display=dist(a.points[id],b.points[id]);
   if(d<1e-9)near(a.points[id],b.points[id]);else assert(display>0&&display<d*10,JSON.stringify({i,id,d,display,a:a.sample,b:b.sample,ap:a.points[id],bp:b.points[id]}))
   if(a.sample.sim_time===b.sample.sim_time)near(a.points[id],b.points[id])
  }}
 })
 test(`${family} final arrival matches waypoint anchor and no premature arrival`,()=>{
  for(const f of layout.frames)for(const id of [rx,att]){const n=f.sample.nodes[id];if(!n.waypoint)continue;const target=run.config.waypoints[n.waypoint];if(n.status==='COMPLETED')near(f.points[id],anchors[n.waypoint]);if(dist(n.position,target)>1e-5&&n.status==='EXECUTING')assert(dist(f.points[id],anchors[n.waypoint])>1e-7)}
  const end=layout.at(run.records.at(-1),1);near(end.nodes[rx].display_position_xy,anchors[family==='EAVESDROPPING'?'C':'B'])
 })
 test(`${family} trails terminate on body and frame heading follows schematic tangent`,()=>{
  for(const r of run.records)for(const p of [0,.25,.5,.75,1])for(const id of [Number(rx),Number(att)])near(layout.trail(r,p,id).at(-1),layout.at(r,p).nodes[id].display_position_xy)
  for(let i=1;i<layout.frames.length;i++)for(const id of [rx,att]){const a=layout.frames[i-1],b=layout.frames[i],d=dist(a.points[id],b.points[id]);if(d>1e-8)assert(Math.abs(b.headings[id]-Math.atan2(b.points[id][1]-a.points[id][1],b.points[id][0]-a.points[id][0])*180/Math.PI)<1e-8);else assert.equal(a.headings[id],b.headings[id])}
 })
 test(`${family} sender stationary, same-time before and record seams preserved`,()=>{
  for(const r of run.records)for(const p of [0,.25,.5,1]){const s=layout.at(r,p);near(s.nodes[sender].display_position_xy,anchors.sender);if(family!=='EAVESDROPPING')near(s.nodes[att].display_position_xy,anchors.attacker)}
  for(let i=1;i<run.records.length;i++)for(const id of [sender,att,rx])near(layout.at(run.records[i-1],1).nodes[id].display_position_xy,layout.at(run.records[i],0).nodes[id].display_position_xy)
 })
}
test('DoS M derives from original progress and stays frozen until trustworthy B',()=>{
 const run=runs[2],l=presentationLayout(run),id=String(run.config.receiver),hold=run.events.find(e=>e.event_type==='DOS_HOLD_ENTERED'),release=run.events.find(e=>e.event_type==='DOS_HOLD_RELEASED'),start=run.records[0].before.nodes[id].position
 const p=dist(start,hold.position_at_hold)/dist(start,run.config.waypoints.A),expected=[380+p*(150-380),250]
 near(l.eventPoint(hold.sim_time,Number(id)),expected);assert(dist(expected,anchors.receiver)>1&&dist(expected,anchors.A)>1)
 for(const f of l.frames.filter(f=>f.sample.sim_time>=hold.sim_time&&f.sample.sim_time<=release.sim_time))near(f.points[id],expected)
 near(l.eventPoint(release.sim_time,Number(id)),expected)
})
test('Eaves listener moves from corner, operator HOLD freezes position and heading; receiver C',()=>{
 const run=runs[3],l=presentationLayout(run),id=String(run.config.attacker),stop=run.events.find(e=>e.event_type==='OPERATOR_STOP_FOLLOW'),held=l.frames.filter(f=>f.sample.nodes[id].status==='HOLDING')
 assert(held.length);assert(dist(held[0].points[id],anchors.attacker)>10)
 for(const f of held){near(f.points[id],held[0].points[id]);assert.equal(f.headings[id],held[0].headings[id]);assert.notEqual(f.sample.nodes[id].waypoint,'C')}
 near(l.eventPoint(stop.sim_time,Number(id)),held[0].points[id]);assert.equal(l.at(run.records[10],0).source.nodes[id].motion_state,'FOLLOWING')
})
for(const family of ['SPOOFING','FDI','REPLAY'])test(`${family} turn marker corresponds to changed task, not rejected packet`,()=>{
 const run=runs.find(r=>r.config.family===family),l=presentationLayout(run),turns=l.turns(run.records.at(-1),1)
 assert(turns.some(t=>t.to===(family==='REPLAY'?'A':'X')));assert(turns.some(t=>t.to==='B'))
 for(const t of turns)assert(run.events.some(e=>e.event_type==='TASK_ACTIVATED'&&e.node_id===run.config.receiver&&Math.abs(e.sim_time-t.time)<1e-8&&e.waypoint_id===t.to))
})
for(const angle of [0,45,90,135,180,225,270,315])test(`glyph ${angle}deg fixed geometry, four rotors inside fixed envelope`,()=>{
 const src=fs.readFileSync(path.join(root,'src/components/topology/DroneGlyph.vue'),'utf8');assert(!/\bfit\b|scale\(/.test(src));assert.match(src,/rotate\(\$\{headingDeg\}\)/);assert.match(src,/viewBox="-37 -37 74 74"/)
 const rad=angle*Math.PI/180;for(const [x,y] of [[-18,-18],[18,-18],[-18,18],[18,18]]){assert(Math.abs(x*Math.cos(rad)-y*Math.sin(rad))+11.2<37);assert(Math.abs(x*Math.sin(rad)+y*Math.cos(rad))+11.2<37)}
})
test('schematic disclosure and raw coordinates remain separate; map never calls metric projector',()=>{
 const src=fs.readFileSync(path.join(root,'src/components/topology/WaypointMap.vue'),'utf8');assert.match(src,/攻防示意/);assert.match(src,/不按实际距离比例/);assert.match(src,/data-source-position-xyz/);assert.match(src,/data-display-position-xy/);assert(!src.includes('mapPoint'))
})
test('event-backed local activation fills 20ms sample gap continuously, without leaking into before',()=>{
 const run=runs[3],r=run.records[4],l=presentationLayout(run),id=String(run.config.attacker),duration=r.after.sim_time-r.before.sim_time
 assert.equal(l.at(r,0).source.nodes[id].status,'IDLE')
 const a=l.at(r,.000001/duration),b=l.at(r,.01/duration),c=l.at(r,.02/duration)
 assert.equal(a.source.nodes[id].motion_state,'FOLLOWING');const firstFraction=14*.000001/dist(r.before.nodes[id].position,run.config.waypoints.B);near(a.nodes[id].display_position_xy,anchors.attacker.map((v,i)=>v+firstFraction*(anchors.B[i]-v)))
 const ratio=dist(b.nodes[id].display_position_xy,anchors.attacker)/dist(c.nodes[id].display_position_xy,anchors.attacker);assert(Math.abs(ratio-.5)<1e-6)
 assert(Math.abs(dist(b.nodes[id].source_position_xyz,r.before.nodes[id].position)-.14)<1e-7)
})
test('corner and cardinal labels avoid all bodies with no role-specific offsets',()=>{
 for(const run of runs){const l=presentationLayout(run);for(const r of run.records)for(const p of [0,.5,1]){
  const s=l.at(r,p),nodes=Object.values(s.nodes).map(n=>n.display_position_xy),wps=['A','B','C','X'].map(k=>anchors[k]),points=[...wps,...nodes],labels=points.map((anchor,i)=>({id:String(i),anchor,width:165,height:50,text:String(i)})),obstacles=points.map((p,i)=>({x:p[0],y:p[1],r:i<4?20:30})),out=placeLabels(labels,obstacles)
  for(const label of labels){const b=out[label.id];assert(obstacles.every(o=>!(o.x+o.r>b.x&&o.x-o.r<b.x+label.width&&o.y+o.r>b.y&&o.y-o.r<b.y+label.height)),`${run.config.family} ${r.global_index} ${p} ${label.id}`)}
 }}
})
for(const roles of [[4,7,15],[9,12,6]])test(`projection binds dynamic roles ${roles.join('/')} without fixed UAV IDs`,()=>{
 // Isolated projection fixture, never written to the authenticated dataset.
 const run=structuredClone(runs[0]),map={};[1,2,3].forEach((id,i)=>{map[id]=roles[i];map[roles[i]]=id})
 const nodes=n=>Object.fromEntries(Object.entries(n).map(([id,state])=>[map[id]??id,state]));
 run.config.sender=roles[0];run.config.attacker=roles[1];run.config.receiver=roles[2]
 for(const r of run.records){r.before.nodes=nodes(r.before.nodes);r.after.nodes=nodes(r.after.nodes)}
 for(const list of Object.values(run.trajectories))for(const s of list)s.nodes=nodes(s.nodes)
 for(const e of run.events)if(e.node_id)e.node_id=map[e.node_id]??e.node_id
 const l=new PresentationLayout(run),initial=l.at(run.records[0],0)
 for(const [i,role] of ['sender','attacker','receiver'].entries())near(initial.nodes[roles[i]].display_position_xy,anchors[role])
 near(l.at(run.records.at(-1),1).nodes[roles[2]].display_position_xy,anchors.B)
})
