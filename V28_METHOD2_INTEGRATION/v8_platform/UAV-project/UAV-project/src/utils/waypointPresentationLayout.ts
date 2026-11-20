import type {DemoRecord,RunEvidence,Sample,Snapshot} from '../types/waypoint'
import {currentSample,recordTime,eventAlignedSamples} from './waypointScene'

export type Point=[number,number]
export const presentationAnchors={sender:[90,75],attacker:[665,425],receiver:[380,250],A:[150,250],B:[380,80],X:[610,250],C:[380,420]} satisfies Record<string,Point>
const distance=(a:number[],b:number[])=>Math.hypot(...a.map((v,i)=>v-(b[i]??0)))
const lerp=(a:Point,b:Point,f:number):Point=>[a[0]+(b[0]-a[0])*f,a[1]+(b[1]-a[1])*f]
type Frame={sample:Sample;points:Record<string,Point>;headings:Record<string,number>}
type Range={start:number;end:number}
const snapshot=(s:Snapshot):Sample=>({sim_time:s.sim_time,nodes:Object.fromEntries(Object.entries(s.nodes).map(([id,n])=>[id,{position:n.position,waypoint:n.current_waypoint,status:n.current_task_status,direction:n.direction,motion_state:n.motion_state}]))})
const cache=new WeakMap<RunEvidence,PresentationLayout>()

/** Non-metric schematic. Never writes to source samples, events or records.
 * Each measured displacement advances the remaining displayed segment by its
 * fraction of the remaining source distance to the preceding active waypoint.
 * Zero-time state changes preserve position; a changed target starts at that
 * same position. HOLD has zero source displacement. Straight task segments are
 * thus equivalent to normalized source path progress, including partial turns.
 * All frames are built once in Run record/event order for deterministic seeking.
 */
export class PresentationLayout {
 readonly frames:Frame[]=[]
 readonly ranges=new Map<string,Range>()
 readonly waypoint=(id:string):Point=>[...(presentationAnchors[id as keyof typeof presentationAnchors]??[380,250])] as Point
 constructor(readonly run:RunEvidence){
  const ids=[run.config.sender,run.config.attacker,run.config.receiver].map(String)
  const initial=Object.fromEntries(ids.map(id=>[id,[...presentationAnchors[Number(id)===run.config.sender?'sender':Number(id)===run.config.attacker?'attacker':'receiver']] as Point]))
  const append=(sample:Sample)=>{
   const prev=this.frames[this.frames.length-1],points:Record<string,Point>={},headings:Record<string,number>={}
   for(const id of ids){
    const a=prev?.sample.nodes[id],b=sample.nodes[id],from=prev?.points[id]??initial[id]!
    let point:Point=[...from],heading=prev?.headings[id]??0
    if(a&&b&&a.status==='EXECUTING'&&a.waypoint){
     const target=run.config.waypoints[a.waypoint],travel=distance(a.position,b.position)
     if(target&&travel>1e-10){
      const remaining=distance(a.position,target)
      const fraction=remaining>1e-10?Math.min(1,travel/remaining):0
      point=lerp(from,this.waypoint(a.waypoint),fraction)
      if(distance(from,point)>1e-10)heading=Math.atan2(point[1]-from[1],point[0]-from[0])*180/Math.PI
     }
    }
    points[id]=point;headings[id]=heading
   }
   this.frames.push({sample,points,headings})
  }
  for(const r of run.records){
   append(snapshot(r.before));const start=this.frames.length-1
   for(const s of eventAlignedSamples(r,run))append(s)
   append(snapshot(r.after));this.ranges.set(r.demo_record_id,{start,end:this.frames.length-1})
  }
 }
 at(record:DemoRecord,progress:number){
  const range=this.ranges.get(record.demo_record_id)!
  const at=recordTime(record,progress),source=currentSample(record,this.run.trajectories[record.trajectory_ref]??[],progress,this.run)!
  let index=range.start
  if(progress>0)for(let i=range.start;i<=range.end;i++){if(this.frames[i]!.sample.sim_time<=at+1e-9)index=i;else break}
  const a=this.frames[index]!,b=index<range.end?this.frames[index+1]:undefined
  const nodes=Object.fromEntries(Object.entries(a.points).map(([id,point])=>{
   let display:Point=[...point],heading=a.headings[id]!
   const n=source.nodes[id]!,next=b?.sample.nodes[id],previous=a.sample.nodes[id]!
   if(b&&next&&previous.status==='EXECUTING'){
    const span=distance(previous.position,next.position),moved=distance(previous.position,n.position)
    if(span>1e-10&&moved>1e-10){display=lerp(point,b.points[id]!,Math.min(1,moved/span));heading=b.headings[id]!}
   }
   return [id,{source_position_xyz:[...n.position],display_position_xy:display,heading_deg:heading}]
  }))
  return {at,nodes,frameIndex:index,source}
 }
 trail(record:DemoRecord,progress:number,id:number,current=false):Point[]{
  const state=this.at(record,progress),start=current?this.ranges.get(record.demo_record_id)!.start:0,key=String(id)
  const points=this.frames.slice(start,state.frameIndex+1).map(f=>f.points[key]!).filter((p,i,a)=>i===0||distance(p,a[i-1]!)>1e-10)
  const end=state.nodes[key]!.display_position_xy
  if(!points.length||distance(points[points.length-1]!,end)>1e-10)points.push(end)
  return points
 }
 eventPoint(time:number,id:number):Point{
  let frame=this.frames[0]!
  for(const f of this.frames){if(f.sample.sim_time<=time+1e-9)frame=f;else break}
  return [...frame.points[String(id)]!]
 }
 turns(record:DemoRecord,progress:number){
  const index=this.at(record,progress).frameIndex,key=String(this.run.config.receiver),result:{time:number;position:Point;from:string;to:string}[]=[]
  for(let i=1;i<=index;i++){
   const a=this.frames[i-1]!.sample.nodes[key],b=this.frames[i]!.sample.nodes[key]
   if(a?.waypoint&&b?.waypoint&&a.waypoint!==b.waypoint)result.push({time:this.frames[i]!.sample.sim_time,position:this.frames[i]!.points[key]!,from:a.waypoint,to:b.waypoint})
  }
  return result
 }
}
export function presentationLayout(run:RunEvidence){let layout=cache.get(run);if(!layout){layout=new PresentationLayout(run);cache.set(run,layout)}return layout}
