import type { DemoRecord, RunEvidence, Sample, DemoConfig } from '../types/waypoint'
import { uav } from '../types/waypoint'

export function sampleAt(samples:Sample[], at:number):Sample|null {
  if(!samples.length)return null
  let a=samples[0]!,b=a
  for(const s of samples){if(s.sim_time<=at+1e-9)a=s;else{b=s;break}}
  if(b.sim_time<a.sim_time)b=a
  const f=b.sim_time===a.sim_time?0:Math.max(0,Math.min(1,(at-a.sim_time)/(b.sim_time-a.sim_time)))
  return {sim_time:at,nodes:Object.fromEntries(Object.entries(a.nodes).map(([id,n])=>{
    const next=b.nodes[id]
    // State changes at b only. Integrate the preceding EXECUTING segment up
    // to its measured endpoint, including an exact HOLD/turn arrival boundary.
    const move=n.status==='EXECUTING'&&!!next
    return [id,{...n,position:n.position.map((v,i)=>move?v+((next?.position[i]??v)-v)*f:v)}]
  }))}
}
export function recordTime(record:DemoRecord|null, progress:number){return record?record.before.sim_time+(record.after.sim_time-record.before.sim_time)*Math.max(0,Math.min(1,progress)):0}
export function visibleEvents(run:RunEvidence|null|undefined, at:number,record?:DemoRecord|null){
  // before is captured before this record's events, including events sharing
  // its timestamp. Preserve that stable event boundary at precisely 0%.
  return (run?.events??[]).filter(e=>Number(e.sim_time)<=at+1e-9&&!(record&&at<=record.before.sim_time&&record.event_ids.includes(String(e.event_id))))
}
const alignedCache=new WeakMap<RunEvidence,Map<string,Sample[]>>()
// Some local task activations occur between saved motion samples (e.g. Eaves
// FOLLOWING at 8.08, next sample 8.10). Insert an event-backed boundary in a
// display-only copy so the measured first movement is interpolated, not jumped.
export function eventAlignedSamples(record:DemoRecord,run:RunEvidence):Sample[]{
  let cache=alignedCache.get(run);if(!cache){cache=new Map();alignedCache.set(run,cache)}
  const hit=cache.get(record.demo_record_id);if(hit)return hit
  const list=[...(run.trajectories[record.trajectory_ref]??[])]
  for(const e of run.events.filter(e=>e.event_type==='TASK_EXECUTING'&&record.event_ids.includes(String(e.event_id)))){
    const time=Number(e.sim_time),id=String(e.node_id),base=sampleAt(list,time),n=base?.nodes[id]
    if(!base||!n||n.status==='EXECUTING'&&n.waypoint===e.waypoint_id)continue
    const boundary:Sample={sim_time:time,nodes:{...base.nodes,[id]:{...n,status:'EXECUTING',waypoint:String(e.waypoint_id),direction:e.direction as number[],motion_state:e.side==='LOCAL_EAVES_FOLLOW'?'FOLLOWING':'FLYING'}}}
    const i=list.findIndex(s=>s.sim_time>time+1e-9);list.splice(i<0?list.length:i,0,boundary)
  }
  cache.set(record.demo_record_id,list);return list
}
export function currentSample(record:DemoRecord|null,samples:Sample[],progress:number,run?:RunEvidence|null):Sample|null{
  if(record&&progress<=0)return {sim_time:record.before.sim_time,nodes:Object.fromEntries(Object.entries(record.before.nodes).map(([id,n])=>[id,{position:n.position,waypoint:n.current_waypoint,status:n.current_task_status,direction:n.direction,motion_state:n.motion_state}]))}
  return sampleAt(record&&run?eventAlignedSamples(record,run):samples,recordTime(record,progress))
}
export function taskSource(run:RunEvidence|null|undefined,node:number,at:number,record?:DemoRecord|null){
  const events=visibleEvents(run,at,record).filter(e=>e.event_type==='TASK_ACTIVATED'&&e.node_id===node)
  return events[events.length-1]?.source
}
export function packetDecision(record:DemoRecord|null,run:RunEvidence|null|undefined,at:number){
  if(!record)return 'WAITING'
  const events=visibleEvents(run,at,record).filter(e=>e.emission_id===record.emission_id)
  if(events.some(e=>['PACKET_ACCEPTED','PACKET_REJECTED','DOS_BUSINESS_BLOCKED','TASK_SUPPRESSED'].includes(String(e.event_type))))return record.receive_status
  // DoS records use BUSINESS_BLOCKED in the source event stream.
  if(events.some(e=>String(e.event_type).includes('BLOCKED')))return record.receive_status
  return 'IN_FLIGHT'
}
export const statusText:Record<string,string>={IDLE:'等待任务',EXECUTING:'正在执行',FOLLOWING:'本地跟随',DOS_HOLDING:'DoS中途悬停',HOLDING:'原地悬停',COMPLETED:'已完成',ACCEPTED:'已接受',REJECTED:'已拒绝',BUSINESS_BLOCKED:'业务阻断',SUPPRESSED:'执行受抑制',IN_FLIGHT:'传输 / 处理中',WAITING:'等待开始'}
export function motionText(node:Sample['nodes'][string]|undefined){return node?.motion_state==='FOLLOWING'&&node.status==='EXECUTING'?'本地跟随':statusText[node?.status??'IDLE']??'未记录'}
export function businessSummary(record:DemoRecord|null,run:RunEvidence|null|undefined,sample:Sample|null,at:number,config:DemoConfig){
  if(!record||!sample)return {title:'等待场景开始',detail:'选择报文或启动场景，查看真实任务与飞行过程。',tone:'neutral',decision:'WAITING'}
  const rx=sample.nodes[String(config.receiver)],attack=sample.nodes[String(config.attacker)]
  const decision=packetDecision(record,run,at), wp=rx?.waypoint??'无'
  const events=visibleEvents(run,at,record), mine=events.filter(e=>record.event_ids.includes(String(e.event_id)))
  const source=taskSource(run,config.receiver,at,record)
  const title=rx?.status==='DOS_HOLDING'?`${uav(config.receiver)} · DoS超阈值：无人机中途悬停`:`${uav(config.receiver)} · ${motionText(rx)}${rx?.waypoint?'航点 '+wp:''}`
  if(record.family==='DOS'&&rx?.status==='DOS_HOLDING')return {title,decision,tone:'hold',detail:'当前位置为中途悬停位置M，旧A已暂停；合法B未取得执行权。等待可信新任务真实接受后恢复飞行。'}
  if(decision==='IN_FLIGHT')return {title,detail:'本条报文正在传输或处理中，尚未产生最终接收判定。',tone:'neutral',decision}
  if(record.family==='EAVESDROPPING'){
    const stop=events.find(e=>e.event_type==='OPERATOR_STOP_FOLLOW'&&e.target_uav_id===config.attacker)
    const encrypted=mine.some(e=>e.event_type==='RECEIVER_DECRYPT_C')
    return {title,decision,tone:attack?.status==='HOLDING'?'hold':'listener',detail:attack?.status==='HOLDING'&&stop?
      `${uav(config.attacker)}：操作人员已停止跟随，原地悬停。${encrypted?(record.capture_status==='CIPHERTEXT_CAPTURED'?'接收端已解密C；监听者捕获密文但无法读取C。':'接收端已解密C；本条无新捕获，未恢复跟随。'):'保持停止位置；未自动恢复跟随。'}`:
      attack?.motion_state==='FOLLOWING'?`${uav(config.attacker)}从明文监听获知B，正在本地跟随B；未向接收端注入航点。`:
      `${uav(config.attacker)}被动监听合法通信；当前没有已启动的跟随任务。`}
  }
  if(record.family==='DOS'){
    const o=record.dos_observation
    return {title,decision,tone:decision==='BUSINESS_BLOCKED'?'danger':'success',detail:decision==='BUSINESS_BLOCKED'?
      `实际洪泛 ${o?.observed_pps} pps ≥ 阈值 ${o?.threshold_pps} pps；合法B业务被阻断。当前运动状态以真实样本为准。`:
      decision==='ACCEPTED'&&record.phase==='PROTECTED'?'攻击流仍在到达；可信B已真实接受，悬停解除，从M连续向B飞行。':
      o&&o.observed_pps<o.threshold_pps?'实际洪泛低于阈值，合法航点正常交付。':'合法航点已交付；当前执行航点以地图为准。'}
  }
  if(decision==='REJECTED')return {title,decision,tone:source===config.attacker&&rx?.status==='EXECUTING'?'hold':'success',detail:
    `新${record.family==='REPLAY'?'重放A':'恶意X'}已${record.detector_id==='RFF_METHOD2'?(record.security_verdict.startsWith('RFF_')?'因RFF准入判定':'因协议检查'):record.family==='REPLAY'?'因新鲜度失败':'因HMAC不匹配'}被拒绝；`+
    (source===config.attacker&&rx?.status==='EXECUTING'?`此前${wp}仍在执行，等待可信B重新交付。`:`当前可信${wp}保持执行权。`)}
  if(decision==='SUPPRESSED')return {title,decision,tone:'danger',detail:`后续合法B被持续接管机制抑制；此前恶意航点${wp}仍保持唯一执行权。`}
  if(source===config.attacker)return {title,decision,tone:'danger',detail:record.family==='SPOOFING'?
    `${uav(config.attacker)}自行构造X并声明为${uav(config.sender)}；X接管，合法B失去执行权。`:
    record.family==='FDI'?'捕获的真实B被改为X，原HMAC未重算；恶意航点已取得执行权。':'历史原帧A重新取得执行权；接收机从B方向返回A。'}
  return {title,decision,tone:'success',detail:record.phase==='PROTECTED'||record.phase==='RECOVERY'?
    `可信${wp}已真实接受，接收端${rx?.status==='COMPLETED'?'已完成任务':'按该航点继续飞行'}。`:
    record.family==='REPLAY'?`合法${wp}已接受；历史A与随后B来自真实先后发送。`:`合法${wp}已接受，当前只有一个有效任务。`}
}

export function mapBounds(config:DemoConfig){
  const ps=[...Object.values(config.waypoints),...Object.values(config.initial_positions??{})]
  // Cluster configured initial positions lie inside this immutable Run extent.
  const xs=[-60,60,...ps.map(p=>p[0]!)],ys=[-60,60,...ps.map(p=>p[1]!)]
  return {minX:Math.min(...xs)-90,maxX:Math.max(...xs)+90,minY:Math.min(...ys)-90,maxY:Math.max(...ys)+90}
}
export function mapPoint(p:number[],bounds:ReturnType<typeof mapBounds>){
  const scale=Math.min(760/(bounds.maxX-bounds.minX),500/(bounds.maxY-bounds.minY))
  return [380+((p[0]??0)-(bounds.minX+bounds.maxX)/2)*scale,250-((p[1]??0)-(bounds.minY+bounds.maxY)/2)*scale]
}
export interface MapLabel {id:string; anchor:number[]; width:number; height:number; text:string}
export function placeLabels(labels:MapLabel[],obstacles:{x:number;y:number;r:number}[],view={x:0,y:0,width:760,height:500}){
  const boxes:{x:number;y:number;w:number;h:number}[]=[],out:Record<string,{x:number;y:number} >={}
  for(const l of labels){
    let selected={x:0,y:0},best=Infinity
    // Dense, role-independent candidates avoid skipping the narrow free bands
    // between a corner aircraft and a cardinal waypoint's label.
    for(const radius of Array.from({length:35},(_,i)=>32+i*8))for(const [dx,dy] of [[0,-1],[0,1],[1,0],[-1,0],[1,-1],[-1,-1],[1,1],[-1,1]]){
      const x=Math.max(view.x+8,Math.min(view.x+view.width-8-l.width,l.anchor[0]!+dx!*radius-l.width/2))
      const y=Math.max(view.y+8,Math.min(view.y+view.height-8-l.height,l.anchor[1]!+dy!*radius-l.height/2))
      const overlap=boxes.some(b=>x<b.x+b.w+6&&x+l.width+6>b.x&&y<b.y+b.h+6&&y+l.height+6>b.y)
      const hit=obstacles.some(o=>o.x+o.r>x&&o.x-o.r<x+l.width&&o.y+o.r>y&&o.y-o.r<y+l.height)
      const cost=(overlap?10000:0)+(hit?1000:0)+radius
      if(cost<best){best=cost;selected={x,y}}
    }
    out[l.id]=selected;boxes.push({...selected,w:l.width,h:l.height})
  }
  return out
}
