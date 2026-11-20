import type { DemoRecord, RunEvidence } from '../types/waypoint'
export const families=['SPOOFING','FDI','DOS','EAVESDROPPING','REPLAY']
export interface Manifest {record_count:number;per_family:Record<string,number>;files:Record<string,string>;source_runs:{run_id:string;file:string;family:string;count:number}[]}
function requireValid(condition:unknown,message:string):asserts condition {if(!condition)throw new Error(`离线数据校验失败：${message}`)}
export async function sha256(bytes:ArrayBuffer){
  requireValid(globalThis.crypto?.subtle,'当前环境不支持Web Crypto；请使用localhost/127.0.0.1或HTTPS')
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),b=>b.toString(16).padStart(2,'0')).join('')
}
export function validateDataset(manifest:Manifest,records:DemoRecord[],runs:Record<string,RunEvidence>,expectedFamilies=families){
  requireValid(manifest.record_count===expectedFamilies.length*20&&records.length===expectedFamilies.length*20,'总数与方法数据集不符')
  requireValid(manifest.source_runs.length===expectedFamilies.length&&Object.keys(runs).length===expectedFamilies.length,'独立Run数量不符')
  const ids=new Set<string>(),eventMaps=new Map<string,Map<string,Record<string,unknown>>>()
  for(const family of expectedFamilies){
    const specs=manifest.source_runs.filter(s=>s.family===family)
    requireValid(specs.length===1&&specs[0]?.count===20&&manifest.per_family[family]===20,`${family}来源/数量`)
    const spec=specs[0]!,run=runs[spec.run_id]
    requireValid(run?.run_id===spec.run_id&&run.config.family===family,`${family} Run身份`)
    requireValid(run.records?.length===20,`${family} Run主记录数`)
    const events=new Map(run.events.map(e=>[String(e.event_id),e]));requireValid(events.size===run.events.length,'事件ID重复')
    eventMaps.set(spec.run_id,events)
    requireValid(['NORMAL','ATTACK','PROTECTED','RECOVERY'].every(p=>run.records.some(r=>r.phase===p)),`${family}四阶段`)
  }
  records.forEach((r,i)=>{
    const family=expectedFamilies[Math.floor(i/20)],run=runs[r.source_run_id],events=eventMaps.get(r.source_run_id)
    requireValid(r.global_index===i+1&&r.family_index===i%20+1&&r.family===family,`编号/类别 ${i+1}`)
    requireValid(!ids.has(r.demo_record_id),`主记录ID重复 ${i+1}`);ids.add(r.demo_record_id)
    requireValid(run&&events&&run.config.family===r.family,`来源Run ${i+1}`)
    requireValid(JSON.stringify(run.records[r.family_index-1])===JSON.stringify(r),`主记录与来源Run不一致 ${i+1}`)
    requireValid(r.event_ids.length>0&&r.event_ids.every(id=>events.has(id)),`事件引用 ${i+1}`)
    const emission=run.emissions[r.emission_id]
    requireValid(emission?.frame_id===r.frame_id&&emission.actual_sender_id===r.actual_sender_id&&emission.receiver_id===r.receiver_id,`发送关联 ${i+1}`)
    requireValid(r.event_ids.some(id=>events.get(id)?.emission_id===r.emission_id),`事件发送关联 ${i+1}`)
    requireValid(run.frames[r.frame_id]&&(!r.original_packet_ref||run.frames[r.original_packet_ref]),`Frame引用 ${i+1}`)
    requireValid(!r.capture_ref||run.captures[r.capture_ref],`捕获引用 ${i+1}`)
    const samples=run.trajectories[r.trajectory_ref]
    requireValid(samples?.length&&samples[0]!.sim_time===r.before.sim_time&&samples[samples.length-1]!.sim_time===r.after.sim_time,`轨迹区间 ${i+1}`)
    requireValid(samples.every((s,j)=>Number.isFinite(s.sim_time)&&(j===0||s.sim_time>=samples[j-1]!.sim_time)&&[run.config.sender,run.config.attacker,run.config.receiver].every(id=>s.nodes[String(id)]?.position.every(Number.isFinite))),`轨迹采样 ${i+1}`)
    const last=samples[samples.length-1]!.nodes[String(r.receiver_id)]!
    requireValid(last.waypoint===r.new_active_waypoint&&last.status===r.task_status,`最终任务不一致 ${i+1}`)
    requireValid(r.evidence_refs.every(id=>run.frames[id]||run.emissions[id]||run.captures[id]||events.has(id)),`证据引用 ${i+1}`)
  })
}
export async function loadVerifiedDataset(base:string,request:typeof fetch=fetch){
  requireValid(globalThis.crypto?.subtle,'当前环境不支持Web Crypto；禁止未校验播放')
  const m=await request(base+'manifest.json');requireValid(m.ok,'manifest加载失败')
  const manifest:Manifest=await m.json()
  const names=['records.json',...families.map(f=>f.toLowerCase()+'.json')]
  requireValid(Object.keys(manifest.files).length===6&&names.every(n=>/^[a-f0-9]{64}$/.test(manifest.files[n]??'')),'manifest文件列表/摘要')
  const parsed:Record<string,unknown>={}
  await Promise.all(names.map(async name=>{
    const response=await request(base+name);requireValid(response.ok,`${name}加载失败`)
    const bytes=await response.arrayBuffer()
    requireValid(await sha256(bytes)===manifest.files[name],`${name} SHA-256不一致`)
    parsed[name]=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes))
  }))
  const runs:Record<string,RunEvidence>={}
  for(const spec of manifest.source_runs){requireValid(names.includes(spec.file)&&spec.file!=='records.json','非法来源文件');runs[spec.run_id]=parsed[spec.file] as RunEvidence}
  const records=parsed['records.json'] as DemoRecord[]
  validateDataset(manifest,records,runs)
  return {records,runs,manifest,verifiedFiles:names.length}
}
