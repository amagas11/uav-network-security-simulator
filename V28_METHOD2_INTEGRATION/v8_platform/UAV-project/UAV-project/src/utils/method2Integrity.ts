import {sha256,validateDataset,type Manifest} from './offlineIntegrity'
import type {DemoRecord,RunEvidence} from '../types/waypoint'
export const rffFamilies=['SPOOFING','FDI','DOS','REPLAY']
const pinned='94e8f15051ac897da7add4d3ebdd88d2d0c51655'
function check(value:unknown,message:string):asserts value {if(!value)throw Error(`RFF数据校验失败：${message}`)}
export async function loadRffDataset(base:string,request:typeof fetch=fetch){
 const response=await request(base+'manifest.json');check(response.ok,'manifest加载')
 const m=await response.json() as Manifest&{detector_id:string;source_commit:string}
 check(m.detector_id==='RFF_METHOD2'&&m.source_commit===pinned,'来源版本')
 const names=['records.json',...rffFamilies.map(f=>f.toLowerCase()+'.json')]
 check(Object.keys(m.files).length===5&&names.every(n=>/^[a-f0-9]{64}$/.test(m.files[n]??'')),'文件清单')
 const parsed:Record<string,unknown>={}
 await Promise.all(names.map(async name=>{const r=await request(base+name);check(r.ok,name);const bytes=await r.arrayBuffer();check(await sha256(bytes)===m.files[name],name+' SHA-256');parsed[name]=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes))}))
 const runs:Record<string,RunEvidence>={}
 for(const spec of m.source_runs){check(names.includes(spec.file)&&spec.file!=='records.json','来源文件');runs[spec.run_id]=parsed[spec.file] as RunEvidence}
 const records=parsed['records.json'] as DemoRecord[]
 validateDataset(m,records,runs,rffFamilies)
 for(const run of Object.values(runs)){
  check(run.detector_id==='RFF_METHOD2'&&run.rff_config?.source_commit===pinned&&run.rff_templates?.length===15,'RFF配置/模板')
  for(const r of run.records){check(r.detector_id==='RFF_METHOD2','记录方法');check(JSON.stringify(r.rff)===JSON.stringify(run.emissions[r.emission_id]?.rff),'记录检测关联')}
  for(const [eid,em] of Object.entries(run.emissions)){
   const evidence=em.rff as {observation?:{sample_id?:string;feature_vector?:number[]};template_version?:string}|undefined
   check(evidence?.observation?.sample_id===eid+'-rff'&&evidence.observation.feature_vector?.length===8,'观测关联/特征')
   check(evidence.template_version===run.template_version,'模板版本')
   check(run.events.some(e=>e.event_type==='RFF_CHECKED'&&e.emission_id===eid),'检测事件缺失')
  }
 }
 return {records,runs,manifest:m,verifiedFiles:names.length}
}
let cached:ReturnType<typeof loadRffDataset>|undefined
export function loadMethod2Dataset(){
 if(!cached)cached=loadRffDataset(`${import.meta.env.BASE_URL}waypoint-offline/method2/`).catch(e=>{cached=undefined;throw e})
 return cached
}
