import {computed,ref,nextTick,type Ref} from 'vue'
import type {DemoRecord,RunEvidence} from '../types/waypoint'
import {loadVerifiedDataset} from './offlineIntegrity'
// One verified source, separate clocks; no simulation endpoint.
let dataset:ReturnType<typeof loadVerifiedDataset>|undefined
function getDataset(){
  if(!dataset)dataset=loadVerifiedDataset(`${import.meta.env.BASE_URL}waypoint-offline/v1/`).catch(e=>{dataset=undefined;throw e})
  return dataset
}
export function createWaypointPlayback(seconds:Ref<number>,family?:string,loadSource:()=>ReturnType<typeof loadVerifiedDataset>=getDataset){
  const records=ref<DemoRecord[]>([]),runs=ref<Record<string,RunEvidence>>({})
  const index=ref(-1),progress=ref(1),playing=ref(false),elapsed=ref(0)
  const started=ref(false)
  const verified=ref(false),verifiedFiles=ref(0),loading=ref(false),error=ref('')
  let timer:ReturnType<typeof setInterval>|null=null,last=0,intent=0
  const current=computed(()=>records.value[index.value]??null)
  const evidence=computed(()=>current.value?runs.value[current.value.source_run_id]:null)
  const trajectory=computed(()=>current.value?evidence.value?.trajectories[current.value.trajectory_ref]??[]:[])
  const completed=computed(()=>records.value.length>0&&index.value===records.value.length-1&&progress.value>=1)
  const playLabel=computed(()=>completed.value?'已完成':playing.value?'暂停':started.value?'继续':'开始播放')
  function pause(){intent++;playing.value=false;if(timer!==null)clearInterval(timer);timer=null}
  async function load(){
    if(verified.value||loading.value)return
    loading.value=true;error.value='';pause()
    try{const data=await loadSource();records.value=family?data.records.filter(r=>r.family===family):data.records;runs.value=data.runs
      if(family&&records.value.length!==20)throw new Error('该攻击必须具有20条已验证记录')
      verified.value=true;verifiedFiles.value=data.verifiedFiles
      index.value=0;progress.value=0;started.value=false
    }catch(e){records.value=[];runs.value={};index.value=-1;verified.value=false;error.value=String(e)}finally{loading.value=false}
  }
  function locate(i:number,end:boolean){
    if(!verified.value||!records.value.length||!Number.isFinite(i))return
    pause();index.value=Math.max(0,Math.min(records.value.length-1,Math.trunc(i)))
    progress.value=end?1:0;started.value=true
  }
  function seekStart(i:number){locate(i,false)}
  function seekEnd(i:number){locate(i,true)}
  function seekProgress(value:number){
    if(!verified.value||index.value<0||!Number.isFinite(value))return
    pause();progress.value=Math.max(0,Math.min(1,value));started.value=true
  }
  async function playFrom(i:number){
    seekStart(i);const selected=intent
    // Flush the real before snapshot before starting a clock. Later navigation,
    // pause or route disposal invalidates this pending intent.
    await nextTick()
    if(selected===intent)play()
  }
  function play(){
    if(!verified.value||playing.value||completed.value||!records.value.length)return
    if(index.value<0){index.value=0;progress.value=0}
    else if(progress.value>=1){index.value++;progress.value=0}
    playing.value=true;started.value=true;last=performance.now()
    const active=intent
    timer=setInterval(()=>{if(!playing.value||active!==intent)return;const now=performance.now(),dt=(now-last)/1000;last=now;elapsed.value+=dt;progress.value=Math.min(1,progress.value+dt/seconds.value)
      if(progress.value>=1){if(index.value===records.value.length-1)pause();else{index.value++;progress.value=0}}
    },40)
  }
  function restart(){if(!verified.value)return;seekStart(0);elapsed.value=0;play()}
  return {records,runs,index,seconds,progress,playing,elapsed,started,playLabel,verified,verifiedFiles,loading,error,current,evidence,trajectory,completed,load,pause,seekStart,seekEnd,seekProgress,playFrom,play,restart}
}
