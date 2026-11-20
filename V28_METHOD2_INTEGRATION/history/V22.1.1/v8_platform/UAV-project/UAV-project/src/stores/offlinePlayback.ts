import { computed, ref } from 'vue'
import { defineStore } from 'pinia'
import type { DemoRecord, RunEvidence } from '@/types/waypoint'

export const useOfflinePlaybackStore = defineStore('offlinePlayback', () => {
  const records = ref<DemoRecord[]>([]), runs = ref<Record<string,RunEvidence>>({})
  const index = ref(-1), seconds = ref(3), playing = ref(false), progress = ref(1), error = ref('')
  let timer: ReturnType<typeof setInterval> | null = null
  let last = 0
  const current = computed(() => records.value[index.value] ?? null)
  const evidence = computed(() => current.value ? runs.value[current.value.source_run_id] : null)
  const trajectory = computed(() => current.value ? evidence.value?.trajectories[current.value.trajectory_ref] ?? [] : [])
  const completed = computed(() => index.value===99 && progress.value>=1)
  async function load() {
    if(records.value.length) return
    try {
      const base = `${import.meta.env.BASE_URL}waypoint-offline/v1/`
      const get = async (name: string) => { const res=await fetch(base+name); if(!res.ok) throw new Error(`数据加载失败 ${name}`); return res.json() }
      const manifest=await get('manifest.json')
      const loaded: Record<string,RunEvidence> = {}
      await Promise.all(manifest.source_runs.map(async (s: {run_id:string;file:string}) => { loaded[s.run_id]=await get(s.file) }))
      const rs: DemoRecord[]=await get('records.json')
      if(rs.length!==100 || rs.some((r,i)=>r.global_index!==i+1)) throw new Error('100条数据完整性检查失败')
      runs.value=loaded; records.value=rs
    } catch(e) {error.value=String(e)}
  }
  function pause() { playing.value=false; if(timer)clearInterval(timer);timer=null }
  function seek(i: number) { pause();index.value=Math.max(0,Math.min(records.value.length-1,i));progress.value=1 }
  function play() {
    if(!records.value.length || playing.value) return
    if(completed.value || index.value<0){index.value=0;progress.value=0}
    else if(progress.value>=1){index.value=Math.min(99,index.value+1);progress.value=0}
    playing.value=true;last=performance.now()
    timer=setInterval(()=>{
      const now=performance.now();progress.value=Math.min(1,progress.value+(now-last)/(seconds.value*1000));last=now
      if(progress.value>=1){if(index.value===99)pause();else{index.value++;progress.value=0}}
    },40)
  }
  function restart() {pause();index.value=-1;progress.value=1;play()}
  return {records,runs,index,seconds,playing,progress,error,current,evidence,trajectory,completed,load,pause,seek,play,restart}
})
