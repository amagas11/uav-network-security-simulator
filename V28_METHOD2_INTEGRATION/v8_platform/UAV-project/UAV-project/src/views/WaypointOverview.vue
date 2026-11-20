<script setup lang="ts">
import {computed,ref,reactive,nextTick,onBeforeUnmount,onMounted,watch,onDeactivated,onActivated} from 'vue'
import {onBeforeRouteLeave} from 'vue-router'
import '@/assets/waypoint.css'
import {loadMethod2Dataset} from '@/utils/method2Integrity'
import {createWaypointPlayback} from '@/utils/waypointPlayback'
import {useOfflinePlaybackStore} from '@/stores/offlinePlayback'
import WaypointMap from '@/components/topology/WaypointMap.vue'
import WaypointDetails from '@/components/common/WaypointDetails.vue'
import WaypointOutcome from '@/components/common/WaypointOutcome.vue'
import {statusText} from '@/utils/waypointScene'
import {familyNames,phaseNames,uav} from '@/types/waypoint'
const props=defineProps<{family?:string;method?:string}>()
const store=props.method==='method2'?reactive(createWaypointPlayback(ref(props.family?6:3),props.family,loadMethod2Dataset)):props.family?reactive(createWaypointPlayback(ref(6),props.family)):useOfflinePlaybackStore()
const total=computed(()=>store.records.length||(props.family?20:props.method==='method2'?80:100))
const availableFamilies=computed(()=>Object.fromEntries(Object.entries(familyNames).filter(([family])=>props.method!=='method2'||family!=='EAVESDROPPING')))
const title=computed(()=>props.family?familyNames[props.family]:'系统总览')
const speeds=computed(()=>props.family?[3,5,6,8,10]:[1.5,2,3,4,5])
defineExpose({store})
const panel=ref(props.family?'details':'queue')
const queue=ref<HTMLElement|null>(null)
const selectedFamily=ref(props.family??'SPOOFING')
function jumpPhase(phase:string){const i=store.records.findIndex(r=>r.family===selectedFamily.value&&r.phase===phase);if(i>=0)void store.playFrom(i)}
function jumpFamily(family:string){const i=store.records.findIndex(r=>r.family===family);if(i>=0)store.seekStart(i)}
watch(()=>store.current?.family,f=>{if(f)selectedFamily.value=f})
const config=computed(()=>store.evidence?.config??{sender:1,attacker:2,receiver:3,family:'SPOOFING',waypoints:{A:[-230,-140,60],B:[240,150,60],X:[-230,170,60],C:[210,-150,60]}})
const history=computed(()=>store.records.slice(0,store.index).filter(r=>r.source_run_id===store.current?.source_run_id).flatMap(r=>store.evidence?.trajectories[r.trajectory_ref]??[]))
onDeactivated(()=>store.pause());onMounted(()=>void store.load());onBeforeUnmount(()=>store.pause());onBeforeRouteLeave(()=>store.pause())
async function scrollCurrent(){await nextTick();const list=queue.value,row=list?.querySelector<HTMLElement>('.wp-packet.current');if(row&&list&&panel.value==='queue')list.scrollTop=row.offsetTop-list.clientHeight/2+row.clientHeight/2}
watch(()=>[store.index,panel.value],scrollCurrent)
onActivated(scrollCurrent)
function scrub(e:Event){store.seekProgress(Number((e.target as HTMLInputElement).value))}
</script>
<template><div class="waypoint-demo waypoint-overview">
 <header class="wp-header"><div><h1>{{title}}</h1></div><div class="wp-header-meta"><span v-if="!family" class="wp-tag">{{familyNames[store.current?.family??'']||(method==='method2'?'四类航点攻防':'五类航点攻防')}}</span><strong data-testid="playback-status">{{store.completed?'回放完成':store.playing?'播放中':!store.started?'准备就绪':'已暂停'}} · {{Math.max(0,store.index+1)}}/{{total}}</strong></div></header>
 <section class="wp-card wp-controls" aria-label="回放控制"><button class="wp-primary" :disabled="!store.verified||store.completed" @click="store.playing?store.pause():store.play()" data-testid="play">{{store.playLabel}}</button><button :disabled="store.index<=0" @click="store.seekStart(store.index-1)">上一条</button><button :disabled="store.index>=total-1||!store.verified" @click="store.seekStart(store.index+1)">下一条</button><button :disabled="!store.verified" @click="store.restart()">重新播放</button><label>每条<select v-model.number="store.seconds" aria-label="回放速度"><option v-for="s in speeds" :key="s" :value="s">{{s}} 秒</option></select></label><span class="wp-tag">{{phaseNames[store.current?.phase??'']||'等待开始'}}</span></section>
 <p v-if="store.error" class="wp-error" role="alert">{{store.error}}。播放已禁用。<button @click="store.load()">重试校验</button></p>
 <section class="wp-stage-nav" aria-label="四阶段快速定位"><label v-if="!family">攻击类别<select v-model="selectedFamily" @change="jumpFamily(selectedFamily)" aria-label="阶段攻击类别"><option v-for="(name,family) in availableFamilies" :key="family" :value="family">{{name}}</option></select></label><button v-for="(name,phase) in {NORMAL:'正常通信',ATTACK:'攻击发生',PROTECTED:method==='method2'?'检测与防护':'防护生效',RECOVERY:'停止攻击与恢复'}" :key="phase" :disabled="!store.verified" :aria-current="store.current?.family===selectedFamily&&store.current?.phase===phase?'step':undefined" :title="`从${name}阶段开始播放`" @click="jumpPhase(phase)">{{name}}</button><span v-if="!store.error" class="wp-note" data-testid="integrity-status">{{store.loading?'正在校验原始字节与证据关联…':store.verified?'数据已验证':'等待数据校验'}} </span></section>
 <progress :value="Math.max(0,store.index+store.progress)" :max="total" aria-label="总回放进度"/>
 <WaypointOutcome :record="store.current" :evidence="store.evidence" :samples="store.trajectory" :progress="store.progress" :config="config"/>
 <div class="wp-grid"><div><WaypointMap :record="store.current" :config="config" :samples="store.trajectory" :progress="store.progress" :history="history" :evidence="store.evidence"/><div v-if="store.current" class="wp-time-controls"><label for="record-progress">本条时间定位</label><span v-if="store.current.after.sim_time-store.current.before.sim_time>store.seconds*2" class="wp-tag">仿真快进</span><input id="record-progress" aria-label="本条仿真进度" type="range" min="0" max="1" step="0.001" :value="store.progress" @input="scrub"/><span>{{Math.round(store.progress*100)}}%</span></div></div>
  <aside class="wp-right"><div class="wp-tabs" role="tablist" aria-label="报文与证据面板"><button role="tab" :aria-selected="panel==='details'" @click="panel='details'">当前报文与证据</button><button role="tab" :aria-selected="panel==='queue'" @click="panel='queue'">{{total}}条报文队列</button></div><WaypointDetails v-show="panel==='details'" :record="store.current" :evidence="store.evidence" :samples="store.trajectory" :progress="store.progress"/>
   <article v-show="panel==='queue'" class="wp-card packet-panel"><div class="wp-card-heading"><h2>报文队列 · {{total}}条</h2><span class="wp-note">未播放隐藏结果</span></div><div v-if="!family" class="family-jumps" aria-label="切换攻击类别"><button v-for="(name,family) in availableFamilies" :key="family" :disabled="!store.verified" @click="jumpFamily(family)">{{name}}</button></div><div ref="queue" class="wp-list" data-testid="packet-list"><button v-for="(r,i) in store.records" :key="r.demo_record_id" class="wp-packet" :class="{current:i===store.index,played:i<store.index}" :data-index="i" :aria-current="i===store.index?'step':undefined" @click="store.seekStart(i)"><b>{{String(r.global_index).padStart(3,'0')}}</b><span>{{familyNames[r.family]}} · {{r.waypoint_id}}<small>{{uav(r.actual_sender_id)}} → {{uav(r.receiver_id)}} · 声明{{uav(r.claimed_sender_id)}}</small><small v-if="r.family==='DOS'">{{r.phase==='NORMAL'?'正常合法业务报文':'受洪泛影响的合法业务报文'}}</small></span><small>{{i<store.index||(i===store.index&&store.progress>=1)?(statusText[r.receive_status]??r.receive_status):'待播放'}}</small></button></div></article>
  </aside>
 </div>
 <details class="wp-footer"><summary>模型边界与本条最终累计统计</summary><p>{{method==='method2'?'四类数据来自四个独立Run':'五类数据来自五个独立Run'}}；所有坐标仅用于仿真。持续接管是业务仲裁抽象，DoS采用业务阻断与模拟失联安全悬停，不等同真实无线物理截断。页面速度不改变仿真结果。</p><pre v-if="store.current">{{JSON.stringify(store.current.after.counts,null,2)}}</pre></details>
</div></template>
<style scoped>
.wp-stage-nav{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:0}.wp-stage-nav label{display:flex;align-items:center;gap:8px}.wp-stage-nav [aria-current=step]{background:#eaf2fc;border-color:#246fc4;color:#235b96}
.wp-note>span{margin-left:12px}.wp-time-controls{padding:12px 2px}.family-jumps{display:flex;gap:5px;flex-wrap:wrap;margin:12px 0}.family-jumps button{font-size:12px;padding:4px 7px;min-height:30px}.wp-tabs{grid-column:1/-1;display:flex;gap:6px}.wp-tabs button{flex:1}.wp-tabs [aria-selected=true]{background:#eaf2fc;color:#235b96;border-color:#246fc4}.wp-list{height:440px;overflow:auto;position:relative;overscroll-behavior:contain}.wp-packet{width:100%;display:grid;grid-template-columns:30px minmax(0,1fr) 75px;gap:8px;text-align:left;border:0!important;border-bottom:1px solid #e4ebf3!important;border-radius:0!important;padding:10px 5px!important;color:#596a80!important;font-size:13px!important}.wp-packet small{display:block;font-size:12px!important;overflow-wrap:anywhere}.wp-packet.current{background:#eaf2fc!important;box-shadow:inset 3px 0 #246fc4;color:#204d80!important}.wp-packet.played{color:#30475e!important}.wp-packet b{font-variant-numeric:tabular-nums}.wp-header h1 .wp-tag{vertical-align:middle;margin-left:8px}
</style>
