<script setup lang="ts">
import {computed,onBeforeUnmount,ref} from 'vue'
import '@/assets/waypoint.css'
import WaypointMap from '@/components/topology/WaypointMap.vue'
import WaypointDetails from '@/components/common/WaypointDetails.vue'
import WaypointOutcome from '@/components/common/WaypointOutcome.vue'
import {familyNames,phaseNames,uav,type DemoRecord,type DemoConfig,type Sample,type RunEvidence} from '@/types/waypoint'
const props=defineProps<{family:string}>()
const seconds=ref(6)
const sender=ref(1),attacker=ref(2),receiver=ref(3),threshold=ref(8),rate=ref(12)
const record=ref<DemoRecord|null>(null),samples=ref<Sample[]>([]),history=ref<Sample[]>([]),error=ref(''),busy=ref(false),playing=ref(false),progress=ref(1),token=ref('')
const config=ref<DemoConfig>({sender:1,attacker:2,receiver:3,family:props.family,waypoints:{A:[-230,-140,60],B:[240,150,60],X:[-230,170,60],C:[210,-150,60]}})
const evidence=ref<RunEvidence|null>(null),controller=new AbortController()
const conflict=computed(()=>new Set([sender.value,attacker.value,receiver.value]).size!==3)
const invalid=computed(()=>!Number.isFinite(threshold.value)||threshold.value<1||!Number.isFinite(rate.value)||rate.value<0||rate.value>1000)
let timer:ReturnType<typeof setInterval>|null=null,last=0,disposed=false
async function api(path:string,method='GET',body?:unknown){const r=await fetch('/api/waypoint'+path,{method,signal:controller.signal,headers:{'Content-Type':'application/json'},body:body===undefined?undefined:JSON.stringify(body)});if(!r.ok)throw new Error(`${r.status}: ${await r.text()}`);return r.json()}
function pause(){playing.value=false;if(timer)clearInterval(timer);timer=null}
function clear(){record.value=null;samples.value=[];history.value=[];evidence.value=null;progress.value=1}
function failed(e:unknown){pause();clear();token.value='';if(!disposed)error.value=`在线服务未完成：${String(e)}。请检查本版FastAPI 8114，然后重新启动场景。旧Run画面已清除。`}
async function step(){if(busy.value||!token.value||record.value?.family_index===20)return;busy.value=true;try{const data=await api(`/runs/${token.value}/step`,'POST');const full=await api(`/runs/${token.value}`);if(disposed)return;history.value.push(...samples.value);record.value=data.record;samples.value=data.trajectory;config.value=data.config;evidence.value=full;progress.value=playing.value?0:1}catch(e){failed(e)}finally{busy.value=false}}
async function stopFollow(){if(busy.value||record.value?.family_index!==10)return;pause();busy.value=true;try{await api(`/runs/${token.value}/operator-stop-follow`,'POST',{operator_id:'operator:ui'});busy.value=false;await step()}catch(e){failed(e)}finally{busy.value=false}}
function resume(){if(playing.value||busy.value||!token.value||record.value?.family_index===20&&progress.value>=1)return;pause();playing.value=true;last=performance.now();timer=setInterval(()=>{const now=performance.now();if(!busy.value)progress.value=Math.min(1,progress.value+(now-last)/(seconds.value*1000));last=now;if(progress.value>=1&&!busy.value){if(record.value?.family_index===20)pause();else void step()}},40)}
async function start(){if(busy.value||conflict.value||invalid.value)return;pause();busy.value=true;error.value='';const previous=token.value;token.value='';clear();try{const result=await api('/runs','POST',{family:props.family,sender:sender.value,attacker:attacker.value,receiver:receiver.value,flood_pps:rate.value,dos_threshold_pps:threshold.value});if(disposed)return;token.value=result.token;config.value=result.config;if(previous)await api(`/runs/${previous}`,'DELETE');busy.value=false;resume();await step()}catch(e){failed(e)}finally{busy.value=false}}
onBeforeUnmount(()=>{disposed=true;pause();controller.abort()})
function scrub(e:Event){pause();progress.value=Number((e.target as HTMLInputElement).value)}
</script>
<template><div class="waypoint-demo online-waypoint">
 <header class="wp-header"><div><h1>{{familyNames[family]}} <span class="wp-tag">在线场景</span></h1></div><div class="wp-header-meta"><span class="wp-tag">{{phaseNames[record?.phase??'']||'等待启动'}}</span><strong>{{record?.family_index||0}}/20</strong></div></header>
 <section class="wp-card wp-controls online-controls" aria-label="在线场景控制"><label v-for="role in ['sender','attacker','receiver']" :key="role">{{role==='sender'?'合法发送':role==='attacker'?(family==='EAVESDROPPING'?'监听节点':'攻击节点'):'接收执行'}}<select :aria-label="role" :value="role==='sender'?sender:role==='attacker'?attacker:receiver" :disabled="playing||busy" @change="role==='sender'?sender=Number(($event.target as HTMLSelectElement).value):role==='attacker'?attacker=Number(($event.target as HTMLSelectElement).value):receiver=Number(($event.target as HTMLSelectElement).value)"><option v-for="n in 15" :key="n" :value="n">{{uav(n)}}</option></select></label><template v-if="family==='DOS'"><label>阈值pps<input v-model.number="threshold" aria-label="阈值pps" type="number" min="1"/></label><label>洪泛pps<input v-model.number="rate" aria-label="洪泛pps" type="number" min="0" max="1000"/></label></template><label>每条<select v-model.number="seconds" aria-label="在线演示速度"><option v-for="s in [3,5,6,8,10]" :key="s" :value="s">{{s}} 秒</option></select></label><button class="wp-primary" :disabled="busy||conflict||invalid" @click="start">{{busy?'处理中…':'启动新航点场景'}}</button><button :disabled="!token||busy" @click="playing?pause():resume()">{{playing?'暂停':'继续'}}</button><button :disabled="playing||busy||!token||record?.family_index===20" @click="step">推进下一条</button><button v-if="family==='EAVESDROPPING'" class="wp-operator" :disabled="busy||record?.family_index!==10||!!record?.operator_stop_event_id" @click="stopFollow">停止{{uav(config.attacker)}}跟随</button><span v-if="conflict" role="alert">三个角色不能重复</span><span v-if="invalid&&family==='DOS'" role="alert">请填写有效阈值与速率</span></section>
 <p v-if="error" class="wp-error" role="alert">{{error}}</p>
 <WaypointOutcome :record="record" :evidence="evidence" :samples="samples" :progress="progress" :config="config"/>
 <div class="wp-grid"><div><WaypointMap :record="record" :config="config" :samples="samples" :progress="progress" :history="history" :evidence="evidence"/><div v-if="record" class="wp-time-controls"><label for="online-progress">本条时间定位</label><span v-if="record.after.sim_time-record.before.sim_time>seconds*2" class="wp-tag">仿真快进</span><input id="online-progress" aria-label="本条仿真进度" type="range" min="0" max="1" step="0.001" :value="progress" @input="scrub"/><span>{{Math.round(progress*100)}}%</span></div></div><aside class="wp-right"><WaypointDetails :record="record" :evidence="evidence" :samples="samples" :progress="progress"/></aside></div>
 <details class="wp-footer"><summary>场景说明与历史模式</summary><p>角色与参数在启动新场景时生效。每Run包含20条主记录和真实辅助事件。Eaves第10条后可由操作人员停止跟随；直接推进第11条会执行有明确事件的演示操作。所有坐标用于仿真；持续接管为业务仲裁抽象；DoS悬停为可配置的模拟失联安全策略，不代表拥塞必然导致真实无人机停止。</p><RouterLink :to="{query:{mode:'legacy'}}">打开V21历史模式</RouterLink></details>
</div></template>
