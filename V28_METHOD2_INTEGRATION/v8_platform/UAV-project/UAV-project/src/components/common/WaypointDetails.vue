<script setup lang="ts">
import RffEvidence from './RffEvidence.vue'
import {rffView,rffRejectionText} from '@/utils/rffPresentation'
import {computed,ref,watch} from 'vue'
import type {DemoRecord,RunEvidence,Sample} from '@/types/waypoint'
import {uav} from '@/types/waypoint'
import {eavesEventText} from '@/utils/waypointPresentation'
import {recordTime,currentSample,visibleEvents,packetDecision,statusText,motionText,taskSource} from '@/utils/waypointScene'
const props=defineProps<{record:DemoRecord|null;evidence?:RunEvidence|null;samples:Sample[];progress:number}>()
const technical=ref(false),copied=ref('')
watch(()=>props.record?.demo_record_id,()=>{technical.value=false;copied.value=''})
const at=computed(()=>recordTime(props.record,props.progress)),sample=computed(()=>currentSample(props.record,props.samples,props.progress,props.evidence))
const events=computed(()=>visibleEvents(props.evidence,at.value,props.record).filter(e=>props.record?.event_ids.includes(String(e.event_id))))
const security=computed(()=>events.value.find(e=>e.event_type==='SECURITY_CHECKED'&&e.emission_id===props.record?.emission_id))
const decision=computed(()=>packetDecision(props.record,props.evidence,at.value))
const settled=computed(()=>!['IN_FLIGHT','WAITING'].includes(decision.value))
const receiver=computed(()=>sample.value?.nodes[String(props.record?.receiver_id)]),wp=computed(()=>receiver.value?.waypoint)
const oldTask=computed(()=>decision.value==='REJECTED'&&taskSource(props.evidence,props.record!.receiver_id,at.value,props.record)===props.evidence?.config.attacker&&receiver.value?.status==='EXECUTING')
const stop=computed(()=>events.value.find(e=>e.event_type==='OPERATOR_STOP_FOLLOW'))
const timeline=computed(()=>events.value.filter(e=>['PACKET_ACCEPTED','PACKET_REJECTED','TASK_ACTIVATED','TASK_SUPPRESSED','TASK_SUPERSEDED','TASK_COMPLETED','DOS_THRESHOLD_REACHED','DOS_HOLD_ENTERED','DOS_HOLD_RELEASED','ENCRYPTION_ENABLED','OPERATOR_STOP_FOLLOW','ATTACKER_ENTER_HOLDING','ENCRYPTED_C_SENT','RECEIVER_DECRYPT_C','RECEIVER_EXECUTE_C','EAVES_PLAINTEXT_READ','FOLLOWING_STARTED'].includes(String(e.event_type))))
const words:Record<string,string>={RFF_IDENTITY_MISMATCH:'RFF射频身份不匹配',RFF_STRICT_UNVERIFIED:'RFF压力准入未通过',PASS:'通过',FAIL:'不匹配',NOT_CHECKED:'未检查',N_A:'不适用',DUPLICATE:'序列号重复',PLAINTEXT:'明文',AES_GCM_PASS:'解密认证通过',BYPASSED:'未启用安全拦截',HMAC_FAIL:'HMAC不匹配',REPLAY_FAIL:'新鲜度失败',DOS_BLOCKED:'洪泛阻断业务',DOS_BINARY_BUSINESS_BLOCK:'达到阈值，业务阻断',REPLAY_DUPLICATE:'历史序列已使用'}
function display(v:unknown){if(v===null||v===undefined||v==='')return '未记录';if(v==='N/A')return '不适用';return words[String(v)]??String(v)}
const primary=computed(()=>{
 if(!settled.value)return '尚未形成判定'
 if(props.record?.detector_id==='RFF_METHOD2'&&props.record.security_verdict.startsWith('RFF_')){
  const view=rffView(props.record,props.evidence,props.progress)
  return view.current?rffRejectionText(view.identity,view.policy):'RFF判决依据未记录'
 }
 return display(props.record?.security_verdict)
})
function eventText(e:Record<string,unknown>){
 if(['ENCRYPTION_ENABLED','OPERATOR_STOP_FOLLOW','ATTACKER_ENTER_HOLDING','ENCRYPTED_C_SENT','RECEIVER_DECRYPT_C','RECEIVER_EXECUTE_C','EAVES_PLAINTEXT_READ','FOLLOWING_STARTED'].includes(String(e.event_type)))return eavesEventText(e)
 const names:Record<string,string>={DOS_THRESHOLD_REACHED:'实际洪泛达到阈值',DOS_HOLD_ENTERED:'DoS中途悬停，旧任务暂停',DOS_HOLD_RELEASED:'可信新任务已接受，解除悬停',PACKET_ACCEPTED:'报文已接受',PACKET_REJECTED:'报文被拒绝',TASK_ACTIVATED:'航点任务生效',TASK_SUPPRESSED:'合法任务受抑制',TASK_SUPERSEDED:'旧任务失去执行权',TASK_COMPLETED:'航点任务完成'}
 return `${names[String(e.event_type)]??'业务事件'}${e.waypoint_id?' · '+e.waypoint_id:''}`
}
const bundle=computed(()=>({source_position_xyz:sample.value?.nodes,record_final_result:props.record,current_frame:props.evidence?.frames[props.record?.frame_id??''],original_frame:props.evidence?.frames[props.record?.original_packet_ref??'']??null,capture:props.evidence?.captures[props.record?.capture_ref??'']??null,emission:props.evidence?.emissions[props.record?.emission_id??''],events:props.evidence?.events.filter(e=>props.record?.event_ids.includes(String(e.event_id))),trajectory:props.samples,run_id:props.record?.source_run_id,config:props.evidence?.config}))
async function copy(){try{await navigator.clipboard.writeText(JSON.stringify(bundle.value,null,2));copied.value='已复制完整证据'}catch{copied.value='无法自动复制，可选择下方原始文本'}}
function download(){if(!props.evidence)return;const a=document.createElement('a'),url=URL.createObjectURL(new Blob([JSON.stringify(props.evidence,null,2)],{type:'application/json'}));a.href=url;a.download=`${props.evidence.run_id}.json`;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)}
</script>
<template><article class="wp-card wp-details"><div class="wp-card-heading"><h2>报文与业务证据</h2><span class="wp-tag">当前时刻</span></div><p v-if="!record" class="wp-note">等待选择记录。校验完成后即可开始回放。</p><template v-else>
 <div class="packet-identity"><strong>{{uav(record.actual_sender_id)}} → {{uav(record.receiver_id)}}</strong><span>声明身份 {{uav(record.claimed_sender_id)}} · 报文航点 {{record.waypoint_id||'未记录'}}</span><span v-if="record.family==='DOS'" class="wp-note">合法业务报文；洪泛由{{uav(evidence?.config.attacker??2)}}产生，详见流量证据。</span></div>
 <div class="decision" :class="decision.toLowerCase()" data-testid="receive-status">{{statusText[decision]??decision}}</div>
 <dl class="business-fields"><dt>当前有效航点</dt><dd data-testid="current-task">{{receiver?.status==='DOS_HOLDING'?'旧'+wp+'已暂停':wp||'无'}} · {{motionText(receiver)}}</dd><dt>当前仿真时间</dt><dd>{{at.toFixed(2)}} s</dd></dl>
 <p v-if="oldTask" class="inline-warning" data-testid="old-task-warning">新攻击报文已拒绝；此前{{wp}}仍在执行，等待可信B重新交付。</p>
 <section v-if="record.family==='DOS'&&settled&&record.dos_observation" class="dos-evidence" data-testid="dos-evidence"><h3>真实洪泛观测</h3><div><b>{{record.dos_observation.observed_pps}}</b> 实际到达pps / 阈值 {{record.dos_observation.threshold_pps}}</div><p>配置 {{record.dos_observation.configured_pps}} pps · {{decision==='BUSINESS_BLOCKED'?'合法B业务阻断，在M中途悬停':record.receive_status==='ACCEPTED'?'本条合法航点已交付':'以实际业务结果为准'}}</p></section>
 <section v-if="record.family==='EAVESDROPPING'&&settled" class="listener-evidence" data-testid="capture-status"><p v-if="record.plaintext_status==='UNAVAILABLE'">已捕获密文 · 无解密密钥 · 未尝试解密<br/><b>C明文不可获取</b></p><p v-else-if="record.plaintext_status==='AVAILABLE'">已从明文监听获知B；跟随属于监听机本地任务。</p><p v-else>本条未新增监听捕获；原跟随任务未恢复。</p><p v-if="stop" data-testid="operator-stop">操作人员独立停止跟随，位置 {{(stop.position_at_stop as number[])?.map(v=>v.toFixed(2)).join(', ')}} m。AES-GCM负责保护C明文，不发送停止指令。</p></section>
 <RffEvidence v-if="record.detector_id==='RFF_METHOD2'" :record="record" :evidence="evidence" :progress="progress"/>
 <section class="security-summary"><h3>安全判定摘要</h3><p v-if="record.detector_id==='RFF_METHOD2'">HMAC和新鲜度仅作诊断，不计为RFF检测成功。</p><p data-testid="primary-verdict">{{primary}}</p><details><summary>CRC、HMAC、新鲜度与加密处理</summary><p v-if="settled">判定代码：{{record.security_verdict}}</p><dl><dt>普通CRC</dt><dd>{{settled?display(record.crc_status):'未记录'}}<small>格式校验，不等于身份认证</small></dd><dt>业务HMAC</dt><dd>{{display(security?.hmac_status)}}<small v-if="security">{{security.hmac_status}}</small></dd><dt>{{['SPOOFING','FDI'].includes(record.family)?'辅助新鲜度':'新鲜度'}}</dt><dd data-testid="freshness-diagnostic">{{display(security?.freshness_status)}}<small v-if="security">{{security.freshness_status==='DUPLICATE'?'SEQUENCE_DUPLICATE':security.freshness_status}}</small></dd><dt>接收端加密</dt><dd>{{display(security?.encryption_status)}}</dd></dl><p v-if="['SPOOFING','FDI'].includes(record.family)&&security?.hmac_status==='FAIL'" class="wp-note">HMAC不匹配是认证问题；重复序列仅为辅助观察。未防护阶段诊断不拦截。</p></details></section>
 <details class="event-section"><summary>业务事件时间线 · {{timeline.length}}项已发生</summary><ol data-testid="event-timeline"><li v-for="e in timeline" :key="String(e.event_id)" :data-event-type="String(e.event_type)"><time>{{Number(e.sim_time).toFixed(2)}} s</time>{{eventText(e)}}</li></ol></details>
 <details @toggle="technical=($event.target as HTMLDetailsElement).open" data-testid="technical-details"><summary>本条最终结果与完整技术证据</summary><template v-if="technical"><p class="inline-warning">下方是本条记录处理结束后的完整结果，可能晚于当前播放瞬间；地图和上方摘要只显示当前仿真时间。</p><p>攻防示意不按实际距离比例绘制；下方source_position_xyz保留当前原始XYZ，轨迹与完整Run保留原始方向和事件时间。</p><p>最终：{{record.receive_status}} · {{record.new_active_waypoint}} · {{record.task_status}}</p><p v-if="record.family==='REPLAY'">完整仿真Frame原样重放，原Frame发送字段与本次emission实际发送者分开保存；不代表真实二层重新封装。</p><div class="evidence-actions"><button @click="copy">复制本条完整证据</button><button @click="download">下载完整来源Run</button></div><p role="status">{{copied}}</p><pre>{{JSON.stringify(bundle,null,2)}}</pre></template></details>
 </template></article></template>
<style scoped>
.packet-identity{display:grid;gap:4px;margin:12px 0}.packet-identity strong{font-size:16px}.packet-identity span{font-size:13px}.decision{padding:7px 10px;font-size:14px;font-weight:700;background:#edf3fb;border-radius:6px}.accepted{color:#176747;background:#e8f4ee}.rejected,.business_blocked{color:#a32d3a;background:#fff0f1}dl{display:grid;grid-template-columns:minmax(90px,.8fr) minmax(0,1.2fr);gap:8px;margin:10px 0;font-size:13px}dt{color:#52657a}dd{margin:0;overflow-wrap:anywhere}dd small{display:inline;margin-left:5px;color:#65748a;font-size:12px;margin-top:2px}.inline-warning{background:#fff5df;padding:10px;border-left:3px solid #a57620;font-size:13px!important;margin:10px 0!important}.security-summary{margin-top:14px;padding-top:12px;border-top:1px solid #e1e7ef}.listener-evidence,.dos-evidence{padding:10px;background:#f5f1fa;border-radius:6px;margin:12px 0}.dos-evidence{background:#f1f5fb}.listener-evidence p,.dos-evidence p{font-size:13px;margin:4px 0}.dos-evidence b{font-size:20px}.event-section{border-top:1px solid #e1e7ef;padding-top:8px;margin-top:12px}.wp-details details{margin-top:10px}.wp-details ol{padding-left:18px;font-size:13px}.wp-details li{padding:4px 0;overflow-wrap:anywhere}.wp-details time{display:block;font-size:12px;color:#65748a}.evidence-actions{display:flex;gap:6px;flex-wrap:wrap;margin-top:8px}.wp-details>p{margin-top:12px}
</style>
