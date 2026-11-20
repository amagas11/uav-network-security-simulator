<script setup lang="ts">
import type { DemoRecord, RunEvidence } from '@/types/waypoint'
import { uav } from '@/types/waypoint'
import { computed } from 'vue'
import { eavesEventText } from '@/utils/waypointPresentation'
const props=defineProps<{record:DemoRecord|null;evidence?:RunEvidence|null}>()
const receiverTask=computed(()=>props.record?.after.nodes[String(props.record.receiver_id)])
const oldAttackActive=computed(()=>props.record?.receive_status==='REJECTED' && receiverTask.value?.current_task_source===props.record.actual_sender_id && receiverTask.value?.current_task_status==='EXECUTING')
const stop=computed(()=>props.evidence?.events.find(e=>e.event_id===props.record?.operator_stop_event_id))
const eavesEvents=computed(()=>props.evidence?.events.filter(e=>props.record?.event_ids.includes(String(e.event_id)) && ['ENCRYPTION_ENABLED','OPERATOR_STOP_FOLLOW','ATTACKER_ENTER_HOLDING','ENCRYPTED_C_SENT','RECEIVER_DECRYPT_C','RECEIVER_EXECUTE_C','FOLLOWING_STARTED','EAVES_PLAINTEXT_READ'].includes(String(e.event_type)))??[])
const rawFrame=computed(()=>{try{const frame=props.evidence?.frames[props.record?.frame_id??''] as {wire_b64?:string}|undefined;return frame?.wire_b64?JSON.parse(atob(frame.wire_b64)).frame:null}catch{return null}})
</script>
<template>
  <article class="panel wp-details"><h3>当前报文 · 接收与执行证据</h3><p v-if="!record">点击开始，按顺序展示100条后端真实报文。</p><template v-else>
    <div class="verdict" :class="record.receive_status.toLowerCase()" data-testid="receive-status">{{record.receive_status}} · {{record.security_verdict}}</div>
    <dl><dt>实际发送 / 声明身份</dt><dd>{{uav(record.actual_sender_id)}} / {{uav(record.claimed_sender_id)}}</dd><dt>接收节点 / 报文航点</dt><dd>{{uav(record.receiver_id)}} / {{record.waypoint_id||'密文'}}</dd><dt>主要安全判定</dt><dd data-testid="primary-verdict">{{record.security_verdict}}</dd><dt>普通格式CRC</dt><dd>{{record.crc_status}}（不是身份认证）</dd><dt>业务HMAC认证</dt><dd>{{record.hmac_status}}</dd><dt>辅助新鲜度诊断</dt><dd data-testid="freshness-diagnostic">{{record.freshness_status==='DUPLICATE'?'SEQUENCE_DUPLICATE':record.freshness_status}}</dd><dt>接收端加密处理</dt><dd>{{record.encryption_status}}</dd><dt>当前业务任务</dt><dd data-testid="current-task">{{record.new_active_waypoint||'无'}} · {{record.task_status}}</dd><dt>本条处理前后目标</dt><dd>{{record.previous_active_waypoint||'无'}} → {{record.new_active_waypoint}}</dd></dl>
    <p v-if="oldAttackActive" class="warning" data-testid="old-task-warning">本次攻击报文已被拒绝；此前已接受的攻击航点 {{record.new_active_waypoint}} 仍在执行，等待合法发送方重新下发可信航点。</p>
    <p v-if="['SPOOFING','FDI'].includes(record.family)&&record.hmac_status==='FAIL'" data-testid="hmac-explanation">主要拒绝依据为 HMAC_FAIL（未防护时仅诊断、不拦截）。格式及普通CRC通过不代表认证通过；身份或内容与认证标签不匹配。SEQUENCE_DUPLICATE仅是辅助诊断，不将本攻击改判为Replay。</p>
    <p class="action" data-testid="business-action">{{record.business_action}}</p>
    <p v-if="record.dos_observation && record.family==='DOS'">洪泛：配置 {{record.dos_observation.configured_pps}} pps · 实际到达 {{record.dos_observation.observed_pps}} pps · 阈值 ≥ {{record.dos_observation.threshold_pps}}</p>
    <p v-if="record.family==='EAVESDROPPING'">攻击者实际已知：{{Object.keys(record.after.attacker_known_waypoints).join('、')||'无'}}；密文C不进入攻击者任务。</p>
    <template v-if="record.family==='EAVESDROPPING'">
      <p data-testid="capture-status">监听：{{record.capture_status||'本条未监听'}} · 明文：{{record.plaintext_status||'N/A'}} · 解密：{{record.decrypt_status||'N/A'}}</p>
      <p v-if="record.plaintext_status==='UNAVAILABLE'">已捕获密文；无合法密钥，未尝试解密，无法获取C。这不是已尝试解密后的认证失败。</p>
      <p v-if="stop" class="warning" data-testid="operator-stop">{{stop.operator_id}} 于仿真 {{stop.sim_time}} s 停止跟随；{{stop.previous_waypoint}}任务 CANCELLED_BY_OPERATOR。停止位置 {{stop.position_at_stop}}，保持 HOLDING。AES-GCM本身不发送停止指令。</p>
      <ol class="event-timeline" data-testid="event-timeline"><li v-for="e in eavesEvents" :key="String(e.event_id)" :data-event-type="String(e.event_type)">{{e.sim_time}} s · {{eavesEventText(e)}}</li></ol>
    </template>
    <p v-if="record.family==='REPLAY'&&rawFrame" data-testid="replay-layers">本次发送节点：{{uav(record.actual_sender_id)}} → {{uav(record.receiver_id)}}；原始Frame.link_sender_id：{{uav(rawFrame.link_sender_id)}}；原始route：{{rawFrame.route.join(' → ')}}。完整仿真Frame原样重放，发送事件独立记录；没有模拟真实二层重新封装。</p>
    <details><summary>完整字段、原帧、差异和事件引用</summary><pre>{{JSON.stringify(record,null,2)}}</pre><h4>原始帧引用</h4><pre>{{record.original_packet_ref ? JSON.stringify(evidence?.frames[record.original_packet_ref],null,2) : 'N/A'}}</pre><h4>捕获证据</h4><pre>{{record.capture_ref ? JSON.stringify(evidence?.captures[record.capture_ref],null,2) : 'N/A'}}</pre><h4>关联业务事件</h4><pre>{{JSON.stringify(evidence?.events.filter(e=>record?.event_ids.includes(String(e.event_id))),null,2)}}</pre></details>
  </template></article>
</template>
<style scoped>.warning{background:#fff5dd;border-left:3px solid #bd8228;padding:8px}.event-timeline{padding-left:20px;font-size:11px;line-height:1.8;overflow-wrap:anywhere}</style>
<style scoped>
.wp-details{padding:16px;min-width:0}.wp-details h3{font-size:15px;margin:0 0 12px}.verdict{background:#eef4fc;color:#305b8c;border-radius:6px;padding:8px;font-size:12px;font-weight:700}.verdict.rejected,.verdict.business_blocked{background:#fff0f1;color:#b44350}.verdict.accepted{background:#e7f7ef;color:#187251}dl{display:grid;grid-template-columns:1fr 1.35fr;gap:8px;font-size:12px;margin:12px 0}dt{color:#7b899c}dd{margin:0;overflow-wrap:anywhere}.action{font-size:11px;padding:8px;background:#f4f7fb;overflow-wrap:anywhere}.wp-details p{font-size:12px;line-height:1.6}.wp-details summary{font-size:12px;color:#346fab;cursor:pointer}pre{max-height:260px;overflow:auto;font-size:11px;white-space:pre-wrap;overflow-wrap:anywhere;background:#f4f7fb;padding:8px}
</style>
