<script setup lang="ts">
import { computed, ref } from 'vue'
import type { DemoConfig, DemoRecord, Sample } from '@/types/waypoint'
import { uav } from '@/types/waypoint'
const props=defineProps<{record:DemoRecord|null; config:DemoConfig; samples:Sample[]; progress:number; history?:Sample[]}>()
const global=ref(true)
const receiver=computed(()=>String(props.config.receiver)), attacker=computed(()=>String(props.config.attacker))
const sender=computed(()=>String(props.config.sender))
const passive=computed(()=>props.config.family==='EAVESDROPPING')
const motion=(id:string)=>{const n=sample.value?.nodes[id];return n?.status==='EXECUTING'&&n.motion_state==='FOLLOWING'?'FOLLOWING':n?.status??props.record?.after.nodes[id]?.current_task_status??'IDLE'}
const oldAttackActive=computed(()=>props.record?.receive_status==='REJECTED' && props.record.after.nodes[receiver.value]?.current_task_source===props.config.attacker && props.record.task_status==='EXECUTING')
// Present each record from its actual target decision onward: an accepted
// packet must never appear alongside the previous task as the sole active goal.
const start=computed(()=>props.samples.find(s=>props.record && s.sim_time>=props.record.sim_time-1e-9 && s.nodes[receiver.value]?.waypoint===props.record.new_active_waypoint)?.sim_time??props.samples[0]?.sim_time??0)
const end=computed(()=>props.samples[props.samples.length-1]?.sim_time??0)
const at=computed(()=>start.value+(end.value-start.value)*props.progress)
const sample=computed(()=>{const list=props.samples; if(!list.length)return null; let a=list[0]!,b=a;for(const s of list){if(s.sim_time<=at.value)a=s;else{b=s;break}};if(b.sim_time<a.sim_time)b=a;const fraction=b.sim_time===a.sim_time?0:(at.value-a.sim_time)/(b.sim_time-a.sim_time);return {sim_time:at.value,nodes:Object.fromEntries(Object.entries(a.nodes).map(([id,n])=>[id,{...n,position:n.position.map((v,i)=>v+((b.nodes[id]?.position[i]??v)-v)*fraction)}]))}})
const active=computed(()=>sample.value?.nodes[receiver.value]?.waypoint??props.record?.new_active_waypoint??null)
const pos=(id:string)=>sample.value?.nodes[id]?.position??props.record?.after.nodes[id]?.position??props.record?.before.nodes[id]?.position??(id===attacker.value?[-30,-40,60]:id===receiver.value?[0,0,60]:[(Number(id)-1)%5*25-50,Math.floor((Number(id)-1)/5)*25-25,60])
const xy=(p:number[])=>[340+(p[0]??0),230-(p[1]??0)]
const labelLeft=(id:string)=>id!==receiver.value||xy(pos(id))[0]!>480
const path=(id:string)=>[...(props.history??[]),...props.samples.filter(s=>s.sim_time<=at.value)].map(s=>xy(s.nodes[id]?.position??[0,0])).map(p=>p.join(',')).join(' ')
const angle=(id:string)=>{const d=sample.value?.nodes[id]?.direction??[1,0];return Math.atan2(-(d[1]??0),d[0]??1)*180/Math.PI}
const pointNames:Record<string,string>={A:'历史合法',B:'当前合法',X:'恶意目标',C:'加密新目标'}
</script>
<template>
  <article class="wp-map panel">
    <div class="map-heading"><strong>航点与飞行轨迹</strong><button @click="global=!global">{{global?'收起15机全局':'展开15机全局'}}</button></div>
    <div v-if="global" class="fleet" data-testid="fleet"><span v-for="n in 15" :key="n" :class="{sender:n===config.sender,attacker:n===config.attacker,receiver:n===config.receiver}">{{uav(n)}}<small>{{n===config.sender?'发送':n===config.attacker?'攻击':n===config.receiver?'执行':'集群'}}</small></span></div>
    <div class="flow"><b>{{uav(config.sender)}} 合法发送方 → {{uav(config.receiver)}} 接收执行方</b><b class="red">{{uav(config.attacker)}} {{config.family==='EAVESDROPPING'?'被动监听方':'攻击方 → 接收端'}}</b></div>
    <svg class="flight-map" viewBox="0 0 680 460" role="img" aria-label="后端轨迹航点地图" :data-active-waypoint="active" data-testid="waypoint-map">
      <defs><pattern id="wp-grid" width="40" height="40" patternUnits="userSpaceOnUse"><path d="M40 0H0V40" fill="none" stroke="#dfe7f0"/></pattern><marker id="wp-arrow" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto"><path d="M0 0L6 3L0 6" fill="#2773cf"/></marker><marker id="comm-arrow" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0 0L7 3L0 6" fill="#168568"/></marker><marker id="attack-arrow" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0 0L7 3L0 6" fill="#c3464d"/></marker></defs>
      <rect width="680" height="460" rx="12" fill="#f5f9fd"/><rect width="680" height="460" fill="url(#wp-grid)"/>
      <text x="340" y="448" text-anchor="middle" class="map-note">局部XYZ / 米 · 仿真高度60m（默认）</text>
      <line :x1="xy(pos(sender))[0]" :y1="xy(pos(sender))[1]" :x2="xy(pos(receiver))[0]" :y2="xy(pos(receiver))[1]" stroke="#168568" stroke-width="2" stroke-dasharray="3 6" marker-end="url(#comm-arrow)" data-testid="legal-link"/>
      <line v-if="!passive" :x1="xy(pos(attacker))[0]" :y1="xy(pos(attacker))[1]" :x2="xy(pos(receiver))[0]" :y2="xy(pos(receiver))[1]" stroke="#c3464d" stroke-width="2" stroke-dasharray="3 6" marker-end="url(#attack-arrow)" data-testid="attack-link"/>
      <line v-if="passive||['FDI','REPLAY'].includes(config.family)" :x1="xy(pos(attacker))[0]" :y1="xy(pos(attacker))[1]" :x2="(xy(pos(sender))[0]!+xy(pos(receiver))[0]!)/2" :y2="(xy(pos(sender))[1]!+xy(pos(receiver))[1]!)/2" stroke="#8b5db1" stroke-width="2" stroke-dasharray="2 4" data-testid="capture-link"/>
      <polyline :points="path(receiver)" fill="none" stroke="#2876d1" stroke-width="4" stroke-linejoin="round" data-testid="receiver-trail"/>
      <polyline v-if="config.family==='EAVESDROPPING'" :points="path(attacker)" fill="none" stroke="#dd7d28" stroke-width="3" stroke-dasharray="6 4"/>
      <line v-if="active && config.waypoints[active]" :x1="xy(pos(receiver))[0]" :y1="xy(pos(receiver))[1]" :x2="xy(config.waypoints[active]!)[0]" :y2="xy(config.waypoints[active]!)[1]" stroke="#2876d1" stroke-dasharray="8 6" marker-end="url(#wp-arrow)" opacity=".6"/>
      <g v-for="(p,id) in config.waypoints" :key="id" :transform="`translate(${xy(p).join(' ')})`" :data-waypoint="id" :data-active="active===id">
        <circle v-if="active===id" r="25" fill="#fff4cc" stroke="#c38600" stroke-width="3"/>
        <path v-if="id==='X'" d="M-11-11L11 11M11-11L-11 11" stroke="#d94857" stroke-width="5"/>
        <circle v-else r="10" :fill="id==='C'?'#168568':'#276ec2'" stroke="white" stroke-width="3"/>
        <text y="-32" text-anchor="middle" class="wp-label">{{id}} · {{pointNames[id]}}</text>
        <text y="43" text-anchor="middle" class="wp-status">{{active===id?(sample?.nodes[receiver]?.status==='COMPLETED'?'已完成 ✓':'ACTIVE · 唯一有效'):id===record?.waypoint_id && record?.receive_status==='REJECTED'?'拒绝 · 不执行':id==='A'?'历史航点':'非活动'}}</text>
      </g>
      <g v-for="id in [sender,receiver,attacker]" :key="id" :transform="`translate(${xy(pos(id)).join(' ')})`" :data-node="id" :data-position="pos(id).join(',')" :data-motion-state="motion(id)">
        <title>{{uav(Number(id))}} · {{id===sender?'合法发送方':id===receiver?'接收执行方':passive?'被动监听方':'攻击方'}}</title>
        <g :transform="`rotate(${angle(id)})`"><circle r="18" fill="white" :stroke="id===receiver?'#125cba':'#c66a17'" stroke-width="2"/><path d="M-10-8L8 8M-10 8L8-8" stroke="#243e5a" stroke-width="3"/><circle v-for="(p,k) in [[-10,-8],[-10,8],[8,-8],[8,8]]" :key="k" :cx="p[0]" :cy="p[1]" r="4" fill="#243e5a"/><path d="M21 0L13-5L13 5Z" fill="#176dcc"/></g>
        <text :x="labelLeft(id)?-24:24" :text-anchor="labelLeft(id)?'end':'start'" :y="id===sender?-28:id===attacker?38:-30" class="drone-label">{{uav(Number(id))}}</text>
        <g v-if="motion(id)==='HOLDING'" data-testid="hold-marker"><rect x="-33" y="-48" width="66" height="22" rx="5" fill="#fff0dc" stroke="#b6651e"/><text y="-33" text-anchor="middle" class="wp-status">Ⅱ HOLD</text></g>
      </g>
    </svg>
    <div class="map-legend"><span>◎ 金环＝唯一有效</span><span>━ 蓝线＝接收端运动轨迹</span><span>┄ 橙线＝监听者运动轨迹</span><span>⋯→ 绿＝合法通信</span><span v-if="!passive">⋯→ 红＝攻击发送</span><span v-if="passive||['FDI','REPLAY'].includes(config.family)">⋯ 紫＝被动捕获（无发送箭头）</span></div>
    <p v-if="config.family==='SPOOFING'" class="relation">攻击发送：{{uav(config.attacker)}} 实际发起，声明身份 {{uav(config.sender)}}。</p>
    <p v-if="['FDI','REPLAY'].includes(config.family)" class="relation">先捕获 {{uav(config.sender)}} 的原帧，再由 {{uav(config.attacker)}} {{config.family==='FDI'?'篡改后发送':'原样重新发送'}}。</p>
    <p v-if="passive" class="relation" data-testid="motion-status">{{uav(config.attacker)}}：{{motion(attacker)}} · {{uav(config.receiver)}}：{{motion(receiver)}} {{active||''}}。监听仅获取通信信息；跟随是本地任务。</p>
    <p v-if="passive&&motion(attacker)==='HOLDING'" class="relation">操作人员已停止跟随 · HOLD位置：{{pos(attacker).map(v=>v.toFixed(2)).join(', ')}} · 无合法密钥，不能获取C。</p>
    <p v-if="oldAttackActive" class="task-warning">本次报文 REJECTED；此前攻击任务 {{active}} 仍 ACTIVE，等待可信航点重新交付。</p>
    <div class="map-state"><strong data-testid="active-target">{{uav(config.receiver)}} → {{active||'等待航点'}}</strong><span>仿真 {{at.toFixed(2)}} s</span><span v-if="record?.after.nodes[receiver]?.active_attack_takeover" class="red">攻击接管中 · 合法任务受抑制</span></div>
  </article>
</template>
<style scoped>.relation,.task-warning{font-size:12px;line-height:1.6;margin:4px 0 8px}.task-warning{background:#fff5dd;padding:8px;color:#795220}</style>
<style scoped>
.wp-map{padding:16px;min-width:0}.map-heading,.flow,.map-state{display:flex;align-items:center;justify-content:space-between;gap:10px}.map-heading button{border:1px solid #d2dfed;border-radius:6px;background:white;padding:5px 8px;color:#446381;font-size:12px}.fleet{display:grid;grid-template-columns:repeat(15,1fr);gap:3px;margin:14px 0}.fleet span{text-align:center;border:1px solid #dae3ef;border-radius:5px;font-size:10px;padding:6px 0;color:#728397}.fleet small{display:block;margin-top:4px;font-size:9px}.fleet .sender{background:#e5f1ff;color:#2469bb}.fleet .attacker{background:#fff0e6;color:#a95319}.fleet .receiver{background:#def5ef;color:#16765a}.flow{font-size:12px;padding:10px 0 12px;flex-wrap:wrap}.flow span{color:#8292a5}.red{color:#c3464d}.flight-map{display:block;width:100%;max-height:440px;min-height:280px}.wp-label{font-size:17px;font-weight:700;fill:#233c57;paint-order:stroke;stroke:#f5f9fd;stroke-width:4}.wp-status{font-size:13px;fill:#52647b}.drone-label{font-size:14px;font-weight:700;fill:#203a59;paint-order:stroke;stroke:white;stroke-width:4}.map-note{font-size:12px;fill:#77869a}.map-legend{display:flex;gap:12px;flex-wrap:wrap;font-size:11px;color:#61728a;padding:12px 0}.map-state{padding-top:10px;border-top:1px solid #e1e8f0;font-size:12px}.map-state strong{font-size:16px;color:#215caa}@media(max-width:1400px){.fleet{grid-template-columns:repeat(8,1fr)}.flight-map{max-height:355px}.fleet span{font-size:10px;padding:3px}.map-legend{gap:6px}}
</style>
