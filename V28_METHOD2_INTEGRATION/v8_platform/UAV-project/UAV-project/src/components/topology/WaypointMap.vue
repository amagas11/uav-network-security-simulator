<script setup lang="ts">
import {computed,ref,onMounted,onBeforeUnmount,watch} from 'vue'
import type {DemoConfig,DemoRecord,Sample,RunEvidence} from '@/types/waypoint'
import {uav} from '@/types/waypoint'
import DroneGlyph from './DroneGlyph.vue'
import ClusterCanvas from './ClusterCanvas.vue'
import {droneVariant,roleText,droneLabel} from '@/utils/waypointPresentation'
import {currentSample,recordTime,motionText,placeLabels,packetDecision,visibleEvents} from '@/utils/waypointScene'
import {presentationLayout,presentationAnchors} from '@/utils/waypointPresentationLayout'
const props=defineProps<{record:DemoRecord|null;config:DemoConfig;samples:Sample[];progress:number;history?:Sample[];evidence?:RunEvidence|null}>()
const global=ref(false),zoom=ref(false),mapElement=ref<SVGSVGElement|null>(null),scale=ref(1)
const ids=computed(()=>[props.config.sender,props.config.attacker,props.config.receiver])
const passive=computed(()=>props.config.family==='EAVESDROPPING')
const at=computed(()=>recordTime(props.record,props.progress))
const sample=computed(()=>currentSample(props.record,props.samples,props.progress,props.evidence))
const layout=computed(()=>props.evidence?presentationLayout(props.evidence):null)
const display=computed(()=>layout.value&&props.record?layout.value.at(props.record,props.progress):null)
const waypoint=(id:string)=>layout.value?.waypoint(id)??presentationAnchors[id as keyof typeof presentationAnchors]
const pos=(id:number)=>sample.value?.nodes[String(id)]?.position??null
const point=(id:number)=>display.value?.nodes[String(id)]?.display_position_xy??[0,0]
const node=(id:number)=>sample.value?.nodes[String(id)]
const held=computed(()=>node(props.config.receiver)?.status==='DOS_HOLDING')
const active=computed(()=>held.value?null:node(props.config.receiver)?.waypoint??null)
const holdPoint=computed(()=>visibleEvents(props.evidence,at.value,props.record).find(e=>e.event_type==='DOS_HOLD_ENTERED'))
const variant=(id:number)=>droneVariant(id,props.config)
const angle=(id:number)=>display.value?.nodes[String(id)]?.heading_deg??0
const holdDisplay=computed(()=>holdPoint.value?layout.value?.eventPoint(Number(holdPoint.value.sim_time),props.config.receiver):null)
const label=(id:number)=>droneLabel(id,variant(id),node(id)?.motion_state==='FOLLOWING'&&node(id)?.status==='EXECUTING'?'FOLLOWING':node(id)?.status??'IDLE',node(id)?.waypoint??null)
// Constant screen size: proximity never changes the aircraft body.
const glyphSize=(_id:number)=>40/scale.value
const closeNodes=computed(()=>ids.value.some((id,i)=>ids.value.slice(i+1).some(other=>pos(id)&&pos(other)&&Math.hypot(point(id)[0]!-point(other)[0]!,point(id)[1]!-point(other)[1]!)*scale.value<36)))
const viewBox=computed(()=>{
  if(!zoom.value||!sample.value)return '0 0 760 500'
  const points=ids.value.map(point),cx=points.reduce((s,p)=>s+p[0]!,0)/3,cy=points.reduce((s,p)=>s+p[1]!,0)/3
  return `${cx-190} ${cy-125} 380 250`
})
let observer:ResizeObserver|undefined
function resize(){const box=mapElement.value?.getBoundingClientRect();if(box&&box.width>0&&box.height>0)scale.value=Math.min(box.width/(zoom.value?380:760),box.height/(zoom.value?250:500))}
onMounted(()=>{observer=new ResizeObserver(resize);if(mapElement.value)observer.observe(mapElement.value);resize()})
onBeforeUnmount(()=>observer?.disconnect());watch(zoom,resize)
watch(()=>props.record?.source_run_id,()=>{zoom.value=false})
const path=(id:number,current=false)=>props.record?layout.value?.trail(props.record,props.progress,id,current).map(p=>p.join(',')).join(' ')??'':''
const turns=computed(()=>props.record?layout.value?.turns(props.record,props.progress)??[]:[])
const names:Record<string,string>={A:'历史合法航点A',B:'合法航点B',X:'恶意航点X',C:'加密合法航点C'}
const decision=computed(()=>packetDecision(props.record,props.evidence,at.value))
const wpState=(id:string)=>active.value===id?(node(props.config.receiver)?.status==='COMPLETED'?'已完成':'当前有效'):props.record?.waypoint_id===id&&decision.value==='REJECTED'?'本条拒绝 · 不执行':id==='A'?'历史航点':'非活动'
const viewport=computed(()=>{const [x,y,width,height]=viewBox.value.split(' ').map(Number);return {x:x!,y:y!,width:width!,height:height!}})
const stoppedByOperator=(id:number)=>visibleEvents(props.evidence,at.value,props.record).some(e=>e.event_type==='OPERATOR_STOP_FOLLOW'&&Number(e.target_uav_id)===id)
const annotations=computed(()=>[
  ...(holdPoint.value?[{id:'dos-M',anchor:holdDisplay.value!,width:140/scale.value,height:40/scale.value,text:'中途悬停位置M',sub:held.value?'正在悬停':'此前悬停位置',kind:'hold'}]:[]),
  ...Object.entries(props.config.waypoints).map(([id,p])=>({id:`wp-${id}`,anchor:waypoint(id)!,width:132/scale.value,height:40/scale.value,text:names[id]!,sub:wpState(id),kind:id==='X'?'attacker':'waypoint'})),
  ...ids.value.filter(id=>pos(id)).map(id=>({id:`uav-${id}`,anchor:point(id),width:132/scale.value,height:40/scale.value,text:`${uav(id)} · ${node(id)?.status==='IDLE'?roleText[variant(id)]:node(id)?.status==='DOS_HOLDING'?'中途悬停':motionText(node(id))}`,sub:node(id)?.status==='DOS_HOLDING'?'':node(id)?.status==='HOLDING'?(stoppedByOperator(id)?'人工停止跟随':'原地悬停'):node(id)?.waypoint?`航点 ${node(id)?.waypoint}`:'未启动运动任务',kind:variant(id)}))
].map(a=>({...a,height:(a.sub?40:24)/scale.value})).filter(a=>!zoom.value||(a.anchor[0]!>=viewport.value.x&&a.anchor[0]!<=viewport.value.x+viewport.value.width&&a.anchor[1]!>=viewport.value.y&&a.anchor[1]!<=viewport.value.y+viewport.value.height)))
const placements=computed(()=>placeLabels(annotations.value,[...Object.keys(props.config.waypoints).map(id=>({x:waypoint(id)![0]!,y:waypoint(id)![1]!,r:16/scale.value})),...(holdDisplay.value?[{x:holdDisplay.value[0]!,y:holdDisplay.value[1]!,r:15/scale.value}]:[]),...ids.value.filter(id=>pos(id)).map(id=>({x:point(id)[0]!,y:point(id)[1]!,r:glyphSize(id)/2+4/scale.value}))],viewport.value))
</script>
<template>
 <article class="wp-card wp-map">
  <div class="wp-card-heading"><h2>航点与飞行动作</h2><button :aria-expanded="global" @click="global=!global" data-testid="fleet-toggle">{{global?'返回攻防视图':'查看集群'}}</button></div>
  <div class="wp-roles"><div v-for="id in ids" :key="id" :class="variant(id)"><DroneGlyph :size="24" :variant="variant(id)" :label="label(id)" :heading-deg="angle(id)"/><span><b>{{uav(id)}}</b><small>{{roleText[variant(id)]}}</small></span></div></div>
  <ClusterCanvas v-if="global" :config="config" :sample="sample" @local="global=false"/>
  <div v-show="!global" class="local-canvas">
  <div class="map-toolbar"><span>仿真 <b data-testid="sim-time">{{at.toFixed(2)}} s</b> · 攻防示意</span><button @click="zoom=!zoom" :disabled="!sample">{{zoom?'复位全景':'局部放大'}}</button></div>
  <svg ref="mapElement" class="flight-map" :viewBox="viewBox" role="img" aria-label="攻防示意布局、航点与事件驱动的运动轨迹" :data-active-waypoint="active" :data-sim-time="at" data-testid="waypoint-map">
   <defs><pattern id="wp-grid" width="40" height="40" patternUnits="userSpaceOnUse"><path d="M40 0H0V40" fill="none" stroke="#e4ebf3" stroke-width=".7"/></pattern><marker id="wp-route-arrow" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto"><path d="M0 0L6 3L0 6" fill="#246fc4"/></marker><marker id="wp-comm-arrow" markerWidth="7" markerHeight="7" refX="6" refY="3" orient="auto"><path d="M0 0L6 3L0 6" fill="#57877b"/></marker></defs>
   <rect x="-1000" y="-1000" width="3000" height="3000" fill="#f8fafc"/><rect width="760" height="500" fill="url(#wp-grid)"/>
   <g v-if="sample" class="communication">
    <line :x1="point(config.sender)[0]" :y1="point(config.sender)[1]" :x2="point(config.receiver)[0]" :y2="point(config.receiver)[1]" stroke="#57877b" marker-end="url(#wp-comm-arrow)" data-testid="legal-link"/>
    <line v-if="!passive" :x1="point(config.attacker)[0]" :y1="point(config.attacker)[1]" :x2="point(config.receiver)[0]" :y2="point(config.receiver)[1]" stroke="#bf7478" marker-end="url(#wp-comm-arrow)" data-testid="attack-link"/>
    <line v-if="passive||['FDI','REPLAY'].includes(config.family)" :x1="point(config.attacker)[0]" :y1="point(config.attacker)[1]" :x2="(point(config.sender)[0]!+point(config.receiver)[0]!)/2" :y2="(point(config.sender)[1]!+point(config.receiver)[1]!)/2" stroke="#9677b7" data-testid="capture-link"/>
   </g>
   <polyline :points="path(config.receiver)" class="receiver-history" data-testid="receiver-trail"/>
   <polyline v-if="passive" :points="path(config.attacker)" class="listener-trail" data-testid="listener-trail"/>
   <polyline :points="path(config.receiver,true)" class="receiver-current"/>
   <line v-if="active&&pos(config.receiver)" :x1="point(config.receiver)[0]" :y1="point(config.receiver)[1]" :x2="waypoint(active)![0]" :y2="waypoint(active)![1]" class="target-route" marker-end="url(#wp-route-arrow)"/>
   <g v-for="(t,i) in turns" :key="i" :transform="`translate(${t.position.join(' ')})`" data-testid="turn-marker" :data-turn="`${t.from}-${t.to}`"><circle r="6" fill="white" stroke="#246fc4" stroke-width="2"/><title>{{t.time.toFixed(2)}} s · {{t.from}} → {{t.to}}，事件驱动的航点切换位置</title></g>
   <g v-for="(p,id) in config.waypoints" :key="id" :transform="`translate(${waypoint(String(id))!.join(' ')})`" :data-waypoint="id" :data-active="active===id">
    <circle v-if="active===id" r="20" fill="#fff4ce" stroke="#a57216" stroke-width="2"/>
    <circle r="12" fill="white" :stroke="id==='X'?'#b73542':id==='C'?'#16835d':id==='A'?'#71869b':'#246fc4'" stroke-width="2" class="waypoint-ring"/>
    <circle r="6" :fill="id==='X'?'#b73542':id==='C'?'#16835d':id==='A'?'#71869b':'#246fc4'" class="waypoint-core"/>
    <title>{{id}} {{names[id]}} · {{wpState(String(id))}}</title>
   </g>
   <g v-if="holdPoint" :transform="`translate(${holdDisplay!.join(' ')})`" data-testid="dos-hold-point"><circle :r="12/scale" fill="#fff3dc" stroke="#a26916" stroke-width="2"/><path :d="`M${-4/scale},${-6/scale}v${12/scale}M${4/scale},${-6/scale}v${12/scale}`" stroke="#956018" :stroke-width="3/scale"/><title>中途悬停位置M，不是任务航点</title></g>
   <template v-for="id in ids" :key="id"><g v-if="pos(id)" :transform="`translate(${point(id).join(' ')})`" :data-node="id" :data-position="pos(id)!.join(',')" :data-motion-state="node(id)?.status" :data-map-position="point(id).join(',')" :data-source-position-xyz="pos(id)!.join(',')" :data-display-position-xy="point(id).join(',')">
    <circle v-if="['HOLDING','DOS_HOLDING'].includes(node(id)?.status??'')" :r="glyphSize(id)/2+4" fill="none" stroke="#b27a2a" stroke-width="2" data-testid="hold-marker"/>
    <DroneGlyph :x="-glyphSize(id)/2" :y="-glyphSize(id)/2" :size="glyphSize(id)" :heading-deg="angle(id)" :variant="variant(id)" :label="label(id)"/>
   </g></template>
   <g v-for="a in annotations" :key="a.id" class="map-annotation" :class="a.kind" :data-label="a.id">
    <line :x1="a.anchor[0]" :y1="a.anchor[1]" :x2="placements[a.id]!.x+a.width/2" :y2="placements[a.id]!.y+a.height/2" stroke="#a9b6c4" stroke-width=".8"/>
    <g :transform="`translate(${placements[a.id]!.x} ${placements[a.id]!.y})`" data-testid="label-box"><rect :width="a.width" :height="a.height" :rx="5/scale" fill="white" fill-opacity=".96" stroke="#d5dfeb"/><text :x="a.width/2" :y="a.sub?16/scale:a.height/2" :dominant-baseline="a.sub?undefined:'central'" text-anchor="middle" :font-size="13/scale" font-weight="700" :data-testid="a.id==='wp-B'?'waypoint-B-label':undefined">{{a.text}}</text><text v-if="a.sub" :x="a.width/2" :y="32/scale" text-anchor="middle" :font-size="12/scale">{{a.sub}}</text></g>
   </g>
   <text v-if="!sample" x="380" y="250" text-anchor="middle" font-size="18" fill="#53657a">等待真实轨迹 · 节点位置尚未展示</text>
  </svg>
  <div class="map-legend"><span><i class="line-blue"/>接收机示意轨迹</span><span v-if="passive"><i class="line-purple"/>监听机示意轨迹</span><span>◎ 唯一有效航点</span><span>○ 事件驱动的航点切换位置</span></div>
  <p v-if="closeNodes" class="wp-note">示意位置接近或重合：保留任务进度，可用“局部放大”查看。</p>
  <details class="wp-map-explanation"><summary>通信关系与转向记录</summary><p>细虚线为辅助通信；蓝色实线为接收机运动，紫色虚线为监听机运动。示意布局不按实际距离比例绘制，原始XYZ坐标和事件时间以仿真记录为准。机体、轨迹和转向点使用同一映射，只有文字标签避让。</p><p>{{uav(config.sender)}} → {{uav(config.receiver)}} 合法通信；{{passive?`${uav(config.attacker)}被动监听，不主动注入`:`${uav(config.attacker)} → ${uav(config.receiver)} 攻击发送`}}。</p><p v-for="(t,i) in turns" :key="i">{{t.time.toFixed(2)}} s · {{t.from}} → {{t.to}}</p></details>
  </div>
 </article>
</template>
<style scoped>
.wp-roles{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;margin:8px 0}.wp-roles>div,.fleet>div{display:flex;align-items:center;gap:8px;border:1px solid var(--wp-border);padding:8px;border-radius:7px;min-width:0}.wp-roles>div>span{display:flex;align-items:center;gap:8px;flex-wrap:wrap}.wp-roles b,.fleet b{font-size:14px;display:block}.wp-roles small,.fleet small{font-size:12px;display:block;margin-top:3px}.sender{color:var(--wp-green)}.attacker{color:var(--wp-red)}.listener{color:var(--wp-purple)}.receiver{color:var(--wp-blue)}.neutral{color:var(--wp-muted)}.fleet{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:8px}.wp-fleet-panel{padding:12px;background:#f6f8fb;border-radius:8px;margin-bottom:12px}.wp-fleet-panel p{font-size:13px;margin:0 0 12px}.map-toolbar{display:flex;align-items:center;justify-content:space-between;font-size:13px;margin:8px 0}.flight-map{display:block;width:100%;height:clamp(390px,calc(100vh - 500px),520px);max-height:520px;border:1px solid var(--wp-border);border-radius:8px;overflow:hidden}.communication line{stroke-width:1.2;stroke-dasharray:3 7;opacity:.65}.receiver-history,.receiver-current,.listener-trail{fill:none;stroke-linejoin:round;stroke-linecap:round}.receiver-history{stroke:#93b6de;stroke-width:3}.receiver-current{stroke:#246fc4;stroke-width:4}.listener-trail{stroke:#8153b4;stroke-width:3;stroke-dasharray:7 5}.target-route{stroke:#246fc4;stroke-width:1.8;stroke-dasharray:8 6;opacity:.75}.map-annotation{fill:#263b52}.map-annotation.attacker{fill:#a32936}.map-annotation.listener{fill:#72429f}.map-annotation.receiver{fill:#225f9e}.map-legend{display:flex;gap:12px;flex-wrap:wrap;font-size:12px;margin-top:12px;color:var(--wp-muted)}.map-legend span{display:flex;align-items:center;gap:6px}.map-legend i{width:20px;border-top:3px solid #246fc4}.map-legend .line-purple{border-color:#8153b4;border-top-style:dashed}.wp-map-explanation{font-size:13px;margin-top:12px}.wp-map-explanation p{line-height:1.7}.wp-note{font-size:12px!important;margin:8px 0 0;color:#725421}@media(max-width:600px){.wp-roles{gap:4px}.wp-roles>div{padding:6px;gap:4px}.fleet{grid-template-columns:repeat(3,minmax(0,1fr))}.wp-roles b{font-size:13px}.flight-map{min-height:320px;aspect-ratio:auto}}
</style>
