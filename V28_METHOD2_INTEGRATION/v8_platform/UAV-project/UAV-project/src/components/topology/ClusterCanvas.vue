<script setup lang="ts">
import {ref,onMounted,onBeforeUnmount} from 'vue'
import type {DemoConfig,Sample} from '@/types/waypoint'
import {uav} from '@/types/waypoint'
import {droneVariant,roleText} from '@/utils/waypointPresentation'
import {motionText} from '@/utils/waypointScene'
import DroneGlyph from './DroneGlyph.vue'
const props=defineProps<{config:DemoConfig;sample:Sample|null}>()
const emit=defineEmits<{local:[]}>()
const element=ref<SVGSVGElement|null>(null),scale=ref(1)
let observer:ResizeObserver|undefined
onMounted(()=>{observer=new ResizeObserver(()=>{const r=element.value?.getBoundingClientRect();if(r)scale.value=Math.min(r.width/760,r.height/500)});if(element.value)observer.observe(element.value)})
onBeforeUnmount(()=>observer?.disconnect())
const point=(id:number)=>[80+((id-1)%5)*150,100+Math.floor((id-1)/5)*150]
const variant=(id:number)=>droneVariant(id,props.config)
const selected=(id:number)=>[props.config.sender,props.config.attacker,props.config.receiver].includes(id)
// Keep arrow tips outside node cards, including after nodes are painted.
function link(a:number,b:number,offset:number){const p=point(a),q=point(b),edge=offset<0?-43:83;return `M${p[0]},${p[1]!+edge} Q${(p[0]!+q[0]!)/2},${Math.min(p[1]!,q[1]!)+offset} ${q[0]},${q[1]!+edge}`}
</script>
<template>
 <svg ref="element" class="cluster-map" viewBox="0 0 760 500" role="img" aria-label="15机集群关系示意，位置非实测" data-testid="cluster-canvas">
  <defs><marker id="cluster-arrow" markerWidth="7" markerHeight="7" refX="6" refY="3" orient="auto"><path d="M0 0L6 3L0 6" fill="context-stroke"/></marker></defs>
  <rect width="760" height="500" fill="#f8fafc"/>
  <path :d="link(config.sender,config.receiver,-100)" class="legal" marker-end="url(#cluster-arrow)" data-testid="cluster-legal-link"/>
  <path v-if="config.family!=='EAVESDROPPING'" :d="link(config.attacker,config.receiver,120)" class="attack" marker-end="url(#cluster-arrow)" data-testid="cluster-attack-link"/>
  <path v-if="['EAVESDROPPING','FDI','REPLAY'].includes(config.family)" :d="`M${point(config.attacker)[0]},${point(config.attacker)[1]!-43} L${(point(config.sender)[0]!+point(config.receiver)[0]!)/2},${Math.min(point(config.sender)[1]!,point(config.receiver)[1]!)-71.5}`" class="capture" data-testid="cluster-capture-link"/>
  <g v-for="id in 15" :key="id" :transform="`translate(${point(id).join(' ')})`" :data-fleet-node="id" :class="['cluster-node',variant(id)]" :role="selected(id)?'button':'img'" :tabindex="selected(id)?0:undefined" :aria-label="`${uav(id)}，${roleText[variant(id)]}${selected(id)?'，返回攻防视图':''}`" @click="selected(id)&&emit('local')" @keydown.enter="selected(id)&&emit('local')" @keydown.space.prevent="selected(id)&&emit('local')">
   <rect x="-64" y="-35" width="128" height="110" rx="10" :fill="selected(id)?'#edf4fc':'#fff'" :stroke="selected(id)?'currentColor':'#dce4ed'"/>
   <DroneGlyph :x="-16/scale" :y="-16/scale" :size="32/scale" :variant="variant(id)" :label="`${uav(id)}，${roleText[variant(id)]}`"/>
   <text text-anchor="middle" :y="32/scale" :font-size="14/scale" font-weight="700">{{uav(id)}}</text>
   <text text-anchor="middle" :y="49/scale" :font-size="12/scale">{{roleText[variant(id)]}}</text>
   <title>{{selected(id)?motionText(sample?.nodes[String(id)]):'未记录飞行轨迹'}}；集群关系示意，位置非实测</title>
  </g>
 </svg>
 <div class="cluster-legend"><span>集群示意，位置非实测</span><span class="legal">实线：合法通信</span><span v-if="config.family!=='EAVESDROPPING'" class="attack">虚线：{{config.family==='DOS'?'洪泛':'攻击报文'}}</span><span v-if="['EAVESDROPPING','FDI','REPLAY'].includes(config.family)" class="capture">点线：{{config.family==='EAVESDROPPING'?'被动监听':'捕获'}}</span></div>
</template>
<style scoped>
.cluster-map{display:block;width:100%;height:clamp(380px,calc(100vh - 500px),520px);border:1px solid #dce4ed;border-radius:8px}.cluster-map>path{fill:none;stroke-width:2}.legal{stroke:#16835d;color:#16835d}.attack{stroke:#b73542;color:#b73542;stroke-dasharray:7 5}.capture{stroke:#8153b4;color:#8153b4;stroke-dasharray:2 5}.cluster-node{color:#66798d;fill:currentColor}.cluster-node.sender{color:#16835d}.cluster-node.attacker{color:#b73542}.cluster-node.listener{color:#8153b4}.cluster-node.receiver{color:#246fc4}.cluster-node[role=button]{cursor:pointer}.cluster-node:focus-visible>rect{stroke-width:3}.cluster-legend{display:flex;gap:12px;flex-wrap:wrap;font-size:13px;margin-top:10px}
</style>
