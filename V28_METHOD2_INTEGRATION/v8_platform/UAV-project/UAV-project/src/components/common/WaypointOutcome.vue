<script setup lang="ts">
import {computed} from 'vue'
import type {DemoRecord,RunEvidence,Sample,DemoConfig} from '@/types/waypoint'
import {uav} from '@/types/waypoint'
import {recordTime,currentSample,businessSummary,motionText,statusText} from '@/utils/waypointScene'
const props=defineProps<{record:DemoRecord|null;evidence?:RunEvidence|null;samples:Sample[];progress:number;config:DemoConfig}>()
const at=computed(()=>recordTime(props.record,props.progress)),sample=computed(()=>currentSample(props.record,props.samples,props.progress,props.evidence))
const result=computed(()=>businessSummary(props.record,props.evidence,sample.value,at.value,props.config))
</script>
<template><section class="wp-outcome" :class="result.tone" data-testid="business-summary" :data-decision="result.decision" :data-sim-time="at">
 <div><h2 data-testid="current-action">{{result.title}}</h2><p>{{result.detail}}</p></div>
 <div class="outcome-facts"><strong>{{statusText[result.decision]||'未记录'}}</strong><span>本条报文 · 当前时刻</span><span v-if="record&&config.family==='EAVESDROPPING'">{{uav(config.attacker)}} · {{motionText(sample?.nodes[String(config.attacker)])}}</span></div>
</section></template>
<style scoped>
.wp-outcome{display:flex;gap:20px;justify-content:space-between;align-items:center;border:1px solid #cbdced;border-left:5px solid #246fc4;background:#f3f7fc;padding:12px 16px;border-radius:8px;min-height:78px}.wp-outcome h2{font-size:19px;margin:2px 0 5px}.wp-outcome p{font-size:14px;max-width:850px}.outcome-caption{font-size:12px;color:#52657a}.outcome-facts{display:grid;gap:4px;min-width:150px;font-size:12px;text-align:right}.outcome-facts strong{font-size:16px}.danger{background:#fff5f5;border-color:#edc5ca;border-left-color:#b73542}.success{background:#f0f8f4;border-color:#c4e1d3;border-left-color:#16835d}.listener{background:#f6f2fb;border-color:#ded0ee;border-left-color:#8153b4}.hold{background:#fff8ec;border-color:#ead7b4;border-left-color:#956018}@media(max-width:700px){.wp-outcome{align-items:flex-start;flex-direction:column;gap:10px}.outcome-facts{text-align:left}.wp-outcome h2{font-size:18px}}
</style>
