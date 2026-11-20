<script setup lang="ts">
import {computed} from 'vue'
import type {DemoRecord,RunEvidence} from '@/types/waypoint'
import {rffView,deviceText,distanceText,numberText,identityText,fields} from '@/utils/rffPresentation'
const props=defineProps<{record:DemoRecord;evidence?:RunEvidence|null;progress:number}>()
const view=computed(()=>rffView(props.record,props.evidence,props.progress))
const matchedFloods=computed(()=>view.value.floods.filter(e=>fields(e.identity).rff_identity_result==='MATCH').length)
const templateRole=(id:number)=>[id===view.value.subject?.device?(view.value.confirmed?'识别设备':'最近候选'):'',id===view.value.rows[1]?.device?'次近模板':'',id===view.value.claimed?.device?'声明设备':''].filter(Boolean).join(' / ')
</script>
<template><section class="rff-evidence" data-testid="rff-evidence"><h3>方法二 · 模拟RFF检测</h3>
 <p v-if="!view.current">本条RFF观测尚未发生。</p><template v-else>
 <p v-if="record.family==='DOS'">当前主报文为合法航点指令，其身份判定如下；洪泛证据单独列出。</p>
 <strong data-testid="rff-result">{{identityText(view.identity)}}</strong>
 <dl>
  <dt>报文声明设备</dt><dd data-testid="rff-claimed-device">{{deviceText(view.identity.rff_claimed_link_sender_id)}}</dd>
  <dt>射频识别设备</dt><dd data-testid="rff-identified-device">{{deviceText(view.identity.rff_predicted_device_id)}}</dd>
  <dt><template v-if="view.confirmed&&view.subject">与{{deviceText(view.subject.device)}}模板的距离</template><template v-else>最近候选模板距离<span v-if="view.subject"> · {{deviceText(view.subject.device)}}</span></template></dt><dd data-testid="rff-nearest-distance">{{distanceText(view.distanceAvailable?view.identity.rff_distance:null,view.identity.rff_threshold)}}</dd>
  <dt><template v-if="view.claimed">与{{deviceText(view.claimed.device)}}模板的距离</template><template v-else>声明设备模板距离</template></dt><dd data-testid="rff-claimed-distance">{{distanceText(view.distanceAvailable?view.claimed?.distance:null,view.identity.rff_threshold)}}</dd>
  <dt>观测质量</dt><dd data-testid="rff-quality">{{numberText(view.observation.quality)}}</dd>
  <dt>反制</dt><dd data-testid="rff-action">{{view.action}}</dd>
 </dl>
 <p>{{view.explanation}}</p>
 <p v-if="!view.consistent" role="alert">模板证据与已保存距离不一致，暂不显示匹配比较。</p>
 <p data-testid="rff-counts">本条期间：主报文{{view.mainChecks}}次检测<span v-if="view.otherChecks">，其他业务报文{{view.otherChecks}}次检测</span><span v-if="view.floods.length">，洪泛报文{{view.floods.length}}次检测</span>；共{{view.drops.length}}次报文丢弃执行。</p>
 <p v-if="record.family==='DOS'">总到达 {{view.load.total_arrival_pps??'未记录'}} pps · 洪泛 {{view.load.observed_pps??'未记录'}} pps · 准入后洪泛 {{view.load.effective_flood_pps??'未记录'}} pps。队列占用 {{view.load.queue_ratio??'未记录'}}。</p>
 <p v-if="record.family==='DOS'&&Number(view.load.effective_flood_pps)>=Number(view.load.threshold_pps)">注册硬件声明自身身份，RFF未阻止持续洪泛；业务是否恢复以可信B实际接受为准。</p>
 <details v-if="view.floods.length"><summary>洪泛RFF证据：{{view.floods.length}}次观测，{{matchedFloods}}次身份匹配</summary><pre>{{JSON.stringify(view.floods,null,2)}}</pre></details>
 <details data-testid="rff-template-details"><summary>设备模板与判决依据</summary>
  <p>以下模板注册于{{deviceText(record.receiver_id)}}，按距离从小到大排列。距离由本次八维观测与该接收节点的注册模板复算，用于核对原始判决；距离越小，特征越接近。</p>
  <div class="template-table" v-if="view.distanceAvailable"><table><thead><tr><th>模板设备</th><th>对应身份</th><th>模板距离</th><th>注册样本数</th></tr></thead><tbody><tr v-for="t in view.rows" :key="t.device"><td>{{deviceText(t.device)}}</td><td>{{templateRole(t.device)||'其他注册设备'}}</td><td>{{numberText(t.distance)}}</td><td>{{t.samples}}</td></tr></tbody></table></div>
  <p v-else>本次无可核对的模板距离，不能据此认定身份匹配。</p>
  <p v-if="view.distanceAvailable">最近与次近模板距离差：{{numberText(view.margin)}}；最小区分间隔：{{numberText(evidence?.rff_config?.min_identity_margin)}}。识别评分：{{numberText(view.identity.rff_identity_confidence)}}（算法评分，不代表正确识别概率）。</p>
  <p>特征级模拟；全部15机注册。身份匹配不证明业务内容安全，完全被动窃听不适用。</p>
  <details><summary>八维观测、模板原值与完整判决</summary><pre>{{JSON.stringify({observation:view.observation,identity:view.identity,policy:view.policy,template_version:view.current.template_version,receiver_id:record.receiver_id,templates:evidence?.rff_templates,detector_config:evidence?.rff_config},null,2)}}</pre></details>
 </details>
 </template></section></template>
<style scoped>.rff-evidence{margin:12px 0;padding:12px;background:#f1f5fb;border-radius:6px;font-size:13px}.rff-evidence h3{font-size:15px;margin:0 0 8px}.rff-evidence dl{display:grid;grid-template-columns:minmax(120px,.9fr) minmax(0,1.1fr);gap:8px}.rff-evidence dt span{display:block}.rff-evidence dd{margin:0;overflow-wrap:anywhere}.rff-evidence pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px}.template-table{overflow-x:auto}.template-table table{width:100%;border-collapse:collapse;font-size:12px}.template-table th,.template-table td{padding:6px 3px;text-align:left;border-bottom:1px solid #dbe3ed}</style>
