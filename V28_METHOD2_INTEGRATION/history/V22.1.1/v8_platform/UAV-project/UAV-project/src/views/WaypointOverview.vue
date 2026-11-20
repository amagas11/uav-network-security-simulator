<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, watch } from 'vue'
import { onBeforeRouteLeave } from 'vue-router'
import { useOfflinePlaybackStore } from '@/stores/offlinePlayback'
import WaypointMap from '@/components/topology/WaypointMap.vue'
import WaypointDetails from '@/components/common/WaypointDetails.vue'
import {familyNames,phaseNames,uav} from '@/types/waypoint'
const store=useOfflinePlaybackStore()
const config=computed(()=>store.evidence?.config??{sender:1,attacker:2,receiver:3,family:'SPOOFING',waypoints:{A:[-230,-140,60],B:[240,150,60],X:[-230,170,60],C:[210,-150,60]}})
const history=computed(()=>store.records.slice(0,store.index).filter(r=>r.source_run_id===store.current?.source_run_id).flatMap(r=>store.evidence?.trajectories[r.trajectory_ref]??[]))
onMounted(()=>void store.load())
onBeforeUnmount(()=>store.pause())
onBeforeRouteLeave(()=>store.pause())
watch(()=>store.index,async()=>{await nextTick();const row=document.querySelector('.wp-packet.current');row?.scrollIntoView({block:'nearest'})})
</script>
<template>
  <div class="waypoint-overview">
    <div class="wp-header"><div><span>WAYPOINT_DEMO · V22.1.1</span><h1>系统总览 <small>100条真实报文离线回放</small></h1></div><b>{{store.completed?'回放完成':store.playing?'播放中':'已暂停'}} · {{Math.max(0,store.index+1)}}/100</b></div>
    <div class="panel wp-controls"><button @click="store.playing?store.pause():store.play()" data-testid="play">{{store.playing?'暂停':store.index<0?'开始播放':'继续'}}</button><button :disabled="store.index<=0" @click="store.seek(store.index-1)">上一条</button><button :disabled="store.index>=99 || !store.records.length" @click="store.seek(store.index+1)">下一条</button><button @click="store.restart()">重新播放</button><label>每条 <select v-model.number="store.seconds"><option v-for="s in [1.5,2,3,4,5]" :key="s" :value="s">{{s}} 秒</option></select></label><strong>{{familyNames[store.current?.family??'']||'五类攻击'}} · {{phaseNames[store.current?.phase??'']||'等待播放'}}</strong></div>
    <progress :value="Math.max(0,store.index+1)" max="100"/>
    <p v-if="store.error" role="alert">{{store.error}}</p>
    <div class="wp-grid">
      <div><WaypointMap :record="store.current" :config="config" :samples="store.trajectory" :progress="store.progress" :history="history"/>
        <p class="boundary">五个独立Run · 预存轨迹插值 · 播放速度不改变结果。持续攻击接管是业务仲裁演示，不代表真实无线链路截断能力。</p>
        <details v-if="store.current" class="panel counts"><summary>真实计数（当前来源Run累计）</summary><div v-for="(n,k) in store.current.after.counts" :key="k">{{k}} <b>{{n}}</b></div></details>
      </div>
      <div class="wp-right">
        <article class="panel packet-panel"><div class="list-header"><strong>报文序列 001–100</strong><span>未播放条目隐藏判定</span></div><div class="wp-list" data-testid="packet-list"><button v-for="(r,i) in store.records" :key="r.demo_record_id" class="wp-packet" :class="{current:i===store.index,played:i<store.index}" :data-index="i" @click="store.seek(i)"><b>{{String(i+1).padStart(3,'0')}}</b><span>{{familyNames[r.family]}}<small>{{uav(r.actual_sender_id)}} → {{uav(r.receiver_id)}} · 声明 {{uav(r.claimed_sender_id)}}</small></span><span>{{r.packet_type==='MISSION_COMMAND'?'航点任务':r.packet_type}} {{r.waypoint_id}}<small>{{i<=store.index?r.receive_status:'待播放'}}</small></span></button></div></article>
        <WaypointDetails :record="store.current" :evidence="store.evidence"/>
      </div>
    </div>
  </div>
</template>
<style scoped>
.wp-header{display:flex;justify-content:space-between;align-items:center;margin-bottom:15px;gap:10px}.wp-header span{font-size:11px;color:#6887ab;letter-spacing:1px}.wp-header h1{font-size:23px;margin:6px 0}.wp-header small{font-size:14px;font-weight:400;color:#6f829a}.wp-header>b{color:#2565ae;font-size:15px;white-space:nowrap}.wp-controls{display:flex;gap:8px;align-items:center;padding:12px;flex-wrap:wrap}.wp-controls button{padding:7px 11px;border:1px solid #cddbed;background:white;color:#285c98;border-radius:6px;font-size:12px}.wp-controls button:first-child{background:#256bc1;color:white;border-color:#256bc1}.wp-controls label{font-size:12px;color:#718096}.wp-controls select{padding:5px;border:1px solid #d2ddeb;border-radius:5px;background:white}.wp-controls strong{margin-left:auto;font-size:12px;color:#47627e}progress{width:100%;height:4px;margin:9px 0 14px;accent-color:#2c74ca}.wp-grid{display:grid;grid-template-columns:minmax(0,1.25fr) minmax(0,1fr);gap:16px}.wp-right{display:grid;gap:14px;align-content:start}.packet-panel{padding:14px}.list-header{display:flex;justify-content:space-between;font-size:13px;margin-bottom:9px}.list-header span{font-size:11px;color:#8b97a9}.wp-list{height:222px;overflow:auto;overscroll-behavior:contain}.wp-packet{width:100%;border:0;border-bottom:1px solid #edf1f6;background:white;display:grid;grid-template-columns:35px 1.4fr 1fr;text-align:left;align-items:center;padding:10px 7px;gap:7px;color:#7e8a9b;font-size:12px}.wp-packet small{display:block;font-size:10px;margin-top:5px}.wp-packet.played{color:#344a63}.wp-packet.current{background:#eaf3ff;color:#1d5fa9;box-shadow:inset 3px 0 #2873cc}.boundary{font-size:11px;line-height:1.7;color:#7c8798;padding:0 5px}.counts{padding:12px;font-size:12px}.counts div{display:inline-flex;gap:8px;margin:8px}@media(max-width:1100px){.wp-grid{grid-template-columns:1fr}.wp-controls strong{margin-left:0}}@media(min-width:1700px){.wp-list{height:260px}}
</style>
