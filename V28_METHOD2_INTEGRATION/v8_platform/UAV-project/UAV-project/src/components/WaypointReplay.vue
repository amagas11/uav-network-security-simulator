<script setup lang="ts">
import WaypointOverview from '@/views/WaypointOverview.vue'
import {ref} from 'vue'
defineProps<{family?:string}>()
const method=ref('method1')
</script>
<template><div class="waypoint-demo"><nav v-if="family!=='EAVESDROPPING'" class="wp-controls" aria-label="检测方法"><button :aria-pressed="method==='method1'" @click="method='method1'">方法一</button><button :aria-pressed="method==='method2'" @click="method='method2'">方法二 · RFF</button></nav><KeepAlive><WaypointOverview :key="(family??'overview')+method" :family="family" :method="method"/></KeepAlive></div></template>
