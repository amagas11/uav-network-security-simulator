import {ref} from 'vue'
import {defineStore} from 'pinia'
import {createWaypointPlayback} from '@/utils/waypointPlayback'
export const useOfflinePlaybackStore=defineStore('offlinePlayback',()=>{
 const seconds = ref(3)
 return createWaypointPlayback(seconds)
})
