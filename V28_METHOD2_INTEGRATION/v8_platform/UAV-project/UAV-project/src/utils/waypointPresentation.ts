import type { DemoConfig, Sample } from '@/types/waypoint'

export type DroneVariant = 'sender' | 'attacker' | 'listener' | 'receiver' | 'neutral'
export function droneVariant(id:number, config:DemoConfig):DroneVariant {
  if(id===config.sender)return 'sender'
  if(id===config.receiver)return 'receiver'
  if(id===config.attacker)return config.family==='EAVESDROPPING'?'listener':'attacker'
  return 'neutral'
}
export const roleText:Record<DroneVariant,string>={sender:'合法发送',attacker:'攻击',listener:'监听',receiver:'接收执行',neutral:'集群'}
export const roleDescription:Record<DroneVariant,string>={sender:'合法发送方',attacker:'主动攻击方',listener:'被动监听方',receiver:'接收执行方',neutral:'集群节点'}
const valid=(d:number[]|undefined)=>!!d&&Number.isFinite(d[0])&&Number.isFinite(d[1])&&Math.hypot(d[0]!,d[1]!)>1e-9
// SVG nose is +X; map Y is inverted. Never infer motion from playback speed.
export function headingDegrees(direction:number[]|undefined, id:string, history:Sample[], at:number):number {
  let d=direction
  if(!valid(d)){
    let latest=-Infinity
    for(const s of history){
      const candidate=s.nodes[id]?.direction
      if(s.sim_time<=at+1e-9&&s.sim_time>=latest&&valid(candidate)){latest=s.sim_time;d=candidate}
    }
  }
  if(!valid(d))return 0 // No movement evidence yet: display-only initial east heading.
  const angle=Math.atan2(-d![1]!,d![0]!)*180/Math.PI
  return Object.is(angle,-0)?0:angle
}
const uav=(id:unknown)=>typeof id==='number'?`UAV${String(id).padStart(2,'0')}`:'未知节点'
export function eavesEventText(event:Record<string,unknown>):string {
  const node=uav(event.node_id??event.target_uav_id)
  const waypoint=String(event.waypoint_id??'C')
  switch(event.event_type){
    case 'ENCRYPTION_ENABLED':return `${uav(event.sender_id)}与${uav(event.receiver_id)}开启AES-GCM保护`
    case 'OPERATOR_STOP_FOLLOW':return `${String(event.operator_id)}停止${uav(event.target_uav_id)}跟随航点${String(event.previous_waypoint??'B')}`
    case 'ATTACKER_ENTER_HOLDING':return `${node}进入悬停`
    case 'ENCRYPTED_C_SENT':return `${uav(event.sender_id)}发送加密航点C`
    case 'RECEIVER_DECRYPT_C':return `${node}成功解密航点${waypoint}`
    case 'RECEIVER_EXECUTE_C':return `${node}开始执行航点${waypoint}`
    case 'FOLLOWING_STARTED':return `${node}根据监听结果开始跟随航点${String(event.waypoint_id)}`
    case 'EAVES_PLAINTEXT_READ':return `${node}从明文通信中读取航点${String(event.waypoint_id)}`
    default:return '业务事件（完整字段见详情）'
  }
}
export function droneLabel(id:number,variant:DroneVariant,status:string,waypoint:string|null):string {
  const activity=status==='DOS_HOLDING'?'DoS中途悬停':status==='HOLDING'?'当前悬停':status==='FOLLOWING'?`正在跟随航点${waypoint??''}`:status==='EXECUTING'?`正在执行航点${waypoint??''}`:status==='COMPLETED'?`已完成航点${waypoint??''}`:'当前待命'
  return `${uav(id)}，${roleDescription[variant]}，${activity}`
}
