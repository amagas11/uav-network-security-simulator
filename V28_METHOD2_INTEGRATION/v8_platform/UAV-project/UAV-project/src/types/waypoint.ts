export interface TaskState {
  node_id: number; position: number[]; current_waypoint: string | null; current_task_id: string | null
  current_task_status: string; active_attack_takeover: boolean; direction: number[]
  current_task_source?: number | null; motion_state?: string
  task_history: Array<{ task_id: string; waypoint_id: string; status: string }>
}
export interface Snapshot { sim_time: number; nodes: Record<string, TaskState>; counts: Record<string, number>; attacker_known_waypoints: Record<string, number[]> }
export interface Sample { sim_time: number; nodes: Record<string, {position: number[]; waypoint: string | null; status: string; direction: number[]; motion_state?:string}> }
export interface DemoRecord {
  detector_id?:string; rff?:Record<string,unknown>
  demo_record_id: string; global_index: number; family_index: number; family: string; phase: string; source_run_id: string
  sim_time: number; event_ids: string[]; message_id: string; emission_id: string; frame_id: string
  actual_sender_id: number; claimed_sender_id: number; receiver_id: number; packet_type: string; waypoint_id: string | null
  payload_snapshot: Record<string, unknown>; original_packet_ref: string | null; capture_ref: string | null; modified_fields: Record<string, unknown>
  sequence_no: number; hmac_status: string; freshness_status: string; encryption_status: string; crc_status: string
  receive_status: string; security_verdict: string; business_action: string; previous_active_waypoint: string | null
  new_active_waypoint: string | null; task_status: string; trajectory_ref: string; before: Snapshot; after: Snapshot
  capture_status?: string | null; plaintext_status?: string | null; decrypt_status?: string | null; operator_stop_event_id?:string|null
  dos_observation: {configured_pps: number; observed_pps: number; threshold_pps: number; threshold_reached: boolean} | null
  evidence_refs: string[]; wire_sha256: string
}
export interface DemoConfig { sender: number; attacker: number; receiver: number; waypoints: Record<string, number[]>; initial_positions?:Record<string,number[]>; family: string }
export interface RunEvidence { detector_id?:string; rff_config?:Record<string,unknown>; rff_templates?:unknown[]; template_version?:string; run_id:string; records:DemoRecord[]; emissions:Record<string,Record<string,unknown>>; config: DemoConfig; trajectories: Record<string, Sample[]>; events: Array<Record<string, unknown>>; frames: Record<string, unknown>; captures: Record<string, unknown> }
export const familyNames: Record<string,string> = {SPOOFING:'报文伪装',FDI:'FDI攻击',DOS:'DoS攻击',EAVESDROPPING:'窃听攻击',REPLAY:'重放攻击'}
export const phaseNames: Record<string,string> = {NORMAL:'① 正常通信',ATTACK:'② 攻击开启 · 防护关闭',PROTECTED:'③ 攻击持续 · 防护开启',RECOVERY:'④ 停止攻击 · 恢复'}
export const uav = (id: number) => `UAV${String(id).padStart(2,'0')}`
