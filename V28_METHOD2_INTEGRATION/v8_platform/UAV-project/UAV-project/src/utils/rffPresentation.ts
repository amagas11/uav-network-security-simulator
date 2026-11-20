import type {DemoRecord, RunEvidence} from '../types/waypoint'
import {recordTime, visibleEvents} from './waypointScene'
import {uav} from '../types/waypoint'

type Fields = Record<string, unknown>
export const fields = (value: unknown): Fields => value && typeof value === 'object' ? value as Fields : {}
export const finite = (value: unknown): value is number => typeof value === 'number' && Number.isFinite(value)
export const numberText = (value: unknown) => finite(value) ? value.toFixed(3) : '未记录'
export const deviceText = (value: unknown) => finite(value) && Number.isInteger(value) ? uav(value) : '未识别'
const vector = (value: unknown): value is number[] => Array.isArray(value) && value.length === 8 && value.every(finite)
// Exact denominator floors from the pinned RFF_FEATURE_V1 source. This is an
// evidence comparison, never a replacement for the saved detector verdict.
const floors = [.10, .015, .04, .001, .001, .0015, .025, .05]
export interface TemplateComparison {device: number; receiver: number; distance: number; samples: number; template: Fields}
export function compareTemplates(observation: Fields, templates: unknown[] | undefined, receiver: number): TemplateComparison[] {
  if (observation.feature_schema !== 'RFF_FEATURE_V1' || !vector(observation.feature_vector)) return []
  const values = observation.feature_vector
  const rows: TemplateComparison[] = []
  for (const raw of templates ?? []) {
    const t = fields(raw)
    if (t.receiver_id !== receiver) continue
    if (t.feature_schema !== 'RFF_FEATURE_V1' || !finite(t.device_id) || !Number.isInteger(t.device_id) ||
        !vector(t.feature_mean) || !vector(t.feature_std) || !t.feature_std.every(s => s > 0) || !finite(t.sample_count)) return []
    const means = t.feature_mean, stds = t.feature_std
    const normalized = values.map((v, i) => (v - means[i]!) / Math.max(stds[i]!, floors[i]!))
    const scale = Math.max(...normalized.map(Math.abs))
    const distance = scale ? scale * Math.sqrt(normalized.reduce((sum, v) => sum + (v / scale) ** 2, 0) / 8) : 0
    if (!Number.isFinite(distance)) return []
    rows.push({device: t.device_id, receiver, distance, samples: t.sample_count, template: t})
  }
  return rows.sort((a, b) => a.distance - b.distance || a.device - b.device)
}
export function distanceText(distance: unknown, threshold: unknown) {
  if (!finite(distance)) return '未计算'
  if (!finite(threshold) || threshold <= 0) return `${numberText(distance)}，匹配阈值未记录`
  // Compare original values, never rounded display strings.
  return `${numberText(distance)}，${distance <= threshold ? '符合' : '不符合'}匹配条件（${distance <= threshold ? '≤' : '>'}${numberText(threshold)}）`
}
export function identityText(identity: Fields) {
  const reason = identity.rff_reason
  if (identity.rff_identity_result === 'UNKNOWN') {
    if (reason === 'NO_TEMPLATE_WITHIN_THRESHOLD') return '没有符合匹配条件的设备模板'
    if (reason === 'CLAIMED_LINK_SENDER_UNAVAILABLE') return '报文声明身份未记录'
    if (reason === 'NO_ENROLLED_TEMPLATES') return '接收节点没有注册模板'
    return '未识别设备'
  }
  return ({MATCH: '射频身份与声明一致', MISMATCH: '射频身份与声明不一致', LOW_QUALITY: '样本质量不足',
    UNAVAILABLE: '观测不可用', AMBIGUOUS: '候选身份不明确'} as Record<string, string>)[String(identity.rff_identity_result)] ?? '未记录识别结果'
}
export function rffRejectionText(identity: Fields, policy: Fields) {
  if (identity.rff_identity_result === 'MISMATCH') return 'RFF射频身份不匹配'
  if (identity.rff_reason === 'NO_TEMPLATE_WITHIN_THRESHOLD') return '没有符合匹配条件的设备模板'
  if (policy.reason === 'RFF_STRICT_UNVERIFIED') return `接收压力较高，身份验证未通过（${identityText(identity)}）`
  return identityText(identity)
}
const comparisons = new WeakMap<RunEvidence, Map<string, TemplateComparison[]>>()
export function rffView(record: DemoRecord, run: RunEvidence | null | undefined, progress: number) {
  const events = visibleEvents(run, recordTime(record, progress), record).filter(e => record.event_ids.includes(String(e.event_id)))
  const checks = events.filter(e => e.event_type === 'RFF_CHECKED')
  const current = checks.find(e => e.emission_id === record.emission_id)
  const observation = fields(current?.observation), identity = fields(current?.identity), policy = fields(current?.policy)
  const drops = events.filter(e => e.event_type === 'SHARED_COUNTERMEASURE_EXECUTED' && e.executed === true && e.action === 'DROP_PACKET')
  const called = drops.some(e => e.emission_id === record.emission_id)
  let rows: TemplateComparison[] = []
  if (current && run && typeof current.template_version === 'string' && current.template_version && current.template_version === run.template_version) {
    let cache = comparisons.get(run)
    if (!cache) {cache = new Map(); comparisons.set(run, cache)}
    const key = String(current.event_id)
    if (!cache.has(key)) cache.set(key, compareTemplates(observation, run.rff_templates, record.receiver_id))
    rows = cache.get(key)!
  }
  const nearest = rows[0], claimed = rows.find(t => t.device === identity.rff_claimed_link_sender_id)
  const identified = rows.find(t => t.device === identity.rff_predicted_device_id)
  const confirmed = ['MATCH', 'MISMATCH'].includes(String(identity.rff_identity_result))
  const subject = confirmed ? identified : nearest
  const hasDistance = finite(identity.rff_distance)
  const consistent = !hasDistance || !!nearest && Math.abs(nearest.distance - (identity.rff_distance as number)) < 1e-9
  const distanceAvailable = hasDistance && consistent
  const floods = checks.filter(e => e.packet_type === 'FLOOD')
  const mainChecks = checks.filter(e => e.emission_id === record.emission_id).length
  const otherChecks = checks.length - mainChecks - floods.filter(e => e.emission_id !== record.emission_id).length
  const pending = current?.enforced === true && policy.drop === true && !called
  const action = called ? '已丢弃本报文' : pending ? '已决定丢弃，尚无执行事件' : current?.enforced === true ? '未拦截本报文' : current?.enforced === false ? '仅检测，未拦截' : '未记录'
  const explanation = !current ? '本条RFF观测尚未发生。' : confirmed ?
    `本次信号匹配${deviceText(identity.rff_predicted_device_id)}模板，报文声明来自${deviceText(identity.rff_claimed_link_sender_id)}；${called ? '本报文已拒绝。' : identity.rff_identity_result === 'MISMATCH' ? action+'。' : '身份一致不代表业务内容一定安全。'}` : identityText(identity)
  return {current, observation, identity, policy, rows, nearest, claimed, subject, confirmed, consistent, distanceAvailable,
    called, action, explanation, checks, floods, drops, mainChecks, otherChecks, load: fields(current?.load),
    margin: rows.length > 1 ? rows[1]!.distance - rows[0]!.distance : null}
}
