import {test} from 'node:test'
import assert from 'node:assert/strict'
import {headingDegrees,droneVariant,roleText,eavesEventText,droneLabel} from '../src/utils/waypointPresentation.ts'

test('east north west south use SVG positive-X nose and inverted Y',()=>{
  for(const [d,angle] of [[[1,0,0],0],[[0,1,0],-90],[[-1,0,0],-180],[[0,-1,0],90]])assert.equal(headingDegrees(d,'2',[],0),angle)
})
test('HOLD keeps last valid heading; future and other-node samples cannot leak in',()=>{
  const history=[{sim_time:1,nodes:{'2':{direction:[1,1,0]}}},{sim_time:2,nodes:{'2':{direction:[0,0,0]}}},{sim_time:4,nodes:{'2':{direction:[-1,0,0]}}}]
  assert.equal(headingDegrees([0,0,0],'2',history,3),-45)
  assert.equal(headingDegrees([0,0,0],'7',history,3),0)
  assert.equal(headingDegrees([0,0,0],'2',history,1),-45)
  assert.equal(headingDegrees([0,0,0],'2',history,3),-45)
})
test('never-moved neutral node has a display-only default heading',()=>assert.equal(headingDegrees(undefined,'1',[],0),0))
test('all role combinations distinguish passive listener from active attacker',()=>{
  for(const [sender,attacker,receiver] of [[1,2,3],[4,7,15],[9,12,6]])for(const family of ['SPOOFING','FDI','DOS','EAVESDROPPING','REPLAY']){
    const c={sender,attacker,receiver,family}
    assert.equal(roleText[droneVariant(sender,c)],'合法发送')
    assert.equal(roleText[droneVariant(receiver,c)],'接收执行')
    assert.equal(roleText[droneVariant(attacker,c)],family==='EAVESDROPPING'?'监听':'攻击')
  }
})
test('event descriptions use dynamic nodes and waypoint fields',()=>{
  for(const [attacker,receiver] of [[2,3],[7,15],[12,6]]){
    const label=n=>`UAV${String(n).padStart(2,'0')}`
    assert.equal(eavesEventText({event_type:'ATTACKER_ENTER_HOLDING',node_id:attacker}),`${label(attacker)}进入悬停`)
    assert.equal(eavesEventText({event_type:'RECEIVER_DECRYPT_C',node_id:receiver,waypoint_id:'C'}),`${label(receiver)}成功解密航点C`)
    assert.equal(eavesEventText({event_type:'RECEIVER_EXECUTE_C',node_id:receiver,waypoint_id:'C'}),`${label(receiver)}开始执行航点C`)
  }
})
test('operator attribution and accessible role/status descriptions are explicit',()=>{
  assert.match(eavesEventText({event_type:'OPERATOR_STOP_FOLLOW',operator_id:'operator:ui',target_uav_id:7,previous_waypoint:'B'}),/operator:ui停止UAV07/)
  assert.equal(droneLabel(7,'listener','HOLDING',null),'UAV07，被动监听方，当前悬停')
  assert.equal(droneLabel(15,'receiver','EXECUTING','C'),'UAV15，接收执行方，正在执行航点C')
})
