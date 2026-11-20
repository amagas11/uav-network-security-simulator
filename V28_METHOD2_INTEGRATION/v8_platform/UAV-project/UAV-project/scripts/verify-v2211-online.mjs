import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import {chromium} from 'playwright-core'
const output=path.resolve(import.meta.dirname,'../../../../verification_v22_1_1/browser')
const browser=await chromium.launch({executablePath:process.env.CHROME_PATH||'C:/Program Files/Google/Chrome/Application/chrome.exe',headless:true})
const page=await browser.newPage(),errors=[],checks=[]
page.on('pageerror',e=>errors.push(e.message))
const shot=async name=>page.screenshot({path:path.join(output,name+'.png'),fullPage:true})
async function action(name){
  const pending=page.waitForResponse(r=>r.url().endsWith('/step')&&r.request().method()==='POST')
  const evidence=page.waitForResponse(r=>/\/api\/waypoint\/runs\/[^/]+$/.test(r.url())&&r.request().method()==='GET')
  await page.getByRole('button',{name,exact:true}).click()
  const r=await pending;assert(r.ok());const data=await r.json()
  const full=await evidence;assert(full.ok());await full.finished()
  await page.waitForFunction(()=>Array.from(document.querySelectorAll('button')).some(b=>b.textContent==='启动新航点场景'&&!b.disabled))
  return data
}
const pad=n=>`UAV${String(n).padStart(2,'0')}`
try{
  for(const [width,height] of [[1366,900],[1600,900],[1920,1080]]){
    await page.setViewportSize({width,height})
    for(const roles of [[1,2,3],[4,7,15],[9,12,6]]){
      const [sender,attacker,receiver]=roles
      await page.goto('http://127.0.0.1:4188/eavesdropping',{waitUntil:'networkidle'})
      const selects=page.locator('.online-controls select')
      for(let i=0;i<3;i++)await selects.nth(i).selectOption(String(roles[i]))
      let data=await action('启动新航点场景');await page.getByRole('button',{name:'暂停',exact:true}).click()
      assert.equal(await page.locator(`[data-fleet-node="${attacker}"] small`).innerText(),'监听')
      assert.equal(await page.locator(`[data-fleet-node="${receiver}"] small`).innerText(),'接收执行')
      assert.equal(await page.locator('[data-testid=attack-link]').count(),0)
      assert.equal(await page.locator('[data-testid=capture-link]').count(),1)
      for(let i=1;i<10;i++)data=await action('推进下一条')
      const heading=await page.locator(`[data-node="${attacker}"] .drone-glyph`).getAttribute('data-heading')
      const position=await page.locator(`[data-node="${attacker}"]`).getAttribute('data-position')
      data=await action(`停止${pad(attacker)}跟随`)
      const stop=data.events.find(e=>e.event_type==='OPERATOR_STOP_FOLLOW')
      assert.equal(stop.target_uav_id,attacker)
      const required=['ENCRYPTION_ENABLED','OPERATOR_STOP_FOLLOW','ATTACKER_ENTER_HOLDING','ENCRYPTED_C_SENT','RECEIVER_DECRYPT_C','RECEIVER_EXECUTE_C']
      const kinds=data.events.map(e=>e.event_type)
      assert.deepEqual(required.map(k=>kinds.indexOf(k)),required.map(k=>kinds.indexOf(k)).sort((a,b)=>a-b))
      for(const e of data.events){
        assert(!e.event_type.includes('UAV02')&&!e.event_type.includes('UAV03'))
        if(e.event_type==='ATTACKER_ENTER_HOLDING')assert.equal(e.node_id,attacker)
        if(e.event_type==='RECEIVER_DECRYPT_C'||e.event_type==='RECEIVER_EXECUTE_C'){assert.equal(e.node_id,receiver);assert.equal(e.waypoint_id,'C')}
      }
      const timeline=await page.locator('[data-testid=event-timeline]').innerText()
      assert(timeline.includes(`${pad(attacker)}进入悬停`))
      assert(timeline.includes(`${pad(receiver)}成功解密航点C`))
      assert(timeline.includes(`${pad(receiver)}开始执行航点C`))
      assert.equal(await page.locator(`[data-node="${attacker}"] .drone-glyph`).getAttribute('aria-label'),`${pad(attacker)}，被动监听方，当前悬停`)
      assert.equal(await page.locator(`[data-node="${attacker}"] .drone-glyph`).getAttribute('data-heading'),heading)
      assert.equal(await page.locator(`[data-node="${attacker}"]`).getAttribute('data-position'),position)
      assert.equal(await page.locator('[data-testid=fleet] .drone-glyph').count(),15)
      const colors={sender:'rgb(22, 131, 93)',listener:'rgb(129, 83, 180)',receiver:'rgb(36, 111, 196)',neutral:'rgb(101, 117, 138)'}
      for(const item of await page.locator('.drone-glyph').evaluateAll(gs=>gs.map(g=>({variant:g.dataset.variant,color:getComputedStyle(g).color}))))assert.equal(item.color,colors[item.variant])
      assert.equal(await page.locator('[data-node] .rotor-ring').count(),12)
      assert.equal(await page.locator('[data-node] .rotor-arm').count(),12)
      assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth))
      await shot(`v2211-online-${roles.join('-')}-${width}`)
      if(width===1600&&attacker===7){
        await shot('v2211-eaves-UAV04-UAV07-UAV15')
        await shot('v2211-eaves-UAV07-holding')
        await shot('v2211-eaves-UAV15-executing-C')
      }
      for(let i=11;i<20;i++){
        data=await action('推进下一条')
        assert.equal(await page.locator(`[data-node="${attacker}"] .drone-glyph`).getAttribute('data-heading'),heading)
        assert.equal(await page.locator(`[data-node="${attacker}"]`).getAttribute('data-position'),position)
      }
      assert.equal(data.record.task_status,'COMPLETED')
      checks.push({width,roles,records:20,heldHeading:heading,heldPosition:position,result:'PASS'})
    }
  }
  for(const route of ['spoofing','fdi','dos','replay']){
    await page.goto(`http://127.0.0.1:4188/${route}`,{waitUntil:'networkidle'})
    await action('启动新航点场景');await page.getByRole('button',{name:'暂停',exact:true}).click()
    assert.equal(await page.locator('[data-fleet-node="2"] small').innerText(),'攻击')
    assert.equal(await page.locator('[data-node="2"] .drone-glyph').getAttribute('data-variant'),'attacker')
    assert((await page.locator('[data-waypoint=B] .wp-label').textContent()).includes('合法航点'))
    await shot(`v2211-online-${route}`)
  }
  assert.deepEqual(errors,[])
  fs.writeFileSync(path.join(output,'online-results.json'),JSON.stringify({result:'PASS',checks,otherFourPages:true,errors},null,2))
}catch(e){await shot('online-failure');fs.writeFileSync(path.join(output,'online-failure.json'),JSON.stringify({error:String(e),checks,errors},null,2));throw e}
finally{await browser.close()}
