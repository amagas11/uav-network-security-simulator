import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import {chromium} from 'playwright-core'
const out=path.resolve(import.meta.dirname,'../../../../verification_v22_1/browser')
fs.mkdirSync(out,{recursive:true})
const browser=await chromium.launch({executablePath:process.env.CHROME_PATH||'C:/Program Files/Google/Chrome/Application/chrome.exe',headless:true})
const page=await browser.newPage()
const errors=[],requests=[],checks=[]
page.on('pageerror',e=>errors.push(e.message))
page.on('request',r=>{if(new URL(r.url()).pathname.startsWith('/api/'))requests.push(r.url())})
const shot=async name=>page.screenshot({path:path.join(out,name+'.png'),fullPage:true})
const seek=async n=>{await page.locator(`.wp-packet[data-index="${n-1}"]`).click();await page.waitForFunction(i=>document.querySelector('.wp-packet.current')?.getAttribute('data-index')===String(i),n-1)}
const position=async id=>(await page.locator(`[data-node="${id}"]`).getAttribute('data-position')).split(',').map(Number)
const evidence=()=>page.evaluate(()=>{const s=document.querySelector('#app').__vue_app__.config.globalProperties.$pinia._s.get('offlinePlayback');return {record:s.current,run:s.evidence}})
try{
  await page.goto('http://127.0.0.1:4188/',{waitUntil:'networkidle'})
  await page.waitForSelector('.wp-packet')
  for(const [width,height] of [[1366,900],[1600,900],[1920,1080]]){
    await page.setViewportSize({width,height})
    for(const [n,name] of [[61,'eaves-before-encryption'],[65,'eaves-following-B'],[71,'eaves-encryption-enabled'],[71,'eaves-operator-stop'],[72,'eaves-UAV02-holding'],[73,'eaves-UAV03-executing-C'],[74,'eaves-UAV02-cannot-read-C'],[80,'eaves-final-state'],[65,'local-map-three-UAVs'],[11,'spoofing-rejected-old-task'],[91,'replay-rejected-old-task']]){
      await seek(n)
      assert.equal(await page.locator('svg [data-node]').count(),3)
      const {record,run}=await evidence()
      assert.deepEqual(await position(1),record.after.nodes['1'].position)
      assert.equal(await page.locator('[data-testid=legal-link]').count(),1)
      assert.equal(await page.locator('[data-testid=attack-link]').count(),record.family==='EAVESDROPPING'?0:1)
      if(record.family==='EAVESDROPPING'){
        assert.equal(await page.locator('[data-testid=capture-link]').count(),1)
        if(n>=71){
          const stop=run.events.find(e=>e.event_type==='OPERATOR_STOP_FOLLOW')
          assert.deepEqual(await position(2),stop.position_at_stop)
          assert.equal(await page.locator('[data-node="2"]').getAttribute('data-motion-state'),'HOLDING')
          assert.equal(await page.locator('[data-testid=hold-marker]').count(),1)
          assert((await page.locator('[data-testid=operator-stop]').innerText()).includes('operator:demo-script'))
          assert.equal(record.new_active_waypoint,'C')
          assert.deepEqual(Object.keys(record.after.attacker_known_waypoints),['B'])
          if(n<77)assert((await page.locator('[data-testid=capture-status]').innerText()).includes('NOT_ATTEMPTED_NO_KEY'))
        }else if(n===65){assert.equal(await page.locator('[data-node="2"]').getAttribute('data-motion-state'),'FOLLOWING');assert.equal(record.after.nodes['2'].current_waypoint,'B')}
      }else{
        assert.equal(await page.locator('[data-testid=old-task-warning]').count(),1)
        assert.equal(await page.locator('[data-active=true]').count(),1)
        assert.equal(await page.locator('[data-testid=primary-verdict]').innerText(),n===11?'HMAC_FAIL':'REPLAY_FAIL')
      }
      assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth))
      await shot(`${name}-${width}`)
      if(width===1600)await shot(name)
      checks.push({width,record:n,name,result:'PASS'})
    }
    await seek(31)
    assert.equal(await page.locator('[data-testid=primary-verdict]').innerText(),'HMAC_FAIL')
    assert.equal(await page.locator('[data-testid=freshness-diagnostic]').innerText(),'SEQUENCE_DUPLICATE')
    assert.equal(await page.locator('[data-testid=old-task-warning]').count(),0) // auxiliary trusted B already delivered
    await shot(`fdi-primary-hmac-${width}`)
    await seek(12);assert.equal(await page.locator('[data-testid=old-task-warning]').count(),0)
    await seek(92);assert.equal(await page.locator('[data-testid=old-task-warning]').count(),0)
  }
  // Real wall-clock playback: frozen attacker, moving receiver, pause freezes both.
  await seek(71)
  await page.getByRole('button',{name:'继续',exact:true}).click()
  await page.waitForTimeout(300)
  const attacker=await position(2),receiver=await position(3)
  await page.waitForTimeout(700)
  assert.deepEqual(await position(2),attacker)
  assert.notDeepEqual(await position(3),receiver)
  await page.getByRole('button',{name:'暂停',exact:true}).click()
  const frozen=await position(3)
  await page.waitForTimeout(400)
  assert.deepEqual(await position(3),frozen)
  await page.getByRole('button',{name:'上一条',exact:true}).click()
  await page.getByRole('button',{name:'下一条',exact:true}).click()
  assert.deepEqual(await position(2),attacker)
  await page.getByRole('button',{name:'收起15机全局',exact:true}).click()
  assert.equal(await page.locator('[data-testid=fleet]').count(),0)
  await page.getByRole('button',{name:'展开15机全局',exact:true}).click()
  assert.equal(await page.locator('[data-testid=fleet]>span').count(),15)
  await page.reload({waitUntil:'networkidle'});await page.waitForSelector('.wp-packet');await seek(72)
  assert.deepEqual(await position(2),attacker)
  assert.deepEqual(errors,[]);assert.deepEqual(requests,[])
  fs.writeFileSync(path.join(out,'v22-1-fixes.json'),JSON.stringify({result:'PASS',backend:'NOT_STARTED',checks,additional:['hold vs moving receiver','pause','back/next','fleet toggle','reload','primary/auxiliary verdict','zero API calls'],errors,requests},null,2))
}catch(e){await shot('v22-1-fixes-failure');fs.writeFileSync(path.join(out,'v22-1-fixes-failure.json'),JSON.stringify({error:String(e),checks,errors},null,2));throw e}
finally{await browser.close()}
