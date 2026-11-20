import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import {chromium} from 'playwright-core'
const output=path.resolve(import.meta.dirname,'../../../../verification_v22_1/browser')
const browser=await chromium.launch({executablePath:process.env.CHROME_PATH||'C:/Program Files/Google/Chrome/Application/chrome.exe',headless:true})
const page=await browser.newPage({viewport:{width:1600,height:900}})
const errors=[],results=[]
page.on('pageerror',e=>errors.push(e.message))
async function action(name){const response=page.waitForResponse(r=>r.url().endsWith('/step')&&r.request().method()==='POST');await page.getByRole('button',{name,exact:true}).click();const r=await response;assert(r.ok());return r.json()}
const shot=async name=>page.screenshot({path:path.join(output,name+'.png'),fullPage:true})
try{
  for(const route of ['spoofing','fdi','dos','eavesdropping','replay']){
    await page.goto(`http://127.0.0.1:4188/${route}`,{waitUntil:'networkidle'})
    const rows=[]
    let data=await action('启动新航点场景')
    await page.waitForTimeout(300)
    await page.getByRole('button',{name:'暂停',exact:true}).click()
    rows.push(data.record)
    for(let i=1;i<20;i++){
      data=await action(route==='eavesdropping'&&i===10?'停止UAV02跟随':'推进下一条')
      if(route==='eavesdropping'&&i===10){
        assert(data.events.some(e=>e.event_type==='OPERATOR_STOP_FOLLOW'&&e.operator_id==='operator:ui'))
        assert.equal(data.record.after.nodes['2'].current_task_status,'HOLDING')
        assert.equal(data.record.new_active_waypoint,'C')
      }
      await page.waitForFunction(n=>document.querySelector('.phase')?.textContent?.includes(`${n}/20`),i+1)
      await page.waitForFunction(w=>document.querySelector('[data-testid=waypoint-map]')?.getAttribute('data-active-waypoint')===w,data.record.new_active_waypoint)
      assert.equal(await page.locator('[data-active=true]').count(),1)
      assert((await page.locator('[data-testid=receive-status]').innerText()).includes(data.record.receive_status))
      rows.push(data.record)
      if([3,4,5,10,11,16,19].includes(i))await shot(`online-${route}-${String(i+1).padStart(2,'0')}`)
    }
    assert.equal(data.record.task_status,'COMPLETED')
    assert.equal(new Set(rows.map(r=>r.phase)).size,4)
    results.push({route,records:rows.map(r=>({index:r.family_index,phase:r.phase,actual:r.actual_sender_id,claimed:r.claimed_sender_id,target:r.new_active_waypoint,status:r.receive_status,hmac:r.hmac_status,freshness:r.freshness_status}))})
    console.log('Online complete:',route)
  }
  await page.goto('http://127.0.0.1:4188/spoofing',{waitUntil:'networkidle'})
  const selectors=page.locator('.online-controls select')
  await selectors.nth(0).selectOption('4');await selectors.nth(1).selectOption('7');await selectors.nth(2).selectOption('15')
  await action('启动新航点场景');await page.waitForTimeout(100);await page.getByRole('button',{name:'暂停',exact:true}).click()
  let changed
  for(let i=0;i<4;i++)changed=await action('推进下一条')
  assert.equal(changed.record.actual_sender_id,7);assert.equal(changed.record.claimed_sender_id,4);assert.equal(changed.record.receiver_id,15)
  await shot('online-role-selection-04-07-15')
  // Explicitly preserved historical routes still mount, bootstrap and launch.
  for(const route of ['spoofing','fdi','dos','eavesdropping','replay']){
    await page.goto(`http://127.0.0.1:4188/${route}?mode=legacy`,{waitUntil:'networkidle'})
    assert((await page.locator('body').innerText()).includes('V21历史模式'))
    assert.equal(await page.locator('.online-waypoint').count(),0)
    await shot('legacy-'+route)
  }
  assert.deepEqual(errors,[])
  fs.writeFileSync(path.join(output,'online-results.json'),JSON.stringify({result:'PASS',results,roleSelection:'04/07/15 PASS',legacyPages:'5 mounted with live backend',errors},null,2))
}catch(e){await shot('online-failure');fs.writeFileSync(path.join(output,'online-failure.json'),JSON.stringify({error:String(e),errors,results},null,2));throw e}
finally{await browser.close()}
