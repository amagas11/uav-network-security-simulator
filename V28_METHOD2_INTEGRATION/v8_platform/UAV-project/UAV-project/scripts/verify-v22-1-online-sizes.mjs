import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import {chromium} from 'playwright-core'
const out=path.resolve(import.meta.dirname,'../../../../verification_v22_1/browser')
const browser=await chromium.launch({executablePath:process.env.CHROME_PATH||'C:/Program Files/Google/Chrome/Application/chrome.exe',headless:true})
const page=await browser.newPage(),checks=[],errors=[]
page.on('pageerror',e=>errors.push(e.message))
async function action(name){const response=page.waitForResponse(r=>r.url().endsWith('/step')&&r.request().method()==='POST');await page.getByRole('button',{name,exact:true}).click();const r=await response;assert(r.ok());return r.json()}
try{
  for(const [width,height] of [[1366,900],[1600,900],[1920,1080]]){
    await page.setViewportSize({width,height})
    await page.goto('http://127.0.0.1:4188/eavesdropping',{waitUntil:'networkidle'})
    await action('启动新航点场景');await page.getByRole('button',{name:'暂停',exact:true}).click()
    for(let i=1;i<10;i++)await action('推进下一条')
    await page.screenshot({path:path.join(out,`online-eaves-following-${width}.png`),fullPage:true})
    const r=await action('停止UAV02跟随')
    const stop=r.events.find(e=>e.event_type==='OPERATOR_STOP_FOLLOW')
    assert.equal(stop.operator_id,'operator:ui')
    await page.waitForFunction(()=>document.querySelector('[data-node="2"]')?.getAttribute('data-motion-state')==='HOLDING')
    assert.deepEqual((await page.locator('[data-node="2"]').getAttribute('data-position')).split(',').map(Number),stop.position_at_stop)
    assert.equal(await page.locator('svg [data-node]').count(),3)
    assert((await page.locator('[data-testid=operator-stop]').innerText()).includes('operator:ui'))
    assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth))
    await page.screenshot({path:path.join(out,`online-eaves-operator-hold-${width}.png`),fullPage:true})
    for(let i=11;i<20;i++)await action('推进下一条')
    assert.deepEqual((await page.locator('[data-node="2"]').getAttribute('data-position')).split(',').map(Number),stop.position_at_stop)
    await page.screenshot({path:path.join(out,`online-eaves-completed-${width}.png`),fullPage:true})
    checks.push({width,height,manual_operator:'operator:ui',holding_position:stop.position_at_stop,result:'PASS'})
  }
  assert.deepEqual(errors,[])
  fs.writeFileSync(path.join(out,'online-sizes.json'),JSON.stringify({result:'PASS',checks,errors},null,2))
}finally{await browser.close()}
