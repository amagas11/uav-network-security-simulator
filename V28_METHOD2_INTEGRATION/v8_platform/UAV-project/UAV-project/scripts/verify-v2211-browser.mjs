import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import {chromium} from 'playwright-core'
import {headingDegrees} from '../src/utils/waypointPresentation.ts'
const output=path.resolve(import.meta.dirname,'../../../../verification_v22_1_1/browser')
fs.mkdirSync(output,{recursive:true})
const browser=await chromium.launch({executablePath:process.env.CHROME_PATH||'C:/Program Files/Google/Chrome/Application/chrome.exe',headless:true})
const page=await browser.newPage(),errors=[],apiRequests=[],checks=[]
page.on('pageerror',e=>errors.push(e.message))
page.on('request',r=>{if(new URL(r.url()).pathname.startsWith('/api/'))apiRequests.push(r.url())})
const shot=async name=>page.screenshot({path:path.join(output,name+'.png'),fullPage:true})
const state=()=>page.evaluate(()=>{const s=document.querySelector('#app').__vue_app__.config.globalProperties.$pinia._s.get('offlinePlayback');return {index:s.index,record:s.current,run:s.evidence,progress:s.progress,playing:s.playing}})
const seek=async n=>{await page.locator(`.wp-packet[data-index="${n-1}"]`).click();await page.waitForFunction(i=>document.querySelector('.wp-packet.current')?.getAttribute('data-index')===String(i),n-1)}
async function verifyGlyphs(){
  // ResizeObserver applies the screen-space size on the next rendering frame.
  await page.waitForFunction(()=>[...document.querySelectorAll('[data-node] .drone-glyph')].every(g=>Math.abs(g.getBoundingClientRect().width-44)<1))
  assert.equal(await page.locator('[data-testid=fleet] .drone-glyph').count(),15)
  const colors={sender:'rgb(22, 131, 93)',attacker:'rgb(199, 69, 53)',listener:'rgb(129, 83, 180)',receiver:'rgb(36, 111, 196)',neutral:'rgb(101, 117, 138)'}
  for(const item of await page.locator('.drone-glyph').evaluateAll(gs=>gs.map(g=>({variant:g.dataset.variant,color:getComputedStyle(g).color}))))assert.equal(item.color,colors[item.variant])
  const glyphs=page.locator('[data-node] .drone-glyph')
  assert.equal(await glyphs.count(),3)
  for(let i=0;i<3;i++){
    const g=glyphs.nth(i)
    assert.equal(await g.locator('.rotor-ring').count(),4)
    assert.equal(await g.locator('.rotor-arm').count(),4)
    assert.equal(await g.locator('.fuselage').count(),1)
    assert.equal(await g.locator('.nose').count(),1)
    assert((await g.getAttribute('aria-label')).includes('UAV'))
    // Playwright includes the rotor stroke; the SVG geometric box above is 44px.
    const box=await g.boundingBox();assert(box.width>=40&&box.width<=46)
  }
  // Callout roots do not overlap each other; their real anchor positions remain intact.
  const boxes=await glyphs.evaluateAll(gs=>gs.map(g=>{const r=g.getBoundingClientRect();return {x:r.x,y:r.y,w:r.width,h:r.height}}))
  for(let i=0;i<3;i++)for(let j=i+1;j<3;j++){const a=boxes[i],b=boxes[j];assert(a.x+a.w<=b.x||b.x+b.w<=a.x||a.y+a.h<=b.y||b.y+b.h<=a.y,'Overlapping drone glyphs')}
  assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth))
}
try{
  await page.goto('http://127.0.0.1:4188/',{waitUntil:'networkidle'});await page.waitForSelector('.wp-packet')
  for(const [width,height] of [[1366,900],[1600,900],[1920,1080]]){
    await page.setViewportSize({width,height})
    for(const n of [1,5,11,20,21,25,31,40,41,45,51,60,61,65,70,71,72,76,80,81,85,91,100]){
      await seek(n);await verifyGlyphs()
      const {record,run}=await state()
      assert((await page.locator('[data-waypoint=B] .wp-label').textContent()).includes('合法航点'))
      assert(!(await page.locator('[data-waypoint=B] .wp-label').textContent()).includes('当前合法'))
      assert.equal(await page.locator('[data-active=true]').count(),1)
      assert.equal(await page.locator('[data-testid=waypoint-map]').getAttribute('data-active-waypoint'),record.new_active_waypoint)
      assert.equal(await page.locator('[data-fleet-node="2"] small').innerText(),record.family==='EAVESDROPPING'?'监听':'攻击')
      assert.equal(await page.locator('[data-fleet-node="1"] small').innerText(),'合法发送')
      assert.equal(await page.locator('[data-fleet-node="3"] small').innerText(),'接收执行')
      const all=Object.values(run.trajectories).flat().filter(s=>s.sim_time<=record.after.sim_time)
      for(const id of ['1','2','3']){
        const node=page.locator(`[data-node="${id}"]`)
        assert.deepEqual((await node.getAttribute('data-position')).split(',').map(Number),record.after.nodes[id].position)
        const angle=headingDegrees(record.after.nodes[id].direction,id,all,record.after.sim_time)
        assert(Math.abs(Number(await node.locator('.drone-glyph').getAttribute('data-heading'))-angle)<1e-8)
      }
      if(n===71){
        const text=await page.locator('[data-testid=event-timeline]').innerText()
        for(const label of ['UAV02进入悬停','UAV03成功解密航点C','UAV03开始执行航点C'])assert(text.includes(label))
        assert.equal(await page.locator('[data-node="2"] .drone-glyph').getAttribute('data-variant'),'listener')
      }
      if(n===65)await shot(`v2211-drone-icon-overview-${width}`)
      if(width===1600&&[1,25,45,85].includes(n))await shot(`v2211-${record.family.toLowerCase()}-icons`)
      checks.push({width,record:n,result:'PASS'})
    }
  }
  await page.setViewportSize({width:1600,height:900})
  await seek(65);await shot('v2211-eaves-default-roles');await shot('v2211-global-15-uav-icons')
  await seek(72);await shot('v2211-waypoint-B-label')
  const heldHeading=await page.locator('[data-node="2"] .drone-glyph').getAttribute('data-heading')
  const heldPosition=await page.locator('[data-node="2"]').getAttribute('data-position')
  assert.notEqual(Number(heldHeading),0)
  await seek(70)
  assert.equal(await page.locator('[data-node="2"] .drone-glyph').getAttribute('data-heading'),heldHeading)
  await page.getByRole('button',{name:'继续',exact:true}).click();await page.waitForTimeout(300)
  const receiver=await page.locator('[data-node="3"]').getAttribute('data-position')
  await page.waitForTimeout(600)
  assert.equal(await page.locator('[data-node="2"] .drone-glyph').getAttribute('data-heading'),heldHeading)
  assert.equal(await page.locator('[data-node="2"]').getAttribute('data-position'),heldPosition)
  assert.notEqual(await page.locator('[data-node="3"]').getAttribute('data-position'),receiver)
  await page.getByRole('button',{name:'暂停',exact:true}).click()
  const paused=await state();await page.waitForTimeout(400);assert.deepEqual(await state(),paused)
  for(let n=71;n<=80;n++){await seek(n);assert.equal(await page.locator('[data-node="2"] .drone-glyph').getAttribute('data-heading'),heldHeading)}
  // Every main record can be selected without running any simulation.
  for(let n=1;n<=100;n++){await seek(n);assert.equal((await state()).record.global_index,n)}
  await page.getByRole('button',{name:'收起15机全局',exact:true}).click();assert.equal(await page.locator('[data-testid=fleet]').count(),0)
  await page.getByRole('button',{name:'展开15机全局',exact:true}).click();assert.equal(await page.locator('[data-testid=fleet] .drone-glyph').count(),15)
  await page.reload({waitUntil:'networkidle'});await page.waitForSelector('.wp-packet');await seek(72)
  assert.equal(await page.locator('[data-node="2"] .drone-glyph').getAttribute('data-heading'),heldHeading)
  await page.getByRole('button',{name:'继续',exact:true}).click();await page.locator('nav a[href="/spoofing"]').click();await page.waitForSelector('.online-waypoint')
  assert.equal((await state()).playing,false)
  assert.deepEqual(apiRequests,[]);assert.deepEqual(errors,[])
  fs.writeFileSync(path.join(output,'offline-results.json'),JSON.stringify({result:'PASS',checks,backend:'NOT_STARTED',apiRequests,errors,heldHeading,heldPosition,all100Selectable:true,refresh:true,routeCleanup:true},null,2))
}catch(e){await shot('offline-failure');fs.writeFileSync(path.join(output,'offline-failure.json'),JSON.stringify({error:String(e),checks,apiRequests,errors},null,2));throw e}
finally{await browser.close()}
