import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import {chromium} from 'playwright-core'
const output=path.resolve(import.meta.dirname,'../../../../verification_v22_1/browser')
fs.mkdirSync(output,{recursive:true})
const browser=await chromium.launch({executablePath:process.env.CHROME_PATH||'C:/Program Files/Google/Chrome/Application/chrome.exe',headless:true})
const page=await browser.newPage({viewport:{width:1366,height:900}})
const errors=[],requests=[],samples=[],checks=[]
page.on('pageerror',e=>errors.push(e.message))
page.on('request',r=>{if(new URL(r.url()).pathname.startsWith('/api/'))requests.push({url:r.url(),method:r.method()})})
const state=()=>page.evaluate(()=>{const s=document.querySelector('#app').__vue_app__.config.globalProperties.$pinia._s.get('offlinePlayback');return {index:s.index,seconds:s.seconds,progress:s.progress,playing:s.playing,completed:s.completed,family:s.current?.family,active:s.current?.new_active_waypoint}})
const shot=async name=>page.screenshot({path:path.join(output,name+'.png'),fullPage:true})
const keys=new Set([0,3,4,5,10,11,16,19,20,24,25,30,31,36,39,40,44,50,51,56,59,60,64,70,71,76,79,80,81,84,85,90,91,96,99])
try{
  // Backend is deliberately not started during this entire script.
  await page.goto('http://127.0.0.1:4188/',{waitUntil:'networkidle'})
  await page.waitForSelector('.wp-packet')
  assert.equal(await page.locator('.wp-packet').count(),100)
  assert.equal((await state()).seconds,3)
  assert.equal((await state()).index,-1)
  assert.equal(await page.locator('[data-testid=fleet]>span').count(),15)
  assert(!await page.locator('body').innerText().then(t=>t.includes('Runtime 连接异常')))
  assert(!await page.locator('.wp-list').innerText().then(t=>t.includes('ACCEPTED')))
  await shot('initial-1366')
  await page.getByRole('button',{name:'开始播放',exact:true}).click()
  await page.waitForTimeout(1000)
  const moving=await page.locator('[data-node="3"]').getAttribute('data-position')
  await page.waitForTimeout(400)
  assert.notEqual(await page.locator('[data-node="3"]').getAttribute('data-position'),moving)
  await page.getByRole('button',{name:'暂停',exact:true}).click()
  const paused=await state(), frozen=await page.locator('[data-node="3"]').getAttribute('data-position')
  await page.waitForTimeout(500)
  assert.deepEqual(await state(),paused)
  assert.equal(await page.locator('[data-node="3"]').getAttribute('data-position'),frozen)
  await page.getByRole('button',{name:'继续',exact:true}).click()
  await page.waitForFunction(()=>Number(document.querySelector('.wp-packet.current')?.getAttribute('data-index'))>=1)
  await page.getByRole('button',{name:'暂停',exact:true}).click()
  checks.push('default3s, actual movement, pause freezes frame and index, resume')
  await page.locator('.wp-controls select').selectOption('1.5')
  await page.getByRole('button',{name:'重新播放',exact:true}).click()
  const begin=Date.now();let seen=-1
  while(!(await state()).completed){
    const s=await state()
    if(s.index!==seen){seen=s.index;samples.push(s);assert.equal(s.family,['SPOOFING','FDI','DOS','EAVESDROPPING','REPLAY'][Math.floor(s.index/20)]);if(keys.has(s.index)){await page.waitForTimeout(80);await shot('play-'+String(s.index+1).padStart(3,'0'))}console.log('Playback',s.index+1)}
    assert(Date.now()-begin<210000,'Playback timeout')
    await page.waitForTimeout(100)
  }
  assert.equal(samples.length,100)
  assert.equal((await state()).index,99)
  await shot('complete-1366')
  for(const [width,height] of [[1366,900],[1600,900],[1920,1080]]){
    await page.setViewportSize({width,height})
    for(const i of [...keys]){
      await page.locator(`.wp-packet[data-index="${i}"]`).click()
      assert.equal(await page.locator('[data-testid=waypoint-map]').getAttribute('data-active-waypoint'),(await state()).active)
      assert.equal(await page.locator('[data-active=true]').count(),1)
      assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth))
      if([0,19,20,39,40,59,60,79,80,99,4,24,44,64,84,11,31,51,71,91].includes(i))await shot(`record-${String(i+1).padStart(3,'0')}-${width}`)
    }
  }
  await page.getByRole('button',{name:'上一条',exact:true}).click()
  assert.equal((await state()).index,98)
  await page.getByRole('button',{name:'下一条',exact:true}).click()
  assert.equal((await state()).index,99)
  await page.reload({waitUntil:'networkidle'})
  await page.waitForSelector('.wp-packet')
  assert.equal((await state()).index,-1)
  await page.getByRole('button',{name:'开始播放',exact:true}).click()
  await page.locator('nav a[href="/spoofing"]').click()
  await page.waitForSelector('.online-waypoint')
  const left=await state();assert.equal(left.playing,false)
  await page.waitForTimeout(1700);assert.equal((await state()).index,left.index)
  for(const route of ['fdi','dos','eavesdropping','replay']){await page.locator(`nav a[href="/${route}"]`).click();await page.waitForSelector('.online-waypoint');await shot('online-idle-'+route)}
  assert.equal(requests.length,0)
  assert.deepEqual(errors,[])
  checks.push('100 real timer records, 3 resolutions, unique active target, all boundaries, back/next, refresh, route cleanup, five online pages open, zero API requests')
  fs.writeFileSync(path.join(output,'offline-results.json'),JSON.stringify({result:'PASS',backend:'NOT_STARTED',checks,samples,errors,requests,wall_ms:Date.now()-begin},null,2))
}catch(e){fs.writeFileSync(path.join(output,'offline-failure.json'),JSON.stringify({error:String(e),errors,requests,samples},null,2));await shot('failure');throw e}
finally{await browser.close()}
