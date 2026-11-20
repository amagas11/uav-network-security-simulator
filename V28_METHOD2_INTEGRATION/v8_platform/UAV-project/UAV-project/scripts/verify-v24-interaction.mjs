import fs from 'node:fs'
import path from 'node:path'
import assert from 'node:assert/strict'
import {fileURLToPath} from 'node:url'
import {chromium} from 'playwright-core'
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..')
const output=process.env.V24_EVIDENCE||path.resolve(root,'../../../verification_v24/browser/interaction')
fs.mkdirSync(output,{recursive:true})
const browser=await chromium.launch({executablePath:'C:/Program Files/Google/Chrome/Application/chrome.exe',headless:true})
const page=await browser.newPage({viewport:{width:1600,height:900}}),checks=[],errors=[],requests=[]
page.on('pageerror',e=>errors.push(String(e)));page.on('request',r=>requests.push({url:r.url(),method:r.method(),at:Date.now()}))
const url='http://127.0.0.1:4189'
const shot=n=>page.screenshot({path:path.join(output,n+'.png'),fullPage:true})
async function action(name){const result=page.waitForResponse(r=>r.url().endsWith('/step')&&r.request().method()==='POST');await page.getByRole('button',{name,exact:true}).click();const response=await result;assert(response.ok());const data=await response.json();await page.waitForFunction(()=>[...document.querySelectorAll('button')].some(b=>b.textContent==='启动新航点场景'&&!b.disabled));return data}
const positions=()=>page.locator('[data-node]').evaluateAll(ns=>ns.map(n=>({id:n.dataset.node,position:n.dataset.position,status:n.dataset.motionState,size:n.querySelector('.drone-glyph').getBoundingClientRect().width,heading:n.querySelector('.drone-glyph').dataset.heading})))
try{
 await page.goto(url,{waitUntil:'networkidle'});await page.waitForSelector('.wp-packet',{state:'attached'})
 for(const family of ['SPOOFING','FDI','DOS','EAVESDROPPING','REPLAY'])for(const [phase,name] of Object.entries({NORMAL:'正常',ATTACK:'攻击',PROTECTED:'防护',RECOVERY:'恢复'})){
  await page.getByLabel('阶段攻击类别',{exact:true}).selectOption(family)
  await page.locator('.wp-stage-nav').getByRole('button',{name,exact:true}).click()
  const current=await page.evaluate(()=>document.querySelector('#app').__vue_app__.config.globalProperties.$pinia._s.get('offlinePlayback').current)
  assert.equal(current.family,family);assert.equal(current.phase,phase);checks.push({family,phase,navigation:'PASS'})
 }
 await page.getByLabel('回放速度').selectOption('5')
 // Test all real online timer values without fake clocks or changing sim time.
 await page.goto(url+'/dos',{waitUntil:'networkidle'})
 assert.equal(await page.getByLabel('在线演示速度').inputValue(),'6')
 let data=await action('启动新航点场景');await page.getByRole('button',{name:'暂停',exact:true}).click()
 for(const seconds of [3,5,6,8,10]){
  await page.getByLabel('在线演示速度').selectOption(String(seconds));await page.locator('#online-progress').fill('0')
  const before=requests.filter(r=>r.url.endsWith('/step')).length
  const start=Date.now(),response=page.waitForResponse(r=>r.url().endsWith('/step')&&r.request().method()==='POST')
  await page.getByRole('button',{name:'继续',exact:true}).click();data=await (await response).json()
  await page.getByRole('button',{name:'暂停',exact:true}).click()
  const ms=Date.now()-start
  assert(ms>=seconds*1000-150&&ms<seconds*1000+2000,`Timer ${seconds}s measured ${ms}`)
  assert.equal(requests.filter(r=>r.url.endsWith('/step')).length,before+1)
  checks.push({seconds,actual_wall_ms:ms,one_step:true,result:'PASS'})
 }
 // Mid-record rate change uses one timer, pauses freeze the displayed position.
 await page.locator('#online-progress').fill('0');await page.getByLabel('在线演示速度').selectOption('10');await page.getByRole('button',{name:'继续',exact:true}).click()
 await page.waitForTimeout(400);await page.getByLabel('在线演示速度').selectOption('3');await page.waitForTimeout(400);await page.getByRole('button',{name:'暂停',exact:true}).click()
 const frozen=await positions();await page.waitForTimeout(3300);assert.deepEqual(await positions(),frozen)
 checks.push({changingSpeedDuringPlay:true,pauseFreezesPosition:true,result:'PASS'})
 // Actual wall-clock motion at each critical switch, with saved visual frames.
 for(const [family,index] of [['spoofing',5],['fdi',5],['dos',5],['dos',11],['eavesdropping',11],['replay',5]]){
  await page.goto(url+'/'+family,{waitUntil:'networkidle'});data=await action('启动新航点场景');await page.getByRole('button',{name:'暂停',exact:true}).click()
  for(let i=2;i<=index;i++)data=await action(family==='eavesdropping'&&i===11?'停止UAV02跟随':'推进下一条')
  await page.locator('#online-progress').fill('0');const snapshots=[await positions()];await shot(`${family}-${index}-motion-0`)
  await page.getByRole('button',{name:'继续',exact:true}).click()
  for(let i=1;i<=4;i++){await page.waitForTimeout(i===1?300:1000);snapshots.push(await positions());await shot(`${family}-${index}-motion-${i}`)}
  await page.getByRole('button',{name:'暂停',exact:true}).click()
  for(const sample of snapshots)for(const n of sample)assert(Math.abs(n.size-40)<.7)
  const rx=sample=>sample.find(n=>n.id==='3'),att=sample=>sample.find(n=>n.id==='2')
  if(family==='dos'&&index===5){assert(snapshots.slice(1).every(s=>rx(s).status==='DOS_HOLDING'));assert(snapshots.slice(1).every(s=>rx(s).position===rx(snapshots[1]).position))}
  else assert.notEqual(rx(snapshots[1]).position,rx(snapshots[4]).position)
  if(family==='eavesdropping')assert(snapshots.slice(1).every(s=>att(s).status==='HOLDING'&&att(s).position===att(snapshots[1]).position))
  checks.push({family,record:index,actual_wall_motion:snapshots,result:'PASS'})
 }
 assert.deepEqual(errors,[])
 fs.writeFileSync(path.join(output,'interaction-results.json'),JSON.stringify({result:'PASS',chrome:await browser.version(),checks,errors,requests},null,2))
}catch(e){await shot('interaction-failure');fs.writeFileSync(path.join(output,'interaction-failure.json'),JSON.stringify({error:String(e),checks,errors},null,2));throw e}
finally{await browser.close()}
