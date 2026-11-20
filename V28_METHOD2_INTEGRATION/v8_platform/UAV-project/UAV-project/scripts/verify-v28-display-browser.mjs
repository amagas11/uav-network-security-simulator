import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import {chromium} from 'playwright-core'
const base=process.env.WAYPOINT_PREVIEW_URL||'http://127.0.0.1:4288'
const out=process.env.V28_BROWSER_OUT||path.resolve('../../../verification_v28/browser')
fs.mkdirSync(out,{recursive:true})
const browser=await chromium.launch({executablePath:'C:/Program Files/Google/Chrome/Application/chrome.exe',headless:true})
const checks=[],errors=[],requests=[]
const routes=['/spoofing','/fdi','/dos','/eavesdropping','/replay']
const groups=[{route:'/',method:1},{route:'/',method:2},...routes.map(route=>({route,method:1})),...routes.filter(r=>r!='/eavesdropping').map(route=>({route,method:2}))]
async function page(width=1600,height=900){const p=await browser.newPage({viewport:{width,height}});await p.addInitScript(()=>{window.activePlayback=()=>{let found;function walk(v){if(!v||found)return;if(v.component){if(v.component.type.__name==='WaypointOverview'){found=v.component.exposed.store;return}walk(v.component.subTree)}if(Array.isArray(v.children))v.children.forEach(walk)}walk(document.querySelector('#app')?.__vue_app__?._container?._vnode);return found}});p.on('pageerror',e=>errors.push(String(e)));p.on('console',m=>{if(m.type()==='error')errors.push(m.text())});p.on('request',r=>requests.push({url:r.url(),method:r.method()}));return p}
async function open(p,g){await p.goto(base+g.route);await p.waitForFunction(()=>window.activePlayback()?.verified);if(g.method===2){await p.getByRole('button',{name:'方法二 · RFF',exact:true}).click();await p.waitForFunction(()=>window.activePlayback()?.verified&&window.activePlayback().current.detector_id==='RFF_METHOD2')}if(g.route==='/eavesdropping')assert.equal(await p.getByRole('button',{name:'方法二 · RFF',exact:true}).count(),0)}
async function state(p){return p.evaluate(()=>{const s=window.activePlayback();return {index:s.index,progress:s.progress,playing:s.playing,seconds:s.seconds,run:s.evidence.run_id,total:s.records.length,completed:s.completed}})}
async function seek(p,i,progress){await p.evaluate(({i,progress})=>{const s=window.activePlayback();s.seekStart(i);s.seekProgress(progress)},{i,progress});await p.waitForTimeout(70)}
async function inspect(p){if(new URL(p.url()).pathname==='/')await p.getByRole('tab',{name:'当前报文与证据'}).click();const s=await p.evaluate(()=>{const s=window.activePlayback();return {record:s.current,samples:s.trajectory,progress:s.progress,events:s.evidence.events,config:s.evidence.config}});const r=s.record,at=r.before.sim_time+(r.after.sim_time-r.before.sim_time)*s.progress
 const map=p.getByTestId('waypoint-map');assert(Math.abs(Number(await map.getAttribute('data-sim-time'))-at)<1e-7)
 for(const id of [s.config.sender,s.config.attacker,s.config.receiver]){const node=map.locator(`[data-node="${id}"]`);assert.equal(await node.count(),1);const xyz=(await node.getAttribute('data-source-position-xyz')).split(',').map(Number);if(s.progress===0)assert.deepEqual(xyz,r.before.nodes[String(id)].position);if(s.progress===1)assert.deepEqual(xyz,r.after.nodes[String(id)].position);assert(xyz.every(Number.isFinite));const glyph=node.locator('.drone-glyph');const size=await glyph.boundingBox();assert(size&&size.width>30&&size.width<65)}
 if(r.detector_id==='RFF_METHOD2'){assert(await p.getByTestId('rff-evidence').isVisible());if(s.progress===0)assert.match(await p.getByTestId('rff-evidence').innerText(),/尚未发生/);if(s.progress===1)assert(await p.getByTestId('rff-result').isVisible());if(r.family==='DOS'&&r.phase==='PROTECTED'&&s.progress===1){assert.match(await p.getByTestId('current-action').innerText(),/中途悬停/);assert.match(await p.getByTestId('rff-evidence').innerText(),/未阻止持续洪泛/)}}
 assert(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'horizontal overflow')
 checks.push({kind:'snapshot',route:new URL(p.url()).pathname,method:r.detector_id??'METHOD1',index:r.family_index,progress:s.progress,sim_time:at})
}
async function shot(p,name){await p.evaluate(()=>window.scrollTo(0,0));await p.waitForTimeout(80);await p.screenshot({path:path.join(out,name+'.png'),fullPage:true})}
async function displayChecks(p){
 await open(p,{route:'/',method:1})
 assert(await p.getByRole('tab',{name:'100条报文队列'}).getAttribute('aria-selected')==='true')
 await seek(p,60,.25);await p.getByLabel('回放速度').selectOption('5');const original=await state(p)
 await p.getByRole('button',{name:'方法二 · RFF',exact:true}).click();await p.waitForFunction(()=>window.activePlayback()?.verified&&window.activePlayback().current.detector_id==='RFF_METHOD2')
 assert.equal((await state(p)).total,80);assert.equal((await state(p)).seconds,3)
 assert.equal(await p.getByLabel('阶段攻击类别').locator('option').count(),4)
 assert(await p.getByRole('tab',{name:'80条报文队列'}).getAttribute('aria-selected')==='true')
 for(const i of [0,19,20,39,40,59,60,79]){
  await seek(p,i,0);const row=p.getByTestId('packet-list').locator('.current'),box=await row.boundingBox(),list=await p.getByTestId('packet-list').boundingBox()
  assert(box.y>=list.y&&box.y+box.height<=list.y+list.height+1)
 }
 await shot(p,'overview-method2-80-queue')
 await p.getByRole('button',{name:'方法一',exact:true}).click();assert.deepEqual(await state(p),original)
 await p.getByRole('button',{name:'方法二 · RFF',exact:true}).click();assert.equal((await state(p)).index,79)
 await p.getByRole('tab',{name:'当前报文与证据'}).click()
 await p.getByLabel('本条仿真进度').fill('1');assert.equal(await p.getByTestId('play').innerText(),'已完成');assert(await p.getByTestId('play').isDisabled())
 await p.evaluate(()=>window.activePlayback().play());assert.equal((await state(p)).index,79);assert.equal((await state(p)).playing,false)
 await p.getByRole('button',{name:'重新播放',exact:true}).click();assert.equal((await state(p)).index,0);await p.getByTestId('play').click()
 for(const width of [1366,1600,1920]){
  await p.setViewportSize({width,height:width===1920?1080:900});await open(p,{route:'/replay',method:2})
  const i=await p.evaluate(()=>window.activePlayback().records.findIndex(r=>r.event_ids.includes('rff-replay-0983f7248b3d-ev-000166')))
  assert(i>=0);await seek(p,i,1)
  assert.equal(await p.getByTestId('rff-nearest-distance').innerText(),'1.391，符合匹配条件（≤3.000）')
  assert.equal(await p.getByTestId('rff-claimed-distance').innerText(),'53.321，不符合匹配条件（>3.000）')
  assert.equal(await p.getByTestId('rff-quality').innerText(),'0.950')
  assert.equal(await p.getByTestId('rff-identified-device').innerText(),'UAV02')
  assert.equal(await p.getByTestId('rff-claimed-device').innerText(),'UAV01')
  assert.equal(await p.getByTestId('rff-action').innerText(),'已丢弃本报文')
  assert.doesNotMatch(await p.getByTestId('rff-evidence').innerText(),/共享反制|达到最低要求|共享丢弃/)
  await shot(p,`replay-example-${width}`)
  await p.getByTestId('rff-template-details').locator('summary').first().click()
  assert.equal(await p.getByTestId('rff-template-details').locator('tbody tr').count(),15)
  await shot(p,`replay-template-table-${width}`)
  await open(p,{route:'/fdi',method:2});await seek(p,10,1)
  assert.match(await p.getByTestId('rff-counts').innerText(),/主报文1次检测，其他业务报文1次检测/)
  await shot(p,`fdi-business-counts-${width}`)
  await open(p,{route:'/dos',method:2});await seek(p,10,1)
  assert.match(await p.getByTestId('rff-counts').innerText(),/主报文1次检测，洪泛报文12次检测/)
  assert.match(await p.getByTestId('current-action').innerText(),/中途悬停/)
  await shot(p,`dos-rff-boundary-${width}`)
 }
 checks.push({kind:'display-specific',overviewTotals:[100,80],exampleDistances:[1.391,53.321],quality:.95,templates:15,resolutions:[1366,1600,1920]})
}
try{
 const p=await page()
 await displayChecks(p)
 if(!process.env.V28_VISUAL_ONLY){
 for(const width of [1366,1600,1920]){await p.setViewportSize({width,height:width===1920?1080:900});for(const g of groups){await open(p,g);const indices=g.route==='/'?(g.method===2?[0,24,44,64]:[0,24,44,70,84]):[0,4,10,16];for(const index of indices){for(const progress of [0,.25,.5,.75,1]){await seek(p,index,progress);if(g.route==='/')await p.getByRole('tab',{name:'当前报文与证据'}).click();await inspect(p)}await shot(p,`${width}-${g.route.slice(1)||'overview'}-m${g.method}-${index}`)}if(g.method===2){await p.getByTestId('rff-template-details').locator('summary').first().click();assert.equal(await p.getByTestId('rff-template-details').locator('tbody tr').count(),15);await shot(p,`${width}-${g.route.slice(1)||'overview'}-m2-templates`)}const before=await state(p);await p.getByTestId('fleet-toggle').click();assert.equal(await p.getByTestId('cluster-canvas').locator('.drone-glyph').count(),15);assert.deepEqual(await state(p),before);await shot(p,`${width}-${g.route.slice(1)||'overview'}-m${g.method}-cluster`);await p.getByTestId('fleet-toggle').click();assert.deepEqual(await state(p),before)}}
 for(const route of ['/',...routes.filter(r=>r!='/eavesdropping')]){await open(p,{route,method:1});await seek(p,8,.25);const one=await state(p);await p.getByTestId('play').click();await p.getByRole('button',{name:'方法二 · RFF',exact:true}).click();await p.waitForFunction(()=>window.activePlayback().verified&&window.activePlayback().current.detector_id==='RFF_METHOD2');await seek(p,10,.5);const two=await state(p);await p.getByRole('button',{name:'方法一',exact:true}).click();const restored=await state(p);assert.equal(restored.index,one.index);assert.equal(restored.playing,false);assert(restored.progress>=one.progress&&restored.progress<.4);await p.waitForTimeout(150);assert.deepEqual(await state(p),restored);await p.getByRole('button',{name:'方法二 · RFF',exact:true}).click();assert.deepEqual(await state(p),two);checks.push({kind:'method-isolation',route})}
 await open(p,{route:'/spoofing',method:2});for(const label of ['正常通信','攻击发生','检测与防护','停止攻击与恢复']){await p.getByRole('button',{name:label,exact:true}).click();const s=await state(p);assert(s.playing&&s.progress<.15);await p.getByTestId('play').click();await p.getByLabel('本条仿真进度').fill('0.5');assert.equal((await state(p)).progress,.5)}
 for(const width of [760,1000]){await p.setViewportSize({width,height:900});for(const g of groups){await open(p,g);await seek(p,g.route==='/'?44:10,1);await inspect(p);await shot(p,`narrow-${width}-${g.route.slice(1)||'overview'}-m${g.method}`)}}
 await p.setViewportSize({width:1600,height:900});await open(p,{route:'/dos',method:2});await p.evaluate(()=>document.documentElement.style.zoom='1.25');await seek(p,10,1);await inspect(p);await shot(p,'zoom125-dos-rff');await p.close()
 // Real wall-clock playback at supported speeds; no virtual clock, no seek loop.
 await Promise.all(groups.map(async(g)=>{const p=await page();await open(p,g);await p.getByLabel('回放速度').selectOption(g.route==='/'?'1.5':'3');await p.evaluate(()=>{window.seen=[];window.motion=[];window.observer=setInterval(()=>{const s=window.activePlayback();if(s?.current){if(!window.seen.includes(s.index))window.seen.push(s.index);const map=document.querySelector('[data-testid=waypoint-map]');const node=map?.querySelector('[data-node="'+s.current.receiver_id+'"]');window.motion.push({index:s.index,progress:s.progress,sim_time:map?.getAttribute('data-sim-time'),xyz:node?.getAttribute('data-source-position-xyz'),xy:node?.getAttribute('data-display-position-xy')})}},150)});await p.getByTestId('play').click();await p.waitForFunction(()=>window.activePlayback().completed,{},{timeout:220000});const captured=await p.evaluate(()=>{clearInterval(window.observer);return {seen:window.seen,motion:window.motion}});assert.deepEqual(captured.seen,Array.from({length:g.route==='/'?(g.method===2?80:100):20},(_,i)=>i));assert(await p.getByTestId('play').isDisabled());assert.equal(await p.getByTestId('play').innerText(),'已完成');await shot(p,`completed-${g.route.slice(1)||'overview'}-m${g.method}`);await p.getByRole('button',{name:'重新播放',exact:true}).click();assert.equal((await state(p)).index,0);await p.getByTestId('play').click();fs.writeFileSync(path.join(out,`continuous-${g.route.slice(1)||'overview'}-m${g.method}.json`),JSON.stringify(captured));checks.push({kind:'continuous',...g,records:captured.seen.length,samples:captured.motion.length});await p.close()}))
 for(const filename of ['records.json','dos.json']){const p=await page();await p.route('**/waypoint-offline/method2/'+filename,async route=>{const response=await route.fetch();const data=await response.text();await route.fulfill({response,body:data.replace('NORMAL','ATTACK')})});await p.goto(base+'/dos');await p.waitForFunction(()=>window.activePlayback()?.verified);await p.getByRole('button',{name:'方法二 · RFF',exact:true}).click();await p.getByRole('alert').waitFor();assert(await p.getByTestId('play').isDisabled());checks.push({kind:'tamper-rejected',filename});await p.close()}
 }else{
  await p.setViewportSize({width:1600,height:900});for(const g of groups){await open(p,g);await seek(p,g.route==='/'?0:4,1);await inspect(p);await shot(p,`visual-${g.route.slice(1)||'overview'}-m${g.method}`)}
  await p.setViewportSize({width:760,height:900});await open(p,{route:'/replay',method:2});await seek(p,12,1);await inspect(p);await shot(p,'visual-narrow-replay-rff');await p.setViewportSize({width:1600,height:900});await p.evaluate(()=>document.documentElement.style.zoom='1.25');await inspect(p);await shot(p,'visual-zoom125-replay-rff');await p.close()
 }
 assert.equal(errors.length,0,JSON.stringify(errors));assert.equal(requests.filter(r=>new URL(r.url).pathname.startsWith('/api/')).length,0)
 fs.writeFileSync(path.join(out,process.env.V28_VISUAL_ONLY?'visual.json':'result.json'),JSON.stringify({result:'PASS',scope:process.env.V28_VISUAL_ONLY?'visual recheck':'full functional and continuous playback',chrome:await browser.version(),checks,errors,requests},null,2))
 console.log(JSON.stringify({result:'PASS',checks:checks.length,requests:requests.length,errors}))
}catch(e){fs.writeFileSync(path.join(out,'failure.json'),JSON.stringify({error:String(e),stack:e.stack,checks,errors,requests},null,2));throw e}finally{await browser.close()}
