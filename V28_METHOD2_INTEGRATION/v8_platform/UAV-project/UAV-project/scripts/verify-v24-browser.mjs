import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import {fileURLToPath} from 'node:url'
import {createHash} from 'node:crypto'
import {chromium} from 'playwright-core'
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..')
const mode=process.argv[2]||'offline',round=process.env.V24_ROUND||'round1'
const output=process.env.V24_EVIDENCE||path.resolve(root,'../../../verification_v24/browser',round)
fs.mkdirSync(output,{recursive:true})
const dataDir=path.join(root,'public/waypoint-offline/v1'),read=n=>JSON.parse(fs.readFileSync(path.join(dataDir,n),'utf8'))
const records=read('records.json'),manifest=read('manifest.json'),runs=Object.fromEntries(manifest.source_runs.map(s=>[s.run_id,read(s.file)]))
const browser=await chromium.launch({executablePath:process.env.CHROME_PATH||'C:/Program Files/Google/Chrome/Application/chrome.exe',headless:true})
const environment={chrome:await browser.version(),node:process.version,production_index_sha256:createHash('sha256').update(fs.readFileSync(path.join(root,'dist/index.html'))).digest('hex')}
const page=await browser.newPage({viewport:{width:1600,height:900}}),errors=[],consoleErrors=[],requests=[],checks=[]
page.on('pageerror',e=>errors.push(e.message));page.on('console',m=>{if(m.type()==='error')consoleErrors.push(m.text())});page.on('request',r=>requests.push({url:r.url(),method:r.method()}))
const shot=async name=>{await page.evaluate(()=>scrollTo(0,0));await page.waitForTimeout(40);return page.screenshot({path:path.join(output,name+'.png'),fullPage:true})}
const state=()=>page.evaluate(()=>{const s=document.querySelector('#app').__vue_app__.config.globalProperties.$pinia._s.get('offlinePlayback');return {index:s.index,current:s.current,progress:s.progress,playing:s.playing,verified:s.verified,completed:s.completed}})
async function seek(n){await page.getByRole('tab',{name:'100条报文队列',exact:true}).click();await page.locator(`.wp-packet[data-index="${n-1}"]`).click();await page.waitForFunction(i=>document.querySelector('.wp-packet.current')?.getAttribute('data-index')===String(i),n-1);await page.waitForTimeout(30);const visible=await page.locator('.wp-packet.current').evaluate(e=>{const r=e.getBoundingClientRect(),p=e.parentElement.getBoundingClientRect();return r.top>=p.top-1&&r.bottom<=p.bottom+1});assert(visible,'Current packet did not scroll into queue viewport');await page.getByRole('tab',{name:'当前报文与证据',exact:true}).click();await page.evaluate(()=>scrollTo(0,0))}
async function inspect(record,config){
 await page.waitForFunction(()=>document.querySelectorAll('[data-node]').length===3)
 const positions=await page.locator('[data-node]').evaluateAll(gs=>gs.map(g=>{
  const svg=g.ownerSVGElement,p=svg.createSVGPoint();p.x=0;p.y=0;const center=p.matrixTransform(g.getScreenCTM()),r=g.querySelector('.drone-glyph').getBoundingClientRect()
  return {id:g.dataset.node,position:g.dataset.position.split(',').map(Number),centerError:Math.hypot(center.x-(r.x+r.width/2),center.y-(r.y+r.height/2)),rotors:g.querySelectorAll('.rotor-ring').length,arms:g.querySelectorAll('.rotor-arm').length,heading:g.querySelector('.drone-glyph').dataset.heading}
 }))
 for(const item of positions){assert.deepEqual(item.position,record.after.nodes[item.id].position);assert(item.centerError<.5,'Drone glyph moved off real position');assert.equal(item.rotors,4);assert.equal(item.arms,4)}
 assert.equal(await page.locator('[data-testid=waypoint-map]').getAttribute('data-active-waypoint'),record.task_status==='DOS_HOLDING'?null:record.new_active_waypoint)
 assert.equal(await page.locator('[data-active=true]').count(),record.task_status==='DOS_HOLDING'?0:record.new_active_waypoint?1:0)
 assert((await page.locator('[data-testid=waypoint-B-label]').textContent()).includes('合法航点'))
 const layout=await page.evaluate(()=>{
  const map=document.querySelector('.flight-map').getBoundingClientRect(),labels=[...document.querySelectorAll('[data-testid=label-box] rect')].map(e=>{const r=e.getBoundingClientRect();return {x:r.x,y:r.y,w:r.width,h:r.height}})
  return {map:{x:map.x,y:map.y,w:map.width,h:map.height},labels,overflow:document.documentElement.scrollWidth>innerWidth,main:document.querySelector('[data-testid=business-summary]').getBoundingClientRect().bottom,viewport:innerHeight}
 })
 assert(!layout.overflow,'Horizontal overflow')
 assert(!/V22\.2|WAYPOINT_DEMO/.test(await page.locator('.wp-header').innerText()),'Development label leaked')
 const sizes=await page.locator('[data-node] .drone-glyph').evaluateAll(es=>es.map(e=>e.getBoundingClientRect().width));for(const size of sizes)assert(Math.abs(size-40)<.7,'Glyph screen size changed: '+size)
 if(record.task_status==='DOS_HOLDING'){assert.equal(await page.getByTestId('dos-hold-point').count(),1);assert.match(await page.getByTestId('current-action').innerText(),/中途悬停/)}
 assert(layout.main<layout.viewport,'Business action is below first viewport')
 for(const a of layout.labels){assert(a.x>=layout.map.x-1&&a.y>=layout.map.y-1&&a.x+a.w<=layout.map.x+layout.map.w+1&&a.y+a.h<=layout.map.y+layout.map.h+1,'Clipped label')}
 for(let i=0;i<layout.labels.length;i++)for(let j=i+1;j<layout.labels.length;j++){const a=layout.labels[i],b=layout.labels[j];assert(a.x+a.w<=b.x+.5||b.x+b.w<=a.x+.5||a.y+a.h<=b.y+.5||b.y+b.h<=a.y+.5,'Overlapping labels')}
 if(config.family==='EAVESDROPPING'){assert.equal(await page.locator('[data-testid=attack-link]').count(),0);assert.equal(await page.locator('[data-testid=capture-link]').count(),1)}
 return positions
}
async function offline(){
 await page.goto('http://127.0.0.1:4189/',{waitUntil:'networkidle'});await page.waitForSelector('.wp-packet',{state:'attached'});assert((await state()).verified)
 if(mode==='layout'){for(const width of [760,1000,1366,1600,1920]){await page.setViewportSize({width,height:width===1920?1080:900});for(let n=1;n<=100;n++){await seek(n);await inspect(records[n-1],runs[records[n-1].source_run_id].config);checks.push({width,index:n,result:'PASS'})}await seek(71);const sizes=await page.locator('.wp-right').evaluate(e=>({panel:e.querySelector('.wp-details').getBoundingClientRect().width,area:e.getBoundingClientRect().width}));assert(Math.abs(sizes.panel-sizes.area)<2,'Evidence panel does not use available width');await shot(`final-layout-${width}`)}fs.writeFileSync(path.join(output,'layout-results.json'),JSON.stringify({result:'PASS',environment,checks},null,2));return}
 if(mode==='quick'){for(const n of [5,11,25,45,65,71,85,91]){await seek(n);await shot(`quick-${n}`)}return}
 const important=[1,5,11,12,17,21,25,31,32,37,41,45,51,57,61,65,71,72,77,81,82,85,91,92,97]
 for(const [width,height] of [[1366,900],[1600,900],[1920,1080]]){
  await page.setViewportSize({width,height})
  for(let n=1;n<=100;n++){
   await seek(n);const record=records[n-1],config=runs[record.source_run_id].config
   await inspect(record,config);checks.push({width,index:n,family:record.family,phase:record.phase,result:'PASS'})
   if(important.includes(n)&&(round==='round2'||width===1600))await shot(`offline-${width}-${String(n).padStart(3,'0')}-${record.family}`)
  }
 }
 await page.setViewportSize({width:1600,height:900});await seek(71)
 const before=await state(),position=await page.locator('[data-node="2"]').getAttribute('data-position'),heading=await page.locator('[data-node="2"] .drone-glyph').getAttribute('data-heading')
 await page.getByTestId('fleet-toggle').click();assert.equal(await page.locator('[data-testid=fleet] .drone-glyph').count(),15);assert.deepEqual(await state(),before);await shot('fleet-15');await page.getByTestId('fleet-toggle').click()
 await page.getByRole('button',{name:'局部放大',exact:true}).click();assert.deepEqual(await state(),before);await shot('zoom-true-positions');await page.getByRole('button',{name:'复位全景',exact:true}).click()
 await seek(80);assert.equal(await page.locator('[data-node="2"]').getAttribute('data-position'),position);assert.equal(await page.locator('[data-node="2"] .drone-glyph').getAttribute('data-heading'),heading)
 await seek(11);assert.match(await page.getByTestId('old-task-warning').innerText(),/此前X仍在执行/)
 await seek(91);assert.match(await page.getByTestId('old-task-warning').innerText(),/此前A仍在执行/)
 // Actual within-record time: no future verdict or target at the beginning.
 await seek(5);await page.locator('#record-progress').fill('0');assert.equal(await page.getByTestId('business-summary').getAttribute('data-decision'),'IN_FLIGHT');assert.equal(await page.getByTestId('waypoint-map').getAttribute('data-active-waypoint'),'B')
 await page.locator('#record-progress').fill('1');assert.equal(await page.getByTestId('waypoint-map').getAttribute('data-active-waypoint'),'X')
 await page.locator('[data-testid=technical-details] summary').click();await page.locator('[data-testid=technical-details] pre').waitFor();assert.match(await page.locator('[data-testid=technical-details]').innerText(),/处理结束后的完整结果/);assert(await page.locator('[data-testid=technical-details] pre').textContent());await page.locator('[data-testid=technical-details] summary').click()
 for(const speed of ['1.5','2','3','4','5']){await page.getByLabel('回放速度').selectOption(speed);await seek(71);assert.deepEqual((await state()).current,records[70])}
 for(const width of [1000,760]){await page.setViewportSize({width,height:900});await seek(71);assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));await shot(`narrow-${width}`)}
 await page.setViewportSize({width:1600,height:900});await page.evaluate(()=>document.documentElement.style.zoom='1.25');await seek(71);assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));await shot('zoom-125-percent');await page.evaluate(()=>document.documentElement.style.zoom='')
 const cdp=await page.context().newCDPSession(page);await cdp.send('Emulation.setPageScaleFactor',{pageScaleFactor:1.25});assert.equal(await page.evaluate(()=>visualViewport.scale),1.25);await page.getByRole('button',{name:'下一条',exact:true}).click();await shot('chrome-page-scale-125-percent');await cdp.send('Emulation.setPageScaleFactor',{pageScaleFactor:1});await cdp.detach()
 await page.emulateMedia({reducedMotion:'reduce'});await seek(72);assert.equal(await page.locator('[data-node="2"] .drone-glyph').getAttribute('data-heading'),heading)
 await page.reload({waitUntil:'networkidle'});await page.waitForSelector('.wp-packet',{state:'attached'});await seek(72);assert.equal(await page.locator('[data-node="2"] .drone-glyph').getAttribute('data-heading'),heading)
 // Real wall-clock playback: no fake timers, backend or skipped indices.
 await page.getByLabel('回放速度').selectOption('1.5')
 await page.evaluate(()=>{window.__played=[];window.__playStarted=false;window.__playObserver=setInterval(()=>{const s=document.querySelector('#app').__vue_app__.config.globalProperties.$pinia._s.get('offlinePlayback');if(s.index===0)window.__playStarted=true;if(window.__playStarted&&s.index>=0&&!window.__played.includes(s.index+1))window.__played.push(s.index+1)},10)})
 await page.getByRole('button',{name:'重新播放',exact:true}).click()
 await page.waitForFunction(()=>document.querySelector('#app').__vue_app__.config.globalProperties.$pinia._s.get('offlinePlayback').index===2,{},{timeout:10000})
 await page.getByTestId('play').focus();await page.keyboard.press('Space');const paused=await state();assert.equal(paused.playing,false);await page.waitForTimeout(500);assert.deepEqual(await state(),paused);await page.keyboard.press('Space')
 await page.waitForFunction(()=>document.querySelector('#app').__vue_app__.config.globalProperties.$pinia._s.get('offlinePlayback').completed,{},{timeout:180000})
 const played=await page.evaluate(()=>{clearInterval(window.__playObserver);return window.__played});assert.deepEqual(played,Array.from({length:100},(_,i)=>i+1));await shot('offline-100-completed')
 await page.getByRole('button',{name:'重新播放',exact:true}).click();await page.locator('nav a[href="/spoofing"]').click();await page.waitForSelector('.online-waypoint');assert.equal((await state()).playing,false)
 assert.deepEqual(requests.filter(r=>new URL(r.url).pathname.startsWith('/api/')),[]);assert.deepEqual(errors,[]);assert.deepEqual(consoleErrors,[])
 fs.writeFileSync(path.join(output,'offline-results.json'),JSON.stringify({result:'PASS',environment,checks,played,backend:'NOT_STARTED',requests,errors,consoleErrors,heldPosition:position,heldHeading:heading,keyboard:true,refresh:true,zoom:true},null,2))
}
async function tampering(){
 const cases=['records.json','eavesdropping.json','references','crypto']
 for(const name of cases){const ctx=await browser.newContext();const p=await ctx.newPage()
  if(name==='crypto')await p.addInitScript(()=>Object.defineProperty(window.crypto,'subtle',{value:undefined}))
  else if(name==='references'){
   const rs=structuredClone(records),run=structuredClone(runs[records[0].source_run_id]),m=structuredClone(manifest)
   rs[0].event_ids=['nonexistent'];run.records[0]=rs[0];const bodies={'records.json':JSON.stringify(rs),'spoofing.json':JSON.stringify(run)}
   for(const [file,body] of Object.entries(bodies)){m.files[file]=createHash('sha256').update(body).digest('hex');await p.route(`**/${file}`,r=>r.fulfill({contentType:'application/json',body}))}
   await p.route('**/manifest.json',r=>r.fulfill({contentType:'application/json',body:JSON.stringify(m)}))
  }else await p.route(`**/${name}`,r=>r.fulfill({contentType:'application/json',body:fs.readFileSync(path.join(dataDir,name),'utf8').replace('TASK_ACTIVATED','TASK_FAKE')}))
  await p.goto('http://127.0.0.1:4189/');await p.waitForSelector('[role=alert]');assert(await p.getByTestId('play').isDisabled());assert.equal(await p.locator('.wp-packet').count(),0)
  checks.push({tamper:name,error:await p.locator('[role=alert]').innerText(),result:'PASS'});await p.screenshot({path:path.join(output,`tamper-${name.replace('.','-')}.png`),fullPage:true});await ctx.close()
 }
 fs.writeFileSync(path.join(output,'tamper-results.json'),JSON.stringify({result:'PASS',environment,checks},null,2))
}
async function action(name){
 const result=page.waitForResponse(r=>r.url().endsWith('/step')&&r.request().method()==='POST')
 await page.getByRole('button',{name,exact:true}).click();const response=await result;assert(response.ok());const data=await response.json()
 await page.waitForFunction(()=>Array.from(document.querySelectorAll('button')).some(b=>b.textContent==='启动新航点场景'&&!b.disabled))
 return data
}
async function online(){
 for(const [width,height] of [[1366,900],[1600,900],[1920,1080]]){
  await page.setViewportSize({width,height})
  for(const family of ['spoofing','fdi','dos','eavesdropping','replay']){
   for(const roles of (round==='round2'||family==='eavesdropping')?[[1,2,3],[4,7,15],[9,12,6]]:[[1,2,3]]){
    await page.goto(`http://127.0.0.1:4189/${family}`,{waitUntil:'networkidle'});for(const [i,role] of ['sender','attacker','receiver'].entries())await page.getByLabel(role,{exact:true}).selectOption(String(roles[i]))
    await page.getByLabel('attacker',{exact:true}).selectOption(String(roles[0]));assert(await page.getByRole('button',{name:'启动新航点场景',exact:true}).isDisabled());await page.getByLabel('attacker',{exact:true}).selectOption(String(roles[1]));
    let data=await action('启动新航点场景');await page.getByRole('button',{name:'暂停',exact:true}).click()
    // Pause may occur mid-frame; explicitly inspect the record's final saved instant.
    await page.locator('#online-progress').fill('1')
    let heldPosition,heldHeading
    for(let i=1;i<=20;i++){
     if(i>1)data=await action(family==='eavesdropping'&&i===11?`停止UAV${String(roles[1]).padStart(2,'0')}跟随`:'推进下一条')
     assert.equal(data.record.family_index,i);await inspect(data.record,data.config)
     if(family==='eavesdropping'&&i===10){heldPosition=await page.locator(`[data-node="${roles[1]}"]`).getAttribute('data-position');heldHeading=await page.locator(`[data-node="${roles[1]}"] .drone-glyph`).getAttribute('data-heading')}
     if(family==='eavesdropping'&&i>=11){assert.equal(await page.locator(`[data-node="${roles[1]}"]`).getAttribute('data-position'),heldPosition);assert.equal(await page.locator(`[data-node="${roles[1]}"] .drone-glyph`).getAttribute('data-heading'),heldHeading)}
     if([1,5,11,17].includes(i)&&(round==='round2'||width===1600))await shot(`online-${width}-${family}-${roles.join('-')}-${i}`)
    }
    await page.getByTestId('fleet-toggle').click();assert.equal(await page.locator(`[data-fleet-node="${roles[1]}"] small`).innerText(),family==='eavesdropping'?'监听':'攻击');assert.equal(await page.locator('[data-testid=fleet] .drone-glyph').count(),15);await page.getByTestId('fleet-toggle').click()
    checks.push({width,family,roles,records:20,result:'PASS'})
   }
  }
 }
 // Frontend DoS display at below / equal / above threshold, using actual online observations.
 for(const pps of [7,8,9]){
  await page.goto('http://127.0.0.1:4189/dos',{waitUntil:'networkidle'});await page.getByLabel('洪泛pps',{exact:true}).fill(String(pps));let data=await action('启动新航点场景');await page.getByRole('button',{name:'暂停',exact:true}).click()
  for(let i=2;i<=11;i++){data=await action('推进下一条');if(i===5){assert.equal(data.record.receive_status,pps<8?'ACCEPTED':'BUSINESS_BLOCKED');await shot(`dos-boundary-${pps}`)}}assert.equal(data.record.receive_status,'ACCEPTED');checks.push({dos_pps:pps,boundary:'PASS'})
 }
 // A failed new Run must remove the old apparently healthy state.
 await page.route('**/api/waypoint/runs',r=>r.request().method()==='POST'?r.fulfill({status:503,body:'offline test'}):r.continue())
 await page.getByRole('button',{name:'启动新航点场景',exact:true}).click();await page.waitForSelector('.wp-error');assert.equal(await page.locator('[data-node]').count(),0);assert.match(await page.getByTestId('current-action').innerText(),/等待/);await shot('online-failure-clears-stale-state');await page.unroute('**/api/waypoint/runs')
 for(const route of ['spoofing','fdi','dos','eavesdropping','replay']){await page.goto(`http://127.0.0.1:4189/${route}?mode=legacy`,{waitUntil:'domcontentloaded'});await page.waitForTimeout(800);assert.equal(await page.locator('.waypoint-demo').count(),0);assert.equal(await page.locator('.waypoint-shell').count(),0);assert(await page.locator('main').innerText())}
 assert.deepEqual(errors,[]);assert.deepEqual(consoleErrors,['Failed to load resource: the server responded with a status of 503 (Service Unavailable)'])
 fs.writeFileSync(path.join(output,'online-results.json'),JSON.stringify({result:'PASS',environment,checks,recordSnapshots:checks.reduce((sum,c)=>sum+(c.records||0),0),errors,consoleErrors,expectedConsoleError:'One injected 503 verifies stale-state clearing',requests},null,2))
}
async function controls(){
 for(const family of ['spoofing','fdi','dos','eavesdropping','replay']){
  await page.goto(`http://127.0.0.1:4189/${family}`,{waitUntil:'networkidle'})
  await action('启动新航点场景');await page.getByRole('button',{name:'暂停',exact:true}).click()
  const before=requests.filter(r=>r.method==='POST'&&r.url.endsWith('/step')).length
  const progress=await page.locator('#online-progress').inputValue()
  await page.waitForTimeout(6200)
  assert.equal(await page.locator('#online-progress').inputValue(),progress)
  assert.equal(requests.filter(r=>r.method==='POST'&&r.url.endsWith('/step')).length,before)
  await page.getByRole('button',{name:'继续',exact:true}).click()
  await page.waitForResponse(r=>r.url().endsWith('/step')&&r.request().method()==='POST')
  await page.getByRole('button',{name:'暂停',exact:true}).click()
  assert.equal(requests.filter(r=>r.method==='POST'&&r.url.endsWith('/step')).length,before+1)
  await page.getByRole('button',{name:'继续',exact:true}).click()
  await page.locator('nav a[href="/"]').click();await page.waitForSelector('.wp-packet',{state:'attached'})
  const departed=requests.filter(r=>r.method==='POST'&&r.url.endsWith('/step')).length
  await page.waitForTimeout(6200)
  assert.equal(requests.filter(r=>r.method==='POST'&&r.url.endsWith('/step')).length,departed)
  checks.push({family,pause:true,resumeOneStep:true,routeTimerCleared:true,result:'PASS'})
 }
 assert.deepEqual(errors,[]);assert.deepEqual(consoleErrors,[])
 fs.writeFileSync(path.join(output,'controls-results.json'),JSON.stringify({result:'PASS',environment,checks,errors,consoleErrors,requests},null,2))
}
try{if(mode==='online')await online();else if(mode==='controls')await controls();else if(mode==='tamper')await tampering();else await offline()}
catch(e){await shot(`${mode}-failure`);fs.writeFileSync(path.join(output,`${mode}-failure.json`),JSON.stringify({error:String(e),checks,errors,consoleErrors},null,2));throw e}
finally{await browser.close()}
