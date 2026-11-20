import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import {fileURLToPath} from 'node:url'
import {createHash} from 'node:crypto'
import {chromium} from 'playwright-core'
const baseURL=process.env.WAYPOINT_PREVIEW_URL||'http://127.0.0.1:4190'
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..'),mode=process.argv[2]||'matrix'
const out=process.env.V25_EVIDENCE||path.resolve(root,'../../../verification_v25/browser',process.env.V25_ROUND||'round1')
fs.mkdirSync(out,{recursive:true})
const data=path.join(root,'public/waypoint-offline/v1'),read=n=>JSON.parse(fs.readFileSync(path.join(data,n),'utf8'))
const records=read('records.json'),manifest=read('manifest.json'),runs=Object.fromEntries(manifest.source_runs.map(s=>[s.run_id,read(s.file)]))
const routes=['/','/spoofing','/fdi','/dos','/eavesdropping','/replay'],names=['系统总览','报文伪装','FDI攻击','DoS攻击','窃听攻击','重放攻击']
const browser=await chromium.launch({executablePath:'C:/Program Files/Google/Chrome/Application/chrome.exe',headless:true})
const environment={chrome:await browser.version(),node:process.version,index_sha256:createHash('sha256').update(fs.readFileSync(path.join(root,'dist/index.html'))).digest('hex')}
const errors=[],requests=[],checks=[]
async function newPage(width=1600,height=900){const p=await browser.newPage({viewport:{width,height}});await p.addInitScript(()=>{window.__v25Store=()=>{let found;function walk(v){if(!v||found)return;if(v.component){if(v.component.type.__name==='WaypointOverview'){found=v.component.exposed.store;return}walk(v.component.subTree)}if(Array.isArray(v.children))v.children.forEach(walk)}walk(document.querySelector('#app')?.__vue_app__?._container?._vnode);return found}});p.on('pageerror',e=>errors.push(String(e)));p.on('console',m=>{if(m.type()==='error')errors.push(m.text())});p.on('request',r=>requests.push({url:r.url(),method:r.method()}));return p}
async function state(p){return p.evaluate(()=>{const s=window.__v25Store();return {index:s.index,progress:s.progress,seconds:s.seconds,playing:s.playing,completed:s.completed,verified:s.verified,current:s.current,config:s.evidence?.config,count:s.records.length}})}
async function open(p,route){await p.goto(baseURL+route,{waitUntil:'networkidle'});await p.waitForFunction(()=>window.__v25Store()?.verified)}
async function shot(p,name){await p.evaluate(()=>scrollTo(0,0));await p.waitForTimeout(40);await p.screenshot({path:path.join(out,name+'.png'),fullPage:true})}
async function seek(p,i,end=true){await p.getByRole('tab',{name:/条报文队列/}).click();await p.locator(`.wp-packet[data-index="${i}"]`).click();await p.waitForFunction(i=>document.querySelector('.wp-packet.current')?.dataset.index===String(i),i);await p.waitForTimeout(50);const visible=await p.locator('.wp-packet.current').evaluate(e=>{const r=e.getBoundingClientRect(),p=e.parentElement.getBoundingClientRect();return r.top>=p.top-1&&r.bottom<=p.bottom+1});assert(visible,'Queue did not scroll');await p.getByRole('tab',{name:'当前报文与证据',exact:true}).click();if(end)await p.getByLabel('本条仿真进度').fill('1');await p.evaluate(()=>scrollTo(0,0))}
async function inspect(p,r){
 const s=await state(p);assert.deepEqual(s.current,r);assert.equal(s.progress,1)
 const map=p.getByTestId('waypoint-map');assert(await map.isVisible())
 const positions=await map.locator('[data-node]').evaluateAll(gs=>gs.map(g=>{const a=g.getBoundingClientRect(),glyph=g.querySelector('.drone-glyph').getBoundingClientRect();const pt=g.ownerSVGElement.createSVGPoint();pt.x=pt.y=0;const center=pt.matrixTransform(g.getScreenCTM());return {id:g.dataset.node,pos:g.dataset.position.split(',').map(Number),size:Number(g.querySelector('.drone-glyph').getAttribute('width'))*Math.hypot(g.getScreenCTM().a,g.getScreenCTM().b),center:Math.hypot(center.x-glyph.x-glyph.width/2,center.y-glyph.y-glyph.height/2),rotors:g.querySelectorAll('.rotor-ring').length,arms:g.querySelectorAll('.rotor-arm').length}}))
 assert.equal(positions.length,3);for(const n of positions){assert.deepEqual(n.pos,r.after.nodes[n.id].position);assert(Math.abs(n.size-40)<.7);assert(n.center<.5);assert.equal(n.rotors,4);assert.equal(n.arms,4)}
 assert.equal(await map.getAttribute('data-active-waypoint'),r.task_status==='DOS_HOLDING'?null:r.new_active_waypoint)
 for(const [id,label] of Object.entries({A:'历史合法航点A',B:'合法航点B',X:'恶意航点X',C:'加密合法航点C'})){assert.equal(await map.locator(`[data-waypoint="${id}"] .waypoint-ring`).count(),1);assert.equal(await map.locator(`[data-waypoint="${id}"] .waypoint-core`).count(),1);assert.equal(await map.locator(`[data-waypoint="${id}"] path`).count(),0);assert.equal(await map.locator(`[data-label="wp-${id}"] text`).first().textContent(),label)}
 const visibleText=await p.locator('body').innerText();assert(!/在线演示|离线演示|在线场景|离线场景|WAYPOINT_DEMO|V22\.2|V23|V24|Debug|Runtime/.test(visibleText),'Forbidden visible mode label');assert(!/恶意目标|加密新目标|当前合法/.test(visibleText))
 const layout=await map.evaluate(svg=>{const rect=e=>{const r=e.getBoundingClientRect();return {x:r.x,y:r.y,w:r.width,h:r.height}},labels=[...svg.querySelectorAll('[data-testid=label-box] rect')].map(rect),bodies=[...svg.querySelectorAll('[data-node] .drone-glyph')].map(rect);return {map:rect(svg),labels,bodies,overflow:document.documentElement.scrollWidth>innerWidth}})
 assert(!layout.overflow,'Horizontal overflow')
 function overlap(a,b,gap=0){return a.x+a.w>b.x+gap&&b.x+b.w>a.x+gap&&a.y+a.h>b.y+gap&&b.y+b.h>a.y+gap}
 for(const a of layout.labels){assert(a.x>=layout.map.x-1&&a.y>=layout.map.y-1&&a.x+a.w<=layout.map.x+layout.map.w+1&&a.y+a.h<=layout.map.y+layout.map.h+1,'Label clipped');for(const b of layout.bodies)assert(!overlap(a,b,1),'Label covers UAV body')}
 for(let i=0;i<layout.labels.length;i++)for(let j=i+1;j<layout.labels.length;j++)assert(!overlap(layout.labels[i],layout.labels[j],.5),'Labels overlap')
 if(r.task_status==='DOS_HOLDING'){assert.equal(await map.getByTestId('dos-hold-point').count(),1);assert.match(await p.getByTestId('current-action').innerText(),/中途悬停/)}
 if(r.family==='EAVESDROPPING'){assert.equal(await map.getByTestId('attack-link').count(),0);assert.equal(await map.getByTestId('capture-link').count(),1)}
}
async function cluster(p,tag){const before=await state(p);await p.getByTestId('fleet-toggle').click();const c=p.getByTestId('cluster-canvas');await c.waitFor({state:'visible'});assert(!await p.getByTestId('waypoint-map').isVisible());assert.equal(await c.locator('.drone-glyph').count(),15);assert.deepEqual(await c.locator('[data-fleet-node]').evaluateAll(es=>es.map(e=>Number(e.dataset.fleetNode))),Array.from({length:15},(_,i)=>i+1));assert.equal(await c.locator('polyline,[data-position]').count(),0);assert.equal(await c.locator('[role=button]').count(),3);const covered=await c.evaluate(svg=>[...svg.querySelectorAll('path[marker-end]')].some(path=>{const end=path.getPointAtLength(path.getTotalLength());return [...svg.querySelectorAll('.cluster-node')].some(g=>{const m=g.transform.baseVal.consolidate().matrix;return end.x>m.e-64&&end.x<m.e+64&&end.y>m.f-35&&end.y<m.f+75})}));assert(!covered,'Communication arrow hidden by node card');assert.match(await p.locator('.cluster-legend').innerText(),/集群示意，位置非实测/);if(before.current.family==='EAVESDROPPING'){assert.equal(await c.getByTestId('cluster-attack-link').count(),0);assert.equal(await c.getByTestId('cluster-capture-link').count(),1)}await shot(p,tag+'-cluster');assert.deepEqual(await state(p),before);await p.getByTestId('fleet-toggle').click();assert(await p.getByTestId('waypoint-map').isVisible());assert.deepEqual(await state(p),before);await shot(p,tag+'-local')}
async function matrix(){const p=await newPage();for(const width of [1366,1600,1920]){await p.setViewportSize({width,height:width===1920?1080:900});for(let route=0;route<routes.length;route++){await open(p,routes[route]);assert.equal(await p.locator('h1').innerText(),names[route]);assert.equal((await state(p)).count,route?20:100);assert.equal((await state(p)).seconds,route?6:3);const list=route?records.slice((route-1)*20,route*20):records;for(let i=0;i<list.length;i++){await seek(p,i);await inspect(p,list[i]);checks.push({width,route:routes[route],global_index:list[i].global_index,result:'PASS'});if([1,5,11,17].includes(list[i].family_index)){await shot(p,`${width}-${route}-${String(list[i].global_index).padStart(3,'0')}`)}}await seek(p,route?10:70);await cluster(p,`${width}-${route}`)}}
 for(const width of [760,1000]){await p.setViewportSize({width,height:900});for(let route=0;route<routes.length;route++){await open(p,routes[route]);await seek(p,route?10:70);await inspect(p,records[route?(route-1)*20+10:70]);await cluster(p,`narrow-${width}-${route}`)}}
 await p.setViewportSize({width:1600,height:900});await p.evaluate(()=>document.documentElement.style.zoom='1.25');await open(p,'/dos');await p.evaluate(()=>document.documentElement.style.zoom='1.25');await seek(p,4);assert(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));await shot(p,'zoom-125-dos');await p.evaluate(()=>document.documentElement.style.zoom='');await p.close()
}
async function playback(){await Promise.all(routes.map(async(route,i)=>{const p=await newPage();await open(p,route);await p.getByLabel('回放速度').selectOption(i?'3':'1.5');await p.evaluate(()=>{window.played=[];window.observer=setInterval(()=>{const s=window.__v25Store();if(s.index>=0&&!window.played.includes(s.current.global_index))window.played.push(s.current.global_index)},10)});await p.getByTestId('play').click();await p.waitForFunction(()=>window.__v25Store().completed,{},{timeout:210000});const played=await p.evaluate(()=>{clearInterval(window.observer);return window.played});assert.deepEqual(played,(i?records.slice((i-1)*20,i*20):records).map(r=>r.global_index));assert.equal(await p.getByTestId('play').innerText(),'已完成');assert(await p.getByTestId('play').isDisabled());const final=await state(p);await p.evaluate(()=>window.__v25Store().play());assert.deepEqual(await state(p),final);await shot(p,`completed-${i}`);checks.push({route,played,result:'PASS'});await p.close()}))}
async function controls(){const p=await newPage();await open(p,'/');await seek(p,44);await p.getByLabel('回放速度').selectOption('4');const original=await state(p);for(let i=1;i<routes.length;i++){await p.locator(`nav a[href="${routes[i]}"]`).click();await p.waitForURL('**'+routes[i]);await p.waitForFunction(()=>window.__v25Store()?.verified&&window.__v25Store()?.records.length===20);assert.equal((await state(p)).index,0);assert.equal((await state(p)).seconds,6);for(const phase of ['正常通信','攻击发生','防护生效','停止攻击与恢复']){await p.getByRole('button',{name:phase,exact:true}).click();const s=await state(p);assert.equal(s.current.family_index,{正常通信:1,攻击发生:5,防护生效:11,停止攻击与恢复:17}[phase]);assert(s.playing);assert(s.progress<.1);await p.getByTestId('play').click();await p.getByLabel('本条仿真进度').fill('1');await inspect(p,s.current)}await p.getByRole('button',{name:'正常通信',exact:true}).click();await p.getByLabel('回放速度').selectOption('3');await p.waitForTimeout(250);await p.getByTestId('play').focus();await p.keyboard.press('Space');const paused=await state(p);await p.waitForTimeout(3200);assert.deepEqual(await state(p),paused);await p.evaluate(()=>{window.retired=window.__v25Store()});await p.getByTestId('play').click();await p.locator('nav a[href="/"]').click();await p.waitForFunction(()=>window.__v25Store()?.records.length===100);await p.waitForTimeout(3200);assert.equal(await p.evaluate(()=>window.retired.playing),false);assert.deepEqual(await state(p),original);checks.push({route:routes[i],phaseNavigation:true,pause:true,routeIsolation:true,result:'PASS'})}
 await open(p,'/dos');for(const seconds of [3,5,6,8,10]){await seek(p,0,false);await p.getByLabel('回放速度').selectOption(String(seconds));const start=Date.now();await p.getByTestId('play').click();await p.waitForFunction(()=>window.__v25Store().index===1,{},{timeout:(seconds+4)*1000});const elapsed=Date.now()-start;assert(elapsed>=seconds*1000-100&&elapsed<seconds*1000+3500);await p.getByTestId('play').click();checks.push({seconds,elapsed,result:'PASS'})}await p.reload({waitUntil:'networkidle'});assert.equal((await state(p)).index,0);assert.equal((await state(p)).seconds,6);await p.close()
}
async function tamper(){for(const name of ['records.json','dos.json']){const p=await newPage();await p.route('**/waypoint-offline/v1/'+name,route=>route.fulfill({status:200,contentType:'application/json',body:fs.readFileSync(path.join(data,name),'utf8').replace('TASK_ACTIVATED','BAD_EVENT')}));await p.goto(baseURL+'/dos');await p.getByRole('alert').waitFor();assert(await p.getByTestId('play').isDisabled());assert.match(await p.getByRole('alert').innerText(),/SHA-256/);await shot(p,'tamper-'+name);checks.push({tamper:name,result:'PASS'});await p.close()}}
async function motion(){
 const p=await newPage();
 for(let route=1;route<routes.length;route++){
  await open(p,routes[route]);
  for(const index of [4,10,11,19]){
   await seek(p,index);await p.getByLabel('本条仿真进度').fill('0');
   await p.getByTestId('play').click();
   const samples=[];
   for(let frame=0;frame<12;frame++){
    await p.waitForTimeout(400);
    const observed=await p.evaluate(()=>{const s=window.__v25Store(),svg=document.querySelector('[data-testid=waypoint-map]');return {progress:s.progress,record:s.current.global_index,time:Number(svg.dataset.simTime),nodes:[...svg.querySelectorAll('[data-node]')].map(g=>({id:g.dataset.node,position:g.dataset.position.split(',').map(Number),status:g.dataset.motionState,display:g.dataset.displayPositionXy.split(',').map(Number),heading:Number(g.querySelector('.drone-glyph').dataset.heading),size:Number(g.querySelector('.drone-glyph').getAttribute('width'))*Math.hypot(g.getScreenCTM().a,g.getScreenCTM().b)})),title:document.querySelector('[data-testid=current-action]').textContent}});
    for(const n of observed.nodes)assert(Math.abs(n.size-40)<.7);
    samples.push(observed);
    if([0,5,11].includes(frame))await shot(p,`motion-${route}-${index}-${frame}`);
   }
   await p.getByTestId('play').click();
   const paused=await state(p);await p.waitForTimeout(150);assert.deepEqual(await state(p),paused);
   for(const id of [2,3]){const held=samples.flatMap(s=>s.nodes.filter(n=>Number(n.id)===id&&['HOLDING','DOS_HOLDING'].includes(n.status)));if(held.length>1)held.forEach(n=>{assert.deepEqual(n.position,held[0].position);assert.deepEqual(n.display,held[0].display);assert.equal(n.heading,held[0].heading)})}
   checks.push({route:routes[route],index,samples,result:'PASS'});
  }
 }
 await p.close()
}
async function interaction(){
 const p=await newPage();
 for(let i=0;i<routes.length;i++){
  await open(p,routes[i]);await seek(p,i?10:70);
  const before=await state(p),nodes=await p.locator('[data-testid=waypoint-map] [data-node]').evaluateAll(es=>es.map(e=>e.dataset.position));
  await p.getByRole('button',{name:'局部放大',exact:true}).click();await p.waitForTimeout(120);
  for(const size of await p.locator('[data-testid=waypoint-map] .drone-glyph').evaluateAll(es=>es.map(e=>Number(e.getAttribute('width'))*Math.hypot(e.parentElement.getScreenCTM().a,e.parentElement.getScreenCTM().b))))assert(Math.abs(size-40)<.7);
  assert.deepEqual(await state(p),before);assert.deepEqual(await p.locator('[data-testid=waypoint-map] [data-node]').evaluateAll(es=>es.map(e=>e.dataset.position)),nodes);
  await p.getByRole('button',{name:'复位全景',exact:true}).click();await p.getByTestId('fleet-toggle').click();
  await p.getByTestId('cluster-canvas').locator('[role=button]').first().focus();await p.keyboard.press('Enter');assert(await p.getByTestId('waypoint-map').isVisible());assert.deepEqual(await state(p),before);
  await p.getByLabel('本条仿真进度').fill('0');assert.equal((await state(p)).progress,0);await p.getByLabel('本条仿真进度').focus();await p.keyboard.press('End');assert.equal((await state(p)).progress,1);
  await p.getByTestId('play').click();await p.getByTestId('fleet-toggle').click();await p.waitForTimeout(400);await p.getByTestId('fleet-toggle').click();await p.getByTestId('play').click();assert((await state(p)).progress>0);assert(await p.getByTestId('waypoint-map').isVisible());
  checks.push({route:routes[i],zoomTruePosition:true,fixed40px:true,keyboardClusterReturn:true,scrubKeyboard:true,switchDuringPlayback:true,result:'PASS'});
 }
 await p.close()
}
// V25.1: derive expected current state independently from immutable source samples.
function expected(r,progress){
 const at=r.before.sim_time+(r.after.sim_time-r.before.sim_time)*progress,run=runs[r.source_run_id]
 if(progress===0)return {at,nodes:Object.fromEntries(Object.entries(r.before.nodes).map(([id,n])=>[id,{position:n.position,status:n.current_task_status,waypoint:n.current_waypoint}]))}
 const samples=run.trajectories[r.trajectory_ref],a=samples.filter(s=>s.sim_time<=at+1e-9).at(-1),b=samples.find(s=>s.sim_time>at+1e-9)
 const f=b?(at-a.sim_time)/(b.sim_time-a.sim_time):0
 return {at,nodes:Object.fromEntries(Object.entries(a.nodes).map(([id,n])=>[id,{...n,position:n.position.map((v,j)=>b&&n.status==='EXECUTING'?v+(b.nodes[id].position[j]-v)*f:v)}]))}
}
async function truth(p,r,progress){
 const e=expected(r,progress),s=await state(p);assert.deepEqual(s.current,r);assert.equal(s.progress,progress);assert(!s.playing)
 const actual=await p.getByTestId('waypoint-map').evaluate(svg=>({time:Number(svg.dataset.simTime),active:svg.dataset.activeWaypoint??null,nodes:[...svg.querySelectorAll('[data-node]')].map(g=>({id:g.dataset.node,position:g.dataset.position.split(',').map(Number),state:g.dataset.motionState}))}))
 assert(Math.abs(actual.time-e.at)<1e-8)
 for(const n of actual.nodes){assert.equal(n.state,e.nodes[n.id].status);n.position.forEach((v,j)=>assert(Math.abs(v-e.nodes[n.id].position[j])<1e-8,`${r.global_index} ${progress} node${n.id}`))}
 const rx=e.nodes[String(r.receiver_id)];assert.equal(actual.active,rx.status==='DOS_HOLDING'?null:rx.waypoint)
 const events=runs[r.source_run_id].events.filter(x=>x.sim_time<=e.at+1e-9&&!(progress===0&&r.event_ids.includes(x.event_id)))
 const final=events.some(x=>x.emission_id===r.emission_id&&['PACKET_ACCEPTED','PACKET_REJECTED','TASK_SUPPRESSED','BUSINESS_BLOCKED','DOS_BUSINESS_BLOCKED'].includes(x.event_type))
 assert.equal(await p.getByTestId('business-summary').getAttribute('data-decision'),final?r.receive_status:'IN_FLIGHT')
 const types=await p.locator('[data-testid=event-timeline] li').evaluateAll(es=>es.map(e=>e.dataset.eventType))
 assert(types.every(t=>events.some(x=>x.event_type===t&&r.event_ids.includes(x.event_id))),'Future event visible')
 if(progress===0)assert.equal(types.length,0)
 return actual
}
async function samples(){
 const p=await newPage()
 for(let route=0;route<routes.length;route++){
  await open(p,routes[route]);const list=route?records.slice((route-1)*20,route*20):records
  for(let i=0;i<list.length;i++){
   await seek(p,i,false);const observed=[]
   for(const progress of [0,.25,.5,.75,1]){
    await p.getByLabel('本条仿真进度').fill(String(progress));observed.push({progress,...await truth(p,list[i],progress)})
    if(route&&[4,10,11,19].includes(i))await shot(p,`samples-${route}-${i}-${progress*100}`)
   }
   checks.push({route:routes[route],record:list[i].global_index,observed,result:'PASS'})
  }
 }
 await p.close()
}
async function navigation(){
 const p=await newPage()
 for(let route=0;route<routes.length;route++){
  await open(p,routes[route]);const count=route?20:100
  assert.equal(await p.getByRole('tab',{name:route?'当前报文与证据':/条报文队列/}).getAttribute('aria-selected'),'true')
  assert.equal(await p.getByTestId('play').innerText(),'开始播放')
  await p.getByRole('button',{name:'下一条',exact:true}).click();assert.equal((await state(p)).index,1);await truth(p,(await state(p)).current,0)
  await p.getByRole('button',{name:'上一条',exact:true}).click();assert.equal((await state(p)).index,0);assert(await p.getByRole('button',{name:'上一条',exact:true}).isDisabled())
  for(const i of route?[0,4,10,16,19]:[0,19,20,39,40,59,60,79,80,99]){
   await seek(p,i,false);await truth(p,(await state(p)).current,0)
   const before=await state(p);await p.getByRole('tab',{name:/条报文队列/}).click();assert.deepEqual(await state(p),before)
   const visible=await p.locator('.wp-packet.current').evaluate(e=>{const a=e.getBoundingClientRect(),b=e.parentElement.getBoundingClientRect();return a.top>=b.top-1&&a.bottom<=b.bottom+1});assert(visible)
   await p.getByRole('tab',{name:'当前报文与证据',exact:true}).click();assert.deepEqual(await state(p),before)
  }
  assert(await p.getByRole('button',{name:'下一条',exact:true}).isDisabled());await p.getByLabel('本条仿真进度').fill('1')
  assert.equal(await p.getByTestId('play').innerText(),'已完成');assert(await p.getByTestId('play').isDisabled())
  const done=await state(p);await p.evaluate(()=>window.__v25Store().play());assert.deepEqual(await state(p),done)
  await p.getByRole('button',{name:'重新播放',exact:true}).click();assert.equal((await state(p)).index,0);assert((await state(p)).playing)
  await p.waitForTimeout(200);await p.getByTestId('play').click();const paused=await state(p);await p.waitForTimeout(200);assert.deepEqual(await state(p),paused)
  await p.getByRole('button',{name:'下一条',exact:true}).click();assert.equal((await state(p)).index,1);await truth(p,(await state(p)).current,0)
  const family=route?undefined:'DOS';if(family){await p.getByLabel('阶段攻击类别').selectOption(family);assert.equal((await state(p)).index,40);await truth(p,records[40],0)}
  for(const phase of ['正常通信','攻击发生','防护生效','停止攻击与恢复']){
   // Observe the committed 0% DOM before the first production interval fires.
   await p.evaluate(()=>{window.startStates=[];window.startObserver=new MutationObserver(()=>{const s=window.__v25Store();if(s.progress===0)window.startStates.push({index:s.index,progress:s.progress,time:Number(document.querySelector('[data-testid=waypoint-map]').dataset.simTime),decision:document.querySelector('[data-testid=business-summary]').dataset.decision})});window.startObserver.observe(document.querySelector('.waypoint-overview'),{subtree:true,attributes:true,childList:true,characterData:true})})
   await p.getByRole('button',{name:phase,exact:true}).click();await p.waitForTimeout(160)
   const playing=await state(p);assert(playing.playing);assert(playing.progress>0&&playing.progress<.2);assert.equal(playing.current.family_index,{正常通信:1,攻击发生:5,防护生效:11,停止攻击与恢复:17}[phase])
   const starts=await p.evaluate(()=>{window.startObserver.disconnect();return window.startStates})
   assert(starts.some(x=>x.index===playing.index&&x.time===playing.current.before.sim_time&&x.decision==='IN_FLIGHT'),'Stage 0% was not rendered')
   await p.getByTestId('play').click();checks.push({route:routes[route],phase,starts,playingProgress:playing.progress,result:'PASS'})
  }
  await p.evaluate(()=>{const buttons=[...document.querySelectorAll('.wp-stage-nav button')];buttons[1].click();buttons[2].click();buttons[3].click()})
  await p.waitForTimeout(300);let s=await state(p);assert.equal(s.current.family_index,17);assert(s.progress>.01&&s.progress<.15)
  await p.getByRole('button',{name:'停止攻击与恢复',exact:true}).click();await p.waitForTimeout(100);s=await state(p);assert(s.progress<.06)
  await p.getByTestId('play').click();const stopped=await state(p);await p.waitForTimeout(200);assert.deepEqual(await state(p),stopped)
  await shot(p,`navigation-${route}`);checks.push({route:routes[route],count,defaults:true,bounds:true,queueVisible:true,tabIsolation:true,completedButton:true,explicitRestart:true,rapidStages:true,result:'PASS'})
 }
 await p.close()
}
async function flow(){
 const p=await newPage(1366,900);await open(p,'/');await shot(p,'overview-default-queue-1366')
 await p.getByTestId('play').focus();await p.keyboard.press('Space');await p.waitForTimeout(200)
 await p.getByLabel('阶段攻击类别').selectOption('REPLAY');await truth(p,records[80],0)
 await p.getByRole('button',{name:'攻击发生',exact:true}).click();await p.waitForTimeout(500);await p.getByTestId('play').click()
 const saved=await state(p);await p.getByRole('tab',{name:'当前报文与证据',exact:true}).click();assert.deepEqual(await state(p),saved)
 await p.getByRole('tab',{name:/条报文队列/}).click();assert.deepEqual(await state(p),saved)
 await p.locator('.wp-packet[data-index="90"]').click();await truth(p,records[90],0)
 await p.getByTestId('play').click();await p.waitForTimeout(300);await p.getByTestId('play').click()
 await p.getByLabel('回放速度').selectOption('1.5');await p.getByRole('button',{name:'重新播放',exact:true}).click()
 const seen=[]
 while(!(await state(p)).completed){
  const s=await state(p)
  if(!seen.includes(s.index)){
   await p.waitForTimeout(60)
   const visible=await p.locator('.wp-packet.current').evaluate(e=>{const a=e.getBoundingClientRect(),b=e.parentElement.getBoundingClientRect();return a.top>=b.top-1&&a.bottom<=b.bottom+1})
   assert(visible,`Playing queue row ${s.index+1} not visible`);seen.push(s.index)
   if([0,19,20,39,40,59,60,79,80,99].includes(s.index))await shot(p,`scroll-${s.index+1}`)
  }
  await p.waitForTimeout(50)
 }
 assert.deepEqual(seen,Array.from({length:100},(_,i)=>i));assert.equal(await p.getByTestId('play').innerText(),'已完成');await shot(p,'flow-completed')
 await p.getByRole('button',{name:'重新播放',exact:true}).click();await p.waitForTimeout(200);await p.getByTestId('play').click();const paused=await state(p)
 await p.locator('nav a[href="/eavesdropping"]').click();await p.waitForFunction(()=>window.__v25Store()?.records.length===20)
 assert.equal((await state(p)).index,0);assert.equal((await state(p)).seconds,6)
 await p.locator('nav a[href="/"]').click();await p.waitForFunction(()=>window.__v25Store()?.records.length===100);assert.deepEqual(await state(p),paused)
 await p.reload({waitUntil:'networkidle'});await p.waitForFunction(()=>window.__v25Store()?.verified);assert.equal((await state(p)).index,0);assert.equal(await p.getByRole('tab',{name:/条报文队列/}).getAttribute('aria-selected'),'true')
 checks.push({userFlow:true,all100QueueRowsVisible:seen.map(i=>i+1),keyboard:true,tabState:true,routeState:true,refresh:true,result:'PASS'});await p.close()
}
async function layout(){
 const p=await newPage(),anchor={A:[150,250],B:[380,80],X:[610,250],C:[380,420]};
 const distance=(a,b)=>Math.hypot(...a.map((v,i)=>v-b[i]));
 async function capture(){return p.getByTestId('waypoint-map').evaluate(svg=>({time:Number(svg.dataset.simTime),nodes:[...svg.querySelectorAll('[data-node]')].map(g=>({id:g.dataset.node,source:g.dataset.sourcePositionXyz.split(',').map(Number),point:g.dataset.displayPositionXy.split(',').map(Number),heading:Number(g.querySelector('.drone-glyph').dataset.heading),state:g.dataset.motionState,transform:g.querySelector('.airframe').getAttribute('transform'),size:Number(g.querySelector('.drone-glyph').getAttribute('width'))*Math.hypot(g.getScreenCTM().a,g.getScreenCTM().b)})),trail:svg.querySelector('[data-testid=receiver-trail]').getAttribute('points')}))}
 const stored=new Map();
 for(let route=0;route<routes.length;route++){
  await open(p,routes[route]);const initial=await capture(),config=(await state(p)).config;
  for(const [role,xy] of [['sender',[90,75]],['attacker',[665,425]],['receiver',[380,250]]])assert(distance(initial.nodes.find(n=>+n.id===config[role]).point,xy)<1e-7);
  await shot(p,`v26-initial-${route}`);await cluster(p,`v26-fleet-${route}`);
  const list=route?records.slice((route-1)*20,route*20):records;
  for(let i=0;i<list.length;i++){
   await seek(p,i,false);const r=list[i];
   for(const progress of [0,.25,.5,.75,1]){
    await p.getByLabel('本条仿真进度').fill(String(progress));const s=await capture(),key=`${r.global_index}-${progress}`;
    if(stored.has(key))assert.deepEqual(s,stored.get(key),'overview and child schematic mismatch');else stored.set(key,s);
    for(const n of s.nodes){assert(Math.abs(n.size-40)<.7);assert(!n.transform.includes('scale'));assert(n.point.every(Number.isFinite));if(progress===0)assert.deepEqual(n.source,r.before.nodes[n.id].position);if(progress===1)assert.deepEqual(n.source,r.after.nodes[n.id].position)}
    const trail=s.trail.trim().split(/\s+/).at(-1).split(',').map(Number),rx=s.nodes.find(n=>+n.id===r.receiver_id);assert(distance(trail,rx.point)<1e-7);
    if(progress===1&&r.task_status==='COMPLETED')assert(distance(rx.point,anchor[r.new_active_waypoint])<1e-7);
    if(route&&[0,4,10,11,19].includes(i)&&[0,.5,1].includes(progress))await shot(p,`v26-action-${route}-${i}-${progress}`);
    checks.push({route,record:r.global_index,progress,...s,result:'PASS'});
   }
  }
  await seek(p,route?10:70,false);await p.getByLabel('本条仿真进度').fill('0.5');const before=await capture();await p.reload();await p.waitForFunction(()=>window.__v25Store()?.verified);await seek(p,route?10:70,false);await p.getByLabel('本条仿真进度').fill('0.5');assert.deepEqual(await capture(),before);
 }
 // Exercise the real SVG component at all headings, without altering data or
 // recorded flight. These screenshots are explicitly isolated icon pose checks.
 await open(p,'/');
 for(const angle of [0,45,90,135,180,225,270,315]){
  await p.locator('[data-node="3"] .drone-glyph').evaluate((svg,angle)=>{let found=false;function walk(v){if(!v||found)return;if(v.component){if(v.component.type.__name==='DroneGlyph'&&v.component.subTree.el===svg){v.component.props.headingDeg=angle;found=true;return}walk(v.component.subTree)}if(Array.isArray(v.children))v.children.forEach(walk)}walk(document.querySelector('#app').__vue_app__._container._vnode);if(!found)throw Error('Glyph component not found')},angle);await p.waitForTimeout(60);
  const shape=await p.locator('[data-node="3"] .drone-glyph').evaluate(svg=>{const g=svg.querySelector('.airframe'),m=g.transform.baseVal.consolidate().matrix;return {angle:Number(svg.dataset.heading),scale:Math.hypot(m.a,m.b),rotors:[...g.querySelectorAll('.rotor-ring')].map(c=>{const pt=svg.createSVGPoint(),transform=c.parentElement.transform.baseVal.consolidate().matrix;pt.x=transform.e;pt.y=transform.f;const q=pt.matrixTransform(m);return [q.x,q.y,c.r.baseVal.value]})}});
  assert.equal(shape.angle,angle);assert(Math.abs(shape.scale-1)<1e-9);assert.equal(shape.rotors.length,4);for(const [x,y,r] of shape.rotors){assert(Math.abs(x)+r+1.2<37);assert(Math.abs(y)+r+1.2<37)}await shot(p,`v26-icon-pose-${angle}`);
 }
 await p.close();
}

try{if(mode==='layout')await layout();else if(mode==='matrix')await matrix();else if(mode==='playback')await playback();else if(mode==='controls')await controls();else if(mode==='tamper')await tamper();else if(mode==='motion')await motion();else if(mode==='interaction')await interaction();else if(mode==='samples')await samples();else if(mode==='navigation')await navigation();else if(mode==='flow')await flow();else throw Error('Unknown mode');assert.deepEqual(requests.filter(r=>new URL(r.url).pathname.startsWith('/api/')),[]);assert.deepEqual(errors,[]);fs.writeFileSync(path.join(out,mode+'-results.json'),JSON.stringify({result:'PASS',mode,environment,checks,requests,errors,backend:'NOT_STARTED'},null,2))}
catch(e){for(const p of browser.contexts().flatMap(c=>c.pages()))await shot(p,mode+'-failure').catch(()=>{});fs.writeFileSync(path.join(out,mode+'-failure.json'),JSON.stringify({error:String(e),checks,requests,errors},null,2));throw e}
finally{await browser.close()}
