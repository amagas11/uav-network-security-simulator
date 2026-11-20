// Focused text/label regression against immutable V26 records; production Chrome.
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import {chromium} from 'playwright-core'
const root=process.cwd(),data=path.join(root,'public/waypoint-offline/v1')
const read=n=>JSON.parse(fs.readFileSync(path.join(data,n),'utf8'))
const records=read('records.json'),manifest=read('manifest.json'),runs=Object.fromEntries(manifest.source_runs.map(s=>[s.run_id,read(s.file)]))
const url=process.env.WAYPOINT_PREVIEW_URL||'http://127.0.0.1:4192',out=process.env.V261_EVIDENCE
assert(out);fs.mkdirSync(out,{recursive:true})
const browser=await chromium.launch({executablePath:'C:/Program Files/Google/Chrome/Application/chrome.exe',headless:true})
const checks=[],errors=[],requests=[],mPoints=new Map(),sameRecord=new Map()
const routes=['/','/spoofing','/fdi','/dos','/eavesdropping','/replay']
const near=(a,b)=>assert(a.length===b.length&&a.every((v,i)=>Math.abs(v-b[i])<1e-7),`${a} != ${b}`)
const overlap=(a,b,gap=.5)=>a.x+a.w>b.x+gap&&b.x+b.w>a.x+gap&&a.y+a.h>b.y+gap&&b.y+b.h>a.y+gap
let failure,p
try{
 p=await browser.newPage()
 p.on('pageerror',e=>errors.push(String(e)));p.on('console',m=>{if(m.type()==='error')errors.push(m.text())});p.on('request',r=>requests.push({url:r.url(),method:r.method()}))
 await p.addInitScript(()=>{window.store=()=>{let found;function walk(v){if(!v||found)return;if(v.component){if(v.component.type.__name==='WaypointOverview'){found=v.component.exposed.store;return}walk(v.component.subTree)}if(Array.isArray(v.children))v.children.forEach(walk)}walk(document.querySelector('#app')?.__vue_app__?._container?._vnode);return found}})
 for(const width of [1366,1600,1920]){
  await p.setViewportSize({width,height:width===1920?1080:900})
  for(let route=0;route<routes.length;route++){
   await p.goto(url+routes[route],{waitUntil:'networkidle'});await p.waitForFunction(()=>window.store()?.verified)
   const list=route?records.slice((route-1)*20,route*20):records
   const indices=route?[0,4,10,19]:[0,4,10,19,24,30,39,40,44,50,59,60,64,70,79,84,90,99]
   for(const index of indices){
    const r=list[index],run=runs[r.source_run_id],rx=String(run.config.receiver),att=String(run.config.attacker)
    await p.getByRole('tab',{name:/条报文队列/}).click();await p.locator(`.wp-packet[data-index="${index}"]`).click()
    for(const progress of [0,.25,.5,1]){
     await p.getByLabel('本条仿真进度').fill(String(progress));await p.waitForTimeout(30)
     const a=await p.getByTestId('waypoint-map').evaluate(svg=>{
      const rect=e=>{const b=e.getBoundingClientRect();return {x:b.x,y:b.y,w:b.width,h:b.height}}
      return {time:Number(svg.dataset.simTime),text:svg.textContent,map:rect(svg),
       nodes:[...svg.querySelectorAll('[data-node]')].map(g=>({id:g.dataset.node,status:g.dataset.motionState,source:g.dataset.position.split(',').map(Number),display:g.dataset.displayPositionXy.split(',').map(Number),body:rect(g.querySelector('.drone-glyph'))})),
       labels:[...svg.querySelectorAll('[data-label]')].map(g=>({id:g.dataset.label,lines:[...g.querySelectorAll('text')].map(t=>t.textContent),box:rect(g.querySelector('rect')),textBoxes:[...g.querySelectorAll('text')].map(rect),anchor:[Number(g.querySelector('line').getAttribute('x1')),Number(g.querySelector('line').getAttribute('y1'))],baseline:g.querySelector('text').getAttribute('dominant-baseline')})),
       // Parse the original double-precision transform attribute, not SVGMatrix's float32 copy.
       m:svg.querySelector('[data-testid=dos-hold-point]')?{xy:svg.querySelector('[data-testid=dos-hold-point]').getAttribute('transform').slice(10,-1).trim().split(/\s+/).map(Number),box:rect(svg.querySelector('[data-testid=dos-hold-point] circle'))}:null,
       trail:svg.querySelector('[data-testid=receiver-trail]').getAttribute('points')}
     })
     assert(!/Ⅱ HOLD · 旧A暂停|Ⅱ HOLD · 人工停止|原停止事件映射|正在悬停 · 不是航点/.test(a.text))
     const events=run.events.filter(e=>e.sim_time<=a.time+1e-9&&!(progress===0&&r.event_ids.includes(e.event_id)))
     const holdEvent=events.find(e=>e.event_type==='DOS_HOLD_ENTERED'),stop=events.find(e=>e.event_type==='OPERATOR_STOP_FOLLOW'&&Number(e.target_uav_id)===Number(att))
     const receiver=a.nodes.find(n=>n.id===rx),listener=a.nodes.find(n=>n.id===att),rxLabel=a.labels.find(l=>l.id===`uav-${rx}`),attLabel=a.labels.find(l=>l.id===`uav-${att}`)
     if(progress===0||progress===1){const snapshot=progress===0?r.before:r.after;for(const n of a.nodes){near(n.source,snapshot.nodes[n.id].position);assert.equal(n.status,snapshot.nodes[n.id].current_task_status)}}
     if(receiver.status==='DOS_HOLDING'){
      assert(holdEvent);assert.deepEqual(rxLabel.lines,[`UAV${rx.padStart(2,'0')} · 中途悬停`]);assert(Math.abs(rxLabel.box.h-24)<.8);assert.equal(rxLabel.baseline,'central')
      near(receiver.display,a.m.xy)
     }else assert(!rxLabel.lines[0].includes('中途悬停'))
     assert.equal(!!a.m,!!holdEvent)
     if(a.m){
      assert.deepEqual(a.labels.find(l=>l.id==='dos-M').lines,['中途悬停位置M',receiver.status==='DOS_HOLDING'?'正在悬停':'此前悬停位置'])
      const previous=mPoints.get(run.run_id);if(previous)near(a.m.xy,previous);else mPoints.set(run.run_id,a.m.xy)
      for(const l of a.labels)assert(!overlap(l.box,a.m.box,1),`Label ${l.id} covers M: record ${r.global_index}, progress ${progress}, width ${width}`)
     }
     if(run.config.family==='EAVESDROPPING'){
      if(listener.status==='HOLDING'){assert(stop);assert.deepEqual(attLabel.lines,[`UAV${att.padStart(2,'0')} · 原地悬停`,'人工停止跟随'])}
      else assert(!attLabel.lines.includes('人工停止跟随'))
      if(!stop)assert(!a.text.includes('人工停止跟随'))
     }
     for(const l of a.labels){
      assert.equal(l.lines.length,l.id===`uav-${rx}`&&receiver.status==='DOS_HOLDING'?1:2)
      assert(Math.abs(l.box.h-(l.lines.length===1?24:40))<.8)
      assert(l.box.x>=a.map.x-1&&l.box.y>=a.map.y-1&&l.box.x+l.box.w<=a.map.x+a.map.w+1&&l.box.y+l.box.h<=a.map.y+a.map.h+1,'Clipped label')
      for(const n of a.nodes)assert(!overlap(l.box,n.body,1),'Label covers UAV')
      for(const t of l.textBoxes)assert(t.x>=l.box.x-1&&t.x+t.w<=l.box.x+l.box.w+1&&t.y>=l.box.y-1&&t.y+t.h<=l.box.y+l.box.h+1,'Text outside label')
      if(l.lines.length===1)assert(Math.abs(l.textBoxes[0].y+l.textBoxes[0].h/2-l.box.y-l.box.h/2)<2,'Single line not centered')
      if(l.id.startsWith('uav-'))near(l.anchor,a.nodes.find(n=>`uav-${n.id}`===l.id).display)
     }
     for(let i=0;i<a.labels.length;i++)for(let j=i+1;j<a.labels.length;j++)assert(!overlap(a.labels[i].box,a.labels[j].box),'Label overlap')
     const key=`${r.global_index}/${progress}`,stable={nodes:a.nodes.map(({body,...n})=>n),labels:a.labels.map(({id,lines,anchor})=>({id,lines,anchor})),m:a.m?.xy,trail:a.trail,time:a.time}
     if(sameRecord.has(key))assert.deepEqual(stable,sameRecord.get(key),'Overview/subpage state differs');else sameRecord.set(key,stable)
     checks.push({width,route:routes[route],record:r.global_index,progress,time:a.time,labels:stable.labels,result:'PASS'})
     if(progress===1&&route){await p.evaluate(()=>scrollTo(0,0));await p.screenshot({path:path.join(out,`${width}-${run.config.family}-${String(r.family_index).padStart(2,'0')}.png`),fullPage:true})}
    }
   }
   // Zoom/reset must retain task/display data and line-count-dependent height.
   if(route===0||route===3){await p.getByRole('tab',{name:/条报文队列/}).click();await p.locator(`.wp-packet[data-index="${route===0?44:4}"]`).click();await p.getByLabel('本条仿真进度').fill('1');await p.waitForTimeout(40)}
   const before=await p.locator('[data-testid=waypoint-map] [data-node]').evaluateAll(es=>es.map(e=>e.dataset.displayPositionXy))
   await p.getByRole('button',{name:'局部放大',exact:true}).click();await p.waitForTimeout(100)
   for(const l of await p.locator('[data-testid=waypoint-map] [data-label]').evaluateAll(es=>es.map(e=>({h:e.querySelector('rect').getBoundingClientRect().height,lines:e.querySelectorAll('text').length}))))assert(Math.abs(l.h-(l.lines===1?24:40))<.8)
   await p.getByRole('button',{name:'复位全景',exact:true}).click();await p.waitForTimeout(100)
   assert.deepEqual(await p.locator('[data-testid=waypoint-map] [data-node]').evaluateAll(es=>es.map(e=>e.dataset.displayPositionXy)),before)
  }
 }
 assert.equal(errors.length,0,JSON.stringify(errors));assert(!requests.some(r=>new URL(r.url).pathname.startsWith('/api/')))
}catch(e){failure=String(e.stack||e);if(p)await p.screenshot({path:path.join(out,'failure.png'),fullPage:true})}finally{
 fs.writeFileSync(path.join(out,'labels-results.json'),JSON.stringify({result:failure?'FAIL':'PASS',chrome:await browser.version(),checks,errors,requests,failure},null,2));await browser.close()
}
if(failure)throw Error(failure)
console.log('PASS',checks.length,'real-record label checkpoints; six routes; three resolutions; no API')
