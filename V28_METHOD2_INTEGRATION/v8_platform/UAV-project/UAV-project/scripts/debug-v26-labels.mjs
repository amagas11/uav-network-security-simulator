import {chromium} from 'playwright-core'
const b=await chromium.launch({executablePath:'C:/Program Files/Google/Chrome/Application/chrome.exe',headless:true})
try{const p=await b.newPage({viewport:{width:1366,height:900}});await p.goto('http://127.0.0.1:4192/');await p.getByTestId('play').waitFor();await p.waitForTimeout(1000);console.log(JSON.stringify(await p.getByTestId('waypoint-map').evaluate(svg=>{
 const rect=e=>{const r=e.getBoundingClientRect();return {x:r.x,y:r.y,w:r.width,h:r.height}};
 const labels=[...svg.querySelectorAll('[data-label]')].map(g=>({id:g.dataset.label,...rect(g.querySelector('rect'))})),nodes=[...svg.querySelectorAll('[data-node]')].map(g=>({id:g.dataset.node,point:g.dataset.displayPositionXy,...rect(g.querySelector('.drone-glyph'))}));
 return {labels,nodes,overlaps:labels.flatMap(a=>nodes.filter(b=>a.x+a.w>b.x&&b.x+b.w>a.x&&a.y+a.h>b.y&&b.y+b.h>a.y).map(b=>[a,b]))}
}),null,2))}finally{await b.close()}
