import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import {chromium} from 'playwright-core'
const output=path.resolve(import.meta.dirname,'../../../../verification/browser')
const browser=await chromium.launch({executablePath:process.env.CHROME_PATH||'C:/Program Files/Google/Chrome/Application/chrome.exe',headless:true})
const page=await browser.newPage()
const checked=[]
try{
  await page.goto('http://127.0.0.1:4188/',{waitUntil:'networkidle'})
  await page.waitForSelector('.wp-packet')
  for(const [width,height] of [[1366,900],[1600,900],[1920,1080]]){
    await page.setViewportSize({width,height})
    for(const base of [0,20,40,60,80])for(const offset of [0,4,5,10,11,16,19]){
      const i=base+offset
      await page.locator(`.wp-packet[data-index="${i}"]`).click()
      await page.waitForTimeout(30)
      const rect=await page.locator('.wp-packet.current').boundingBox(),list=await page.locator('.wp-list').boundingBox()
      assert(rect.y>=list.y-1&&rect.y+rect.height<=list.y+list.height+1)
      assert.equal(await page.locator('[data-active=true]').count(),1)
      const map=await page.locator('.flight-map').boundingBox()
      assert(map.width>=450&&map.height>=280)
      assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth))
      const end=await page.evaluate(()=>{const s=document.querySelector('#app').__vue_app__.config.globalProperties.$pinia._s.get('offlinePlayback');return {target:s.current.new_active_waypoint,position:s.current.after.nodes[String(s.current.receiver_id)].position.join(',')}})
      assert.equal(await page.locator('[data-testid=waypoint-map]').getAttribute('data-active-waypoint'),end.target)
      assert.equal(await page.locator('[data-node="3"]').getAttribute('data-position'),end.position)
      await page.screenshot({path:path.join(output,`record-${String(i+1).padStart(3,'0')}-${width}.png`),fullPage:true})
      checked.push({index:i+1,width,height,target:end.target})
    }
  }
  fs.writeFileSync(path.join(output,'visual-results.json'),JSON.stringify({result:'PASS',checked,assertions:'105 viewports; active target, exact backend end position, current row visible, map size, no horizontal overflow'},null,2))
}finally{await browser.close()}
