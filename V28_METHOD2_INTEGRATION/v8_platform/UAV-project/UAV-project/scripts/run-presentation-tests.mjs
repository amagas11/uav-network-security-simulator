// Compile test-only copies using the existing TypeScript dependency. No Node
// native .ts loader/experimental flag, and no changes to production sources.
import fs from 'node:fs'
import path from 'node:path'
import {fileURLToPath} from 'node:url'
import {spawnSync} from 'node:child_process'
import ts from 'typescript'
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..')
const cache=path.join(root,'node_modules','.cache');fs.mkdirSync(cache,{recursive:true})
const temp=fs.mkdtempSync(path.join(cache,'waypoint-tests-'))
try{
  for(const name of ['types/waypoint','utils/waypointPresentation','utils/waypointScene','utils/offlineIntegrity','utils/waypointPlayback','utils/waypointPresentationLayout','utils/method2Integrity','utils/rffPresentation']){
    const input=fs.readFileSync(path.join(root,'src',name+'.ts'),'utf8')
    let output=ts.transpileModule(input,{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.ES2022}}).outputText
    output=output.replace(/from (['"])(\.{1,2}\/[^'"]+)\1/g,(_,q,p)=>`from ${q}${p}.js${q}`)
    const dest=path.join(temp,'src',name+'.js');fs.mkdirSync(path.dirname(dest),{recursive:true});fs.writeFileSync(dest,output)
  }
  fs.writeFileSync(path.join(temp,'package.json'),' {"type":"module"}')
  const tests=['test-v2211-presentation.mjs','test-v222-presentation.mjs','test-v24-presentation.mjs','test-v25-replay.mjs','test-v251-playback.mjs','test-v26-layout.mjs','test-v28-method2.mjs','test-v28-display.mjs']
  for(const name of tests){const dest=path.join(temp,'scripts',name);fs.mkdirSync(path.dirname(dest),{recursive:true});fs.writeFileSync(dest,fs.readFileSync(path.join(root,'scripts',name),'utf8').replace(/(from ['"][^'"]+)\.ts(['"])/g,'$1.js$2'))}
  const result=spawnSync(process.execPath,['--test',...tests.map(n=>path.join(temp,'scripts',n))],{cwd:root,stdio:'inherit',env:{...process.env,WAYPOINT_TEST_ROOT:root}})
  process.exitCode=result.status??1
}finally{if(!temp.startsWith(cache+path.sep))throw new Error('Unexpected test cleanup path');fs.rmSync(temp,{recursive:true,force:true})}
