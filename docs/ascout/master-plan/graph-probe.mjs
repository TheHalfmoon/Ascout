import {buildRepoIntelligenceGraphV1 as build,resolveModulePathV1 as resolve,buildModuleResolutionIndexV1 as index} from '../../../dist/intelligence/graph-engine.js'
import {parseFileIntelV1 as parse} from '../../../dist/intelligence/parsers.js'
import ts from 'typescript'
let records=['src/x.ts','src/main.ts','lib/x.ts','src/index.ts'].map(p=>parse(p,'export const id=0'))
let by=new Map(records.map(r=>[r.path,r])), idx=index(records)
let host={fileExists:p=>by.has(p.replace(/^\//,'')),readFile:p=>'',directoryExists:()=>true,getCurrentDirectory:()=>'/'}
let results=['./x.js','./x','../lib/x','@app/x','./missing','unrelated/x','./index.js'].map(s=>[s,resolve('src/main.ts',s,by,idx),ts.resolveModuleName(s,'/src/main.ts',{moduleResolution:ts.ModuleResolutionKind.Bundler,baseUrl:'/',paths:{'@app/*':['lib/*']}},host).resolvedModule?.resolvedFileName.slice(1)??null])
let runs=[]
for(let n of [200,1000,3000]){
 let rows=Array.from({length:n},(_,i)=>parse('src/f'+i+'.ts','export const v'+i+'=0;'))
 let t=[]
 for(let k=0;k<6;k++){let start=performance.now();build(rows);t.push(+(performance.now()-start).toFixed(2))}
 runs.push({n,ms:t,rss:process.memoryUsage().rss})
}
console.log(JSON.stringify({node:process.version,ts:ts.version,results,runs}))
