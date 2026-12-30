const { test } = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const ts = require('../../desktop/node_modules/typescript')
const source=fs.readFileSync(require.resolve('../../desktop/src/renderer/src/utils/sharing.ts'),'utf8')
const mod={}
new Function('exports',ts.transpile(source,{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}))(mod)
const {members,sameSource,prepareShare,qrFits}=mod
const group={id:4,type:'SUBSCRIPTION',name:'QA',subscriptionUrl:'https://example.invalid/list?token=demo'}
const profile=(id,groupId=4)=>({id,name:'QA'+id,orderIndex:id,groupId,config:{protocol:'SOCKS5',server:'example.invalid'}})
const all=[profile(7,2),profile(3),profile(2),profile(1)]
const rows=members(all,4)
const api={one:async id=>'ss://demo'+id,current:()=>true,group:async id=>{
  assert.equal(id,4);return {links:'ss://demo1\nss://demo3',skipped:1,exported:2}
}}
const prep=(scope,ids=[],overrides={},input=rows)=>prepareShare(group,input,scope,new Set(ids),{...api,...overrides})
test('select one or several, keep order, never add another group',async()=>{
 assert.deepEqual((await prep('selection',[2])).lines,['ss://demo2'])
 assert.deepEqual((await prep('selection',[3,1])).lines,['ss://demo1','ss://demo3'])
 await assert.rejects(prep('selection',[7,1]))
 await assert.rejects(prep('selection'))
 assert.throws(()=>members(all,0))
 assert.throws(()=>members([profile(1),profile(1)],4))
})
test('snapshot includes only portable links, full group and select-all agree',async()=>{
 const expected={lines:['ss://demo1','ss://demo3'],skipped:1}
 assert.deepEqual(await prep('group'),expected)
 // The aggregate fixture omits id 2. Mirror that result in the per-node
 // API, since even selecting all visible rows is still an explicit selection.
 const one=async id=>id===2?{link:''}:api.one(id)
 assert.deepEqual(await prep('selection',[1,2,3],{one}),expected)
 assert.equal(JSON.stringify(expected).includes('token'),false)
 await assert.rejects(prep('group',[],{group:async()=>({links:'ss://one',skipped:0,exported:1})}))
})
test('select all never includes members added after the selection was made',async()=>{
 const ids=new Set([1,2,3])
 const added=rows.concat(profile(4))
 const current=()=>sameSource(group,rows,[group],added,'selection',ids)
 assert.equal(current(),true)
 assert.equal(sameSource(group,rows,[group],added,'group'),false)
 assert.equal(sameSource(group,rows,[group],added.filter(p=>p.id!==2),'selection',ids),false)
 const groupChanged=async()=>assert.fail('selected rows must not export a live group')
 const snapshot=await prep('selection',[1,2,3],{current,group:groupChanged})
 assert.deepEqual(snapshot,{lines:['ss://demo1','ss://demo2','ss://demo3'],skipped:0})
})
test('only explicit subscription scope reads original URL',async()=>{
 assert.deepEqual((await prep('subscription')).lines,[group.subscriptionUrl])
 for(const url of ['javascript://x','https://a\nss://b','https://']) {
   await assert.rejects(prepareShare({...group,subscriptionUrl:url},rows,'subscription',new Set(),api))
 }
 await assert.rejects(prepareShare({...group,type:'LOCAL'},rows,'subscription',new Set(),api))
})
test('nonportable links are counted, transport failures abort and never return partial results',async()=>{
 for(const [config, field] of [
   [{protocol:'CUSTOM', rawSingBoxJson:'private-example'}, 'rawSingBoxJson'],
   [{protocol:'CHAIN'}, 'chain'],
   [{protocol:'VMESS', detourRef:'node:42'}, 'detourRef']
 ]){
   const data=[{...rows[0],config},...rows.slice(1)]
   assert.deepEqual(await prep('selection',[1,2],{},data),{lines:['ss://demo2'],skipped:1,fields:[field]})
 }
 const hints = ['tls','transport','tls']
 const omitted = {lines:[], skipped:2, fields:['tls','transport']}
 assert.deepEqual(await prep('selection',[1,2],{one:async()=>({link:'',fields:hints})}),omitted)
 assert.deepEqual(await prep('group',[],{group:async()=>({links:'', exported:0, skipped:3, fields:hints})}),{...omitted,skipped:3})
 const one=async()=>{throw new Error('profile_not_portable')}
 assert.equal((await prep('selection',[1],{one})).skipped,1)
 await assert.rejects(prep('selection',[1,2],{one:async id=>{if(id===2)throw Error('offline');return 'ss://x'}}))
 await assert.rejects(prep('selection',[1],{one:async()=>'ss://x\nss://y'}))
})
test('source changes invalidate stale exports, counters do not',async()=>{
 assert.ok(sameSource(group,rows,[group],all.map(p=>({...p,latencyMs:99}))))
 assert.ok(!sameSource(group,rows,[{...group,subscriptionUrl:'https://changed.invalid/'}],all))
 assert.ok(!sameSource(group,rows,[group],rows.map(p=>({...p,config:{...p.config,password:'changed'}}))))
 let current=true
 await assert.rejects(prep('group',[],{current:()=>current,group:async id=>{current=false;return api.group(id)}}))
})
test('selected requests are bounded and long UTF8 input stays intact for text export',async()=>{
 const many=Array.from({length:12},(_,i)=>profile(i+1))
 let active=0, peak=0
 const one=async id=>{peak=Math.max(peak,++active);await new Promise(r=>setImmediate(r));active--;return api.one(id)}
 assert.equal((await prep('selection',many.slice(0,10).map(p=>p.id),{one},many)).lines.length,10)
 assert.equal(peak,4)
 assert.ok(qrFits('A'.repeat(2000)))
 const long='ss://'+'港'.repeat(670)
 assert.ok(!qrFits(long))
 assert.equal((await prep('selection',[1],{one:async()=>long})).lines[0],long)
})
