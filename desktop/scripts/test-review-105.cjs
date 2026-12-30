// Exercise the production renderer with an isolated, in-memory host.
// The host is a deterministic fixture, the renderer session and shared operations are unmodified.
const { test }=require('node:test')
const assert=require('node:assert/strict')
const path=require('node:path')
const local=require('node:module').createRequire(path.resolve(__dirname,'../package.json'))
const ts=local('typescript'), fs=require('node:fs'),vm=require('node:vm')
const timers=require('node:timers/promises')
const tick=timers.setImmediate, wait=timers.setTimeout
const scripts=new Map()
function runtime(frames,auto=false){
 const window={setTimeout,clearTimeout,localStorage:{getItem:()=>auto?null:'off'},hacbox:{macEdition:'release',isMacLab:false}}
 const shared={...local('./src/shared/mac-release.json'),productName:local('../rust-desktop/tauri.network.conf.json').productName}
 const modules={'@shared/rpc-errors':local('./scripts/test-support/rpc-errors.cjs'),zustand:local('zustand'),'@shared/mac-lab.json':shared}
 function load(id){
  if(id in modules)return modules[id]
  assert.match(id,/^@(?:shared)?\//)
  if(!scripts.has(id)){
   const file=path.resolve(__dirname,'../src',id.replace(/^@shared\//,'shared/').replace(/^@\//,'renderer/src/'))+'.ts'
   scripts.set(id,new vm.Script(ts.transpile(fs.readFileSync(file,'utf8'),{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022},file),{filename:file}))
  }
  const exports=modules[id]={}
  scripts.get(id).runInNewContext({require:name=>load(name.replace(/^\.\//,id.slice(0,id.lastIndexOf('/')+1))),exports,window,console,URL,navigator:{language:'en'},crypto:globalThis.crypto,setTimeout,clearTimeout,requestAnimationFrame:cb=>frames.push(cb)})
  return exports
 }
 return load
}
function snap(v=1,selected=1,state='RUNNING'){
 const tag='node_'+selected,serverInstanceId='audit'
 return {serverInstanceId,snapshotRevision:v,configRevision:v,runtimeGeneration:1,operationProtocol:1,
   status:{serverInstanceId,state,statusRevision:v,connectedSinceMs:state==='RUNNING'?10000:0,systemProxyActive:false,tunActive:false,mixedPort:17891,macNetwork:{edition:'release',tun:true,systemProxy:true}},
   settings:{language:'EN',outboundMode:'RULE',selectedGroupId:1,selectedProfileId:1,policyGroupsEnabled:true,mixedPort:17891},
   groups:[{id:1,type:'MANUAL',name:'local'}],
   profiles:[1,2].map(id=>({id,groupId:1,protocol:'SOCKS5',config:{server:'node'+id+'.invalid',serverPort:1080},name:'n'+id,latencyMs:-1})),
   runtimeGroups:state==='RUNNING'?[{tag:'main',type:'selector',all:['node_1','node_2'],resolved:tag,chain:['main',tag],selected:tag,selectable:true,delays:{}}]:[],
   policyGroups:[{tag:'main',type:'selector',selected:'node:'+selected}],rules:[],privilege:{}}
}
const exitInfo=(id,direct=false)=>({ip:'192.0.2.'+id,org:'Fixture-'+id,isDirect:direct})
async function mount(t,handlers={},opts={}){
 const frames=[],calls=[],load=runtime(frames,opts.auto)
 let emit
 const host={
  macEdition:'release',isMacLab:false,
  getMeta:async()=>({appVersion:'1.0.5',platform:'darwin'}),updateGetState:async()=>null,
  onCoreEvent(fn){emit=(method,params)=>fn({method:'event/'+method,params});return ()=>{}},
  onUpdateStateChange(){return ()=>{}},
  rpc:async(name,p)=>{
   calls.push([name,p])
   if(handlers[name])return handlers[name](p)
   if(name==='state/get')return snap()
   if(name==='logs/recent')return []
   if(name==='egress/inspect')return exitInfo(1)
   if(name==='ruleset/list')return {entries:[]}
  }
 }
 if(opts.ops){const {CoreOperations}=load('@shared/operations');host.macOperations=new CoreOperations(host.rpc)}
 const store=load('@/store/useAppStore').createAppSession(host)
 t.after(()=>store.dispose())
 await store.getState().bootstrap();await tick()
 assert.ok(store.getState().ready)
 return {store,emit,calls,state:store.getState,frames,count:key=>calls.filter(v=>v[0]===key).length}
}
for(const order of ['before','after'])test('A06 clear '+order+' progress frame',async t=>{
 let end,id
 const f=await mount(t,{'urltest/batch':p=>{id=p.probeId;return new Promise(r=>end=r)},'profiles/clearLatencies':()=>snap(2)})
 const request=f.state().testProfiles([1])
 assert.ok(id)
 f.emit('urlTestResult',{profileId:1,probeId:id,latencyMs:23,measurement:{at:1,run:'prior'}})
 assert.equal(f.frames.length,1)
 if(order==='after')f.frames.shift()()
 await f.state().clearLatencies(1)
 assert.equal(f.state().profiles[0].latencyMs,-1)
 if(order==='before')f.frames.shift()()
 end({run:'prior',tested:1,probeId:id,instance:'audit',deltas:[]})
 await request
 const latency=f.state().profiles[0].latencyMs
 console.log('AUDIT A06 clear_'+order+'_frame latency='+latency+' indicators='+Object.keys(f.state().testingProfileIds).length)
 assert.equal(latency,-1)
})
for(const path of ['normal','lost','late'])test('A07 selector '+path,async t=>{
 let phase=1,emit,finish
 const f=await mount(t,{
  'state/get':()=>snap(phase,phase),
  'policy/select':()=>{phase=2;emit('stateSync',snap(2,2));if(path!=='normal')throw new Error('operation_outcome_unknown');return snap(2,2)},
  'egress/inspect':()=>phase===1&&path==='late'?new Promise(r=>finish=r):exitInfo(phase)
 })
 emit=f.emit
 assert.equal(f.count('egress/inspect'),1)
 await f.state().selectPolicyOutbound('main','node_2',1)
 if(finish)finish(exitInfo(1))
 await wait(400)
 const g=f.state()
 assert.equal(g.runtimeGroups[0].resolved,'node_2')
 console.log('AUDIT A07 route='+path+' actual_choice='+g.runtimeGroups[0].resolved+' display='+g.egressIp?.org+' queries='+f.count('egress/inspect')+' reads='+f.count('state/get'))
 assert.equal(g.egressIp?.org,'Fixture-2')
})
for(const fail of [false,true])test('A08 runtime resync '+fail,async t=>{
 let reads=0
 const f=await mount(t,{'state/get':()=>{++reads;if(reads===1)return snap(1);if(fail&&reads===2)throw new Error('timeout');return snap(3,2)}})
 f.emit('stateSync',{...snap(2,2),runtimePending:true,runtimeGroups:[]})
 await wait(fail?2500:50)
 const groups=f.state().runtimeGroups.length
 console.log('AUDIT A08 transient_failure='+fail+' reads='+reads+' groups='+groups+' ready='+f.state().ready)
 if(fail){f.emit('stateSync',snap(4,2));assert.equal(f.state().runtimeGroups.length,1)}
 assert.equal(groups,1)
})
for(const method of ['sync/push','ruleset/updateAll'])test('A10 recovery '+method,async t=>{
 const job={operationId:'ad'.repeat(16),method,finished:true,done:1,total:1,result:method==='sync/push'?{ok:true,reconciled:true}:{updated:2,failedTags:['one'],retainedTags:['one'],skippedTags:[]}}
 const f=await mount(t,{'operation/list':()=>({instance:'audit',items:[job]}),'operation/get':()=>job,'operation/ack':()=>({})},{ops:true})
 await tick()
 assert.equal(f.count('operation/ack'),1)
 assert.equal(f.count(method),0)
 const text=f.state().toasts.map(v=>v.message).join(' ')
 console.log('AUDIT A10 method='+method+' message='+text+' ack=1 replay=0')
 assert.match(text,method==='sync/push'?/verified|not been uploaded|尚未上传|核对/:/failed|previous files|失败|旧版/)
})
test('control idle launch and disconnect once',async t=>{
 const f=await mount(t,{'state/get':()=>snap(1,1,'STOPPED'),'egress/inspect':p=>exitInfo(p?.idleOnce?2:1,!!p?.idleOnce)},{auto:true})
 f.emit('stateSync',snap(2,1,'STOPPED'))
 await wait(620)
 assert.equal(f.state().egressIp?.isDirect,true)
 f.emit('stateSync',snap(3,1,'RUNNING'));await wait(160)
 assert.equal(f.state().egressIp?.isDirect,false)
 f.emit('stateSync',snap(4,1,'STOPPED'));f.emit('stateSync',snap(5,1,'STOPPED'));await wait(620)
 assert.equal(f.state().egressIp?.isDirect,true)
 const idle=f.calls.filter(([m,p])=>m==='egress/inspect'&&p?.idleOnce).length
 console.log('AUDIT CONTROL idle='+idle+' calls='+f.count('egress/inspect'))
 assert.equal(idle,2);assert.equal(f.count('egress/inspect'),3)
})

test('A06 clear only an older probe in one group, continue other work',()=>{
 const {Probes}=runtime([])('@/store/probes')
 const p=new Probes()
 let rows=snap()
 const one=p.begin([1,2],rows.profiles),cut=p.watermark()
 const commit=reduce=>{rows={...rows,...reduce(rows)}}
 p.progress({profileId:1,probeId:one,latencyMs:15,measurement:{run:'one',at:1}},commit)
 const two=p.begin([1],rows.profiles)
 p.invalidate(new Set([1]),cut)
 const delta=(id,run,value)=>({profileId:id,latencyMs:value,measurement:{run,at:value}})
 p.complete(one,'one',[delta(1,'one',26),delta(2,'one',31)])
 p.finish(one,commit)
 assert.equal(rows.profiles[0].latencyMs,15)
 assert.equal(rows.profiles[1].latencyMs,31)
 assert.ok(p.testing()[1])
 p.complete(two,'two',[delta(1,'two',42)])
 p.finish(two,commit)
 assert.equal(rows.profiles[0].latencyMs,42)
})
test('A07 quick switch twice cancels an older observation, quiet snapshots stay quiet',async t=>{
 let finish,phase=1
 const f=await mount(t,{'egress/inspect':()=>phase===2?new Promise(r=>finish=r):exitInfo(phase)})
 assert.equal(f.state().egressIp.org,'Fixture-1')
 phase=2
 f.emit('stateSync',snap(2,2))
 assert.equal(f.state().egressIp,null)
 await wait(190)
 assert.ok(finish)
 phase=3
 f.emit('stateSync',snap(3,1))
 finish(exitInfo(2))
 await wait(190)
 assert.equal(f.state().egressIp.org,'Fixture-3')
 f.emit('stateSync',snap(4,1))
 await wait(175)
 assert.equal(f.count('egress/inspect'),3)
})
test('A08 retry exhaustion is visible and manual retry keeps base data',async t=>{
 let reads=0,ready=false
 const f=await mount(t,{'state/get':()=>{
    if(++reads===1)return snap(1)
    if(!ready)throw new Error('timeout')
    return snap(3,2)
 }})
 f.emit('stateSync',{...snap(2,2),runtimePending:true,runtimeGroups:[]})
 assert.equal(f.state().runtimeSync,'pending')
 assert.equal(f.state().profiles.length,2)
 for(let i=0;i<40&&f.state().runtimeSync==='pending';i++)await wait(100)
 assert.equal(f.state().runtimeSync,'failed')
 assert.equal(reads,6)
 assert.equal(f.state().coreDisconnected,false)
 ready=true
 await f.state().retryRuntime()
 await tick()
 assert.equal(f.state().runtimeSync,'ready')
 assert.equal(f.state().runtimeGroups[0].resolved,'node_2')
})
test('A09 reject invalid IP strings and retain last valid result',async t=>{
 const {validEgressAddress:valid}=runtime([])('@/store/egress')
 for(const value of ['192.0.2.1','::1','2001:db8::1','::ffff:192.0.2.4']) assert.ok(valid(value),value)
 for(const value of [null,'unknown','1.2.3.999','1.2.3.04','1.2.3.4:80','20::gg','::1/64','::1%25en0'])assert.equal(valid(value),false)
 let ok=true
 const f=await mount(t,{'egress/inspect':()=>ok?exitInfo(1):{ip:'n/a',org:'bad'}})
 ok=false
 await f.state().inspectEgressIp({force:true,manual:true})
 await tick()
 assert.equal(f.state().egressIp.org,'Fixture-1')
 assert.ok(f.state().egressError)
})
test('A13 send only dirty keys and protect concurrent values',async t=>{
 const {ruleDelta}=runtime([])('@shared/types')
 const base={id:7,name:'old',enabled:true,profileId:'default',orderIndex:2}
 const latest={...base,enabled:false,orderIndex:9}
 const draft={...base,name:'new'}
 const delta=ruleDelta(base,draft,latest)
 assert.equal(delta.conflicts.length,0)
 assert.deepEqual({...delta.changes},{name:'new'})
 assert.equal(ruleDelta(base,draft,{...latest,name:'other'}).conflicts.join(),'name')
 const f=await mount(t,{'rule/save':()=>snap(2)})
 assert.ok(await f.state().saveRule(draft,base))
 const v=f.calls.find(([key])=>key==='rule/save')[1]
 assert.equal(v.instance,'audit')
 assert.deepEqual({...v.changes},{name:'new'})
 assert.equal(v.base,base)
 assert.equal(await f.state().saveRule(draft,base,'old-session'),false)
 assert.equal(f.count('rule/save'),1)
})
test('A15 shared routing count covers active, bound, preview, MATCH-only and owned scopes',()=>{
 const {routingScope}=runtime([])('@shared/types')
 const group={id:1,importMode:'FULL_CONFIG',routingProfileId:'bound'}
 const config={selectedGroupId:1,policyGroupsEnabled:true}
 const profiles=[{id:'bound'},{id:'default'}]
 const globals=[{id:1,enabled:true},{id:2,enabled:false},{id:3,profileId:'bound',enabled:true}]
 const scope=(rules,view)=>routingScope(config,[group],[],profiles,rules,view).rules.map(r=>r.id).join(',')
 assert.equal(scope(globals),'3')
 assert.equal(scope(globals,'default'),'1,2')
 group.defaultOutbound='direct'
 assert.equal(scope(globals),'')
 const all=[...globals,{id:4,originGroupId:1,enabled:true},{id:5,originGroupId:2,enabled:true}]
 assert.equal(scope(all),'4')
 group.importMode='NODES_ONLY'
 assert.equal(scope(all),'3')
 group.routingProfileId='missing'
 assert.equal(scope(all),'1,2')
})

for(const kind of ['single','batch','group']) for (const lost of [true,false]) test(kind+' reconnect with disconnect='+lost,async t=>{
 let finish
 const hold=()=>new Promise(done=>finish=done)
 let version=10
 const f=await mount(t,{'urltest/batch':hold,'policy/testGroup':hold,'state/get':()=>snap(version++)})
 const call=kind==='group'?f.state().testPolicyGroup('main'):f.state().testProfiles(kind==='batch'?[1,2]:[1])
 await tick()
 assert.equal(typeof finish,'function')
 const counts=()=>[Object.keys(f.state().testingProfileIds).length,Object.keys(f.state().testingGroupTags).length,Number(!!f.state().profileBatch)]
 const initial=counts()
 assert(initial.some(Boolean))
 if(lost)f.emit('coreDisconnected',{})
 f.emit('coreReconnected',{sessionGeneration:2})
 await tick()
 finish({run:'prior',tested:1,probeId:1,instance:'audit',deltas:[]})
 await call
 await wait(60)
 f.emit('stateSync',snap(version++))
 await tick()
 const after=counts()
 assert.deepEqual(after,[0,0,0])
 assert.equal(f.state().latestProbeRun,undefined)
 assert.equal(f.state().coreDisconnected,false)
 assert.equal(f.state().probeChanges,undefined)
})
