const test = require('node:test')
const assert = require('node:assert/strict')
const { readFileSync } = require('node:fs')
const ts = require('typescript')
const { join } = require('node:path')
const path = join(__dirname,'../../core-daemon/internal/rpc')
const rows = name => JSON.parse(readFileSync(join(path, 'testdata', name + '.json')))
function shared(name) {
  const source = readFileSync(join(__dirname, '../src/shared', name + '.ts'),'utf8')
  const js = ts.transpileModule(source, {compilerOptions:{target:ts.ScriptTarget.ES2022, module:ts.ModuleKind.CommonJS, esModuleInterop:true}}).outputText
  const out = {}
  new Function('exports','require', js)(out, spec => {
    assert.ok(spec.endsWith('/write_contract.json'))
    return require(join(path,'write_contract.json'))
  })
  return out
}
test('native command requests and response variants',()=>{
  const {writes}=shared('write-contract')
  for(const [method,reply,value,ok] of rows('write_cases')){
    assert.equal(writes.get(method)[reply?'result':'request'](value),ok,method)
  }
})
test('same revision status then snapshot, duplicate and retired instance',()=>{
  const g=new (shared('types').SnapshotVersionGuard)(true)
  for(const [kind,id,n,ok] of rows('state_order')){
    if(kind==='init')g.reset()
    const status={serverInstanceId:id.repeat(32),statusRevision:n}
    const accepted=kind==='status'?g.acceptStatus(status):g.acceptSnapshot({serverInstanceId:status.serverInstanceId,snapshotRevision:n,status})
    assert.equal(accepted,ok,kind+' '+id+' '+n)
  }
})
for(const method of ['backup/import','sync/pull'])test('lost reply, no write replay '+method,async()=>{
  const {CoreOperations}=shared('operations')
  let writes=0,acks=0
  const write=async receipt=>{assert.equal(receipt.operationInstance,'x');writes++;throw new Error('operation_outcome_unknown')}
  const jobs = new CoreOperations(async(m,p)=>{
    if (m==='operation/list')return {instance:'x',items:[]}
    if (m==='operation/get')return {operationId:p.operationId,method,finished:true,result:{ok:true}}
    if (m==='operation/ack'){acks++;return true}
    if (m==='state/get')return {serverInstanceId:'x'}
    if (m===method)return write(p)
    assert.fail(m)
  })
  jobs.attach('x',1,()=>{})
  const out=await jobs.run(method,{},method==='backup/import'?write:undefined)
  assert.equal(out.ok,true)
  assert.equal(writes,1)
  assert.equal(acks,1)
})
