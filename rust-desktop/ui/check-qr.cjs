const {execFileSync} = require('node:child_process')
const {mkdtempSync,rmSync} = require('node:fs')
const assert = require('node:assert/strict')
const jsqr = require('../../desktop/node_modules/jsqr')
const tmp = mkdtempSync('/private/tmp/radium-qr-')
try {
 const exe = tmp+'/qr'
 execFileSync('clang',['-fobjc-arc','-framework','CoreImage','-framework','CoreGraphics','-framework','AppKit','check-qr.m','../src/share.m','-o',exe],{cwd:__dirname})
 const a='socks5://example.invalid:1081#QA'
 for(const s of [a,a+'\nsocks5://other.invalid:1082#QA2','https://example.invalid/sub/demo?a=b&x=1','socks5://example.invalid:9999#香港','ss://'+ 'A'.repeat(1995)]) {
   const pixels=execFileSync(exe,[s],{maxBuffer:3000000})
   const n=Math.sqrt(pixels.length)
   const data=new Uint8ClampedArray(n*n*4)
   pixels.forEach((v,i)=>{data.fill(v,i*4,i*4+3);data[i*4+3]=255})
   assert.equal(jsqr(data,n,n)?.data,s)
   console.log('PASS native PNG → jsQR',Buffer.byteLength(s),'bytes')
 }
} finally {rmSync(tmp,{recursive:true,force:true})}
