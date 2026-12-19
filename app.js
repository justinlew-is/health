'use strict'
const $=s=>document.querySelector(s), form=$('form'), input=$('input'),submit=$('form button')
let frame,deadline=0,epoch=0,urls=[]
const idle=600000
function activity(){
 if(deadline&&Date.now()>=deadline)return lock()
 deadline=Date.now()+idle
}
function lock(){
 epoch++;deadline=0
 if(frame)frame.remove()
 frame=null;delete window.vaultFile
 for(const url of urls)URL.revokeObjectURL(url)
 urls=[]
 $('header').hidden=true;$('main').hidden=false
 input.value='';submit.disabled=false;submit.textContent='Sign in';$('#msg').textContent=''
}
$('#lock').onclick=lock
window.addEventListener('pagehide',lock)
function expire(){if(deadline&&Date.now()>=deadline)lock()}
setInterval(expire,1000)
document.addEventListener('visibilitychange',expire)
if(top!==self)document.body.replaceChildren()
form.onsubmit=async event=>{
 event.preventDefault()
 const session=++epoch
 submit.disabled=true;submit.textContent='Opening…';$('#msg').textContent=''
 let secret=input.value;input.value=''
 let verified=false
 try{
  const material=await crypto.subtle.importKey('raw',new TextEncoder().encode(secret),'PBKDF2',false,['deriveKey'])
  secret=''
  const response=await fetch('./password.bin',{credentials:'omit',redirect:'error',mode:'same-origin',cache:'no-store'})
  if(!response.ok)throw Error()
  const envelope=new Uint8Array(await response.arrayBuffer())
  if(envelope.length!==84)throw Error()
  const wrappingKey=await crypto.subtle.deriveKey({name:'PBKDF2',salt:envelope.subarray(0,24),iterations:1200000,hash:'SHA-256'},material,{name:'AES-GCM',length:256},false,['decrypt'])
  const raw=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:envelope.subarray(24,36)},wrappingKey,envelope.subarray(36)))
  const key=await crypto.subtle.importKey('raw',raw,'AES-GCM',false,['decrypt'])
  raw.fill(0)
  async function open(name){
   if(session!==epoch||!/^([0-9a-f]{32}|index)\.bin$/.test(name))throw Error()
   const res=await fetch('./'+name,{credentials:'omit',redirect:'error',mode:'same-origin',cache:name==='index.bin'?'no-cache':'default'})
   if(!res.ok)throw Error()
   const b=new Uint8Array(await res.arrayBuffer())
   const clear=await crypto.subtle.decrypt({name:'AES-GCM',iv:b.subarray(0,12),additionalData:new TextEncoder().encode(name)},key,b.subarray(12))
   if(session!==epoch)throw Error()
   return new Response(new Blob([clear]).stream().pipeThrough(new DecompressionStream('gzip'))).blob()
  }
  const files=JSON.parse(await (await open('index.bin')).text())
  verified=true
  const cache=new Map()
  async function file(p){
   const [name,start,n]=files[p]
   if(!cache.has(name)){
    if(cache.size>=4)cache.delete(cache.keys().next().value)
    cache.set(name,open(name).catch(e=>{cache.delete(name);throw e}))
   }
   const blob=await cache.get(name)
   return blob.slice(start,start+n,({js:'text/javascript',png:'image/png',jpeg:'image/jpeg',csv:'text/csv',tif:'image/tiff'})[p.split('.').pop()]||'application/octet-stream')
  }
  const resources={}
  async function link(p){
   const b=await file(p)
   if(session!==epoch)throw Error()
   const url=URL.createObjectURL(b);urls.push(url);resources[p]=url
   return url
  }
  let html=await (await file('view')).text()
  const bridge=await (await file('bridge')).text()
  const libs=await Promise.all(['Print/pdf-lib.min.js','Print/book.js'].map(link))
  await Promise.all(Object.keys(files).filter(p=>/(png|jpeg)$/.test(p)).map(link))
  html=html.replace('/*BRIDGE*/',()=>bridge).replace('<script>/*LIBS*/</script>',()=>libs.map(u=>'<script src="'+u+'"></script>').join(''))
  for(const [p,url] of Object.entries(resources))if(/(png|jpeg)$/.test(p))html=html.replaceAll('"thumb":"'+p+'"','"thumb":"'+url+'"')
  if(session!==epoch)return
  window.vaultFile=file
  frame=document.createElement('iframe');frame.title='Archive'
  frame.onload=()=>{
   if(session!==epoch)return
   for(const type of ['pointerdown','keydown','wheel','touchstart','scroll','pointermove'])frame.contentWindow.addEventListener(type,activity,{passive:true,capture:true})
  }
  frame.srcdoc=html
  $('main').hidden=true;$('header').hidden=false;activity();document.body.append(frame)
 }catch{
  if(session!==epoch)return
  lock();$('#msg').textContent=verified?'Unable to load the archive. Check your connection.':'Unable to unlock. Check your password and your connection.'
 }
}
