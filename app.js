import {initializeApp} from './firebase-app.js'
import {initializeAuth,sendEmailVerification,inMemoryPersistence,signInWithEmailAndPassword,sendPasswordResetEmail,signOut} from './firebase-auth.js'
import config from './config.js'
const auth=initializeAuth(initializeApp(config),{persistence:inMemoryPersistence})
'use strict'
const $=s=>document.querySelector(s), form=$('form'), input=$('#secret'),submit=$('#submit')
let frame,deadline=0,epoch=0,urls=[]
const idle=600000
function activity(){
 if(deadline&&Date.now()>=deadline)return lock()
 deadline=Date.now()+idle
}
function lock(){
 epoch++;deadline=0;busy(false);void signOut(auth)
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
const email=$('#email'),reset=$('#reset'),msg=$('#msg')
function busy(b){submit.disabled=reset.disabled=b}
reset.onclick=async()=>{
 if(!email.reportValidity())return
 busy(true);msg.textContent='';msg.className=''
 try{
  await sendPasswordResetEmail(auth,email.value.trim())
  msg.className='ok';msg.textContent='If the address is registered, check your inbox and spam folder for a reset link.'
 }catch{msg.textContent='Unable to request a reset right now. Try again later.'}
 finally{busy(false)}
}
form.onsubmit=async event=>{
 event.preventDefault()
 const session=++epoch
 busy(true);msg.textContent='';msg.className=''
 let verified=false
 try{
  const request=signInWithEmailAndPassword(auth,email.value.trim(),input.value)
  input.value=''
  const {user}=await request
  if(session!==epoch)return
  if(!user.emailVerified){
   await sendEmailVerification(user)
   await signOut(auth);lock()
   msg.className='ok';msg.textContent='Open the verification email, then sign in again.'
   return
  }
  const token=await user.getIdToken()
  await signOut(auth)
  if(session!==epoch)return
  submit.textContent='Opening…'
  const res=await fetch('https://firestore.googleapis.com/v1/projects/'+config.projectId+'/databases/(default)/documents/private/archive',{headers:{Authorization:'Bearer '+token},credentials:'omit',cache:'no-store',redirect:'error'})
  if(!res.ok||session!==epoch)throw Error()
  const raw=Uint8Array.from(atob((await res.json()).fields.key.bytesValue),x=>x.charCodeAt(0))
  if(raw.length!==32)throw Error()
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
  lock();$('#msg').textContent=verified?'Unable to load the archive. Check your connection.':'Sign-in failed. Check your details and try again.'
 }
}
