'use strict';
const enc=new TextEncoder(),dec=new TextDecoder();
const to64=b=>btoa(String.fromCharCode(...new Uint8Array(b)));
const from64=s=>Uint8Array.from(atob(s),x=>x.charCodeAt(0));
let syncBusy=false;
function syncStatus(t){document.getElementById('sync-status').textContent=t}
async function syncKey(pid){
 const name='maya.demo.sync.key.'+pid;let saved=localStorage.getItem(name),priv,pub;
 if(saved){const v=JSON.parse(saved);priv=await crypto.subtle.importKey('jwk',v.private,{name:'ECDH',namedCurve:'P-256'},false,['deriveBits']);pub=v.public}
 else{const k=await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'},true,['deriveBits']);priv=k.privateKey;pub=to64(await crypto.subtle.exportKey('raw',k.publicKey));localStorage.setItem(name,JSON.stringify({private:await crypto.subtle.exportKey('jwk',priv),public:pub}))}
 const peer=await cloudRPC('maya_sync_key',{p_pairing_id:pid,p_public:pub});if(!peer)return null;
 const other=await crypto.subtle.importKey('raw',from64(peer),{name:'ECDH',namedCurve:'P-256'},false,[]);
 const shared=await crypto.subtle.deriveBits({name:'ECDH',public:other},priv,256);
 const base=await crypto.subtle.importKey('raw',shared,'HKDF',false,['deriveKey']);
 return crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt:enc.encode(pid),info:enc.encode('maya-demo-v1')},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
async function demoSync(action){
 if(syncBusy||cloudBusy)return;syncBusy=true;cloudBusy=true;
 try{
 const pid=localStorage.getItem(PAIR_KEY);if(!pid)throw Error('Primero vincula el dispositivo');
 if(await cloudRPC('maya_pairing_status',{p_pairing_id:pid})!=='connected')throw Error('Vinculación no autorizada');
 const key=await syncKey(pid);if(!key){syncStatus('Clave preparada. Envía el censo desde Desktop.');return}
 if(action==='prepare'){syncStatus('Canal de prueba preparado');return}
 if(action==='read'){
 const rows=await cloudRPC('maya_sync_read',{p_pairing_id:pid});let found=false;
 for(const row of rows){const data=from64(row.encrypted_payload);const body=await crypto.subtle.decrypt({name:'AES-GCM',iv:data.slice(0,12),additionalData:enc.encode(pid)},key,data.slice(12));const obj=JSON.parse(dec.decode(body));if(obj.type==='census'&&obj.patients?.length===1&&obj.patients[0].id==='sync-demo-1'&&obj.patients[0].Expediente==='SYNC-DEMO-001'){patients=obj.patients;index=0;query='';page='census';render();found=true}}
 syncStatus(found?'Censo ficticio recibido y descifrado':'Aún no hay censo nuevo');return
 }
 const nonce=crypto.getRandomValues(new Uint8Array(12));const cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv:nonce,additionalData:enc.encode(pid)},key,enc.encode(JSON.stringify({type:'demo_reply',text:'Pocket recibió el censo ficticio'})));const data=new Uint8Array(12+cipher.byteLength);data.set(nonce);data.set(new Uint8Array(cipher),12);
 await cloudRPC('maya_sync_send',{p_pairing_id:pid,p_payload:to64(data)});syncStatus('Respuesta ficticia enviada cifrada');
 }catch(e){syncStatus('Error: '+e.message)}finally{cloudBusy=false;syncBusy=false}
}
document.addEventListener('DOMContentLoaded',()=>{for(const a of ['prepare','read','reply'])document.getElementById('sync-'+a).addEventListener('click',()=>demoSync(a))});
