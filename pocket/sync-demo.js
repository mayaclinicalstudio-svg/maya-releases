'use strict';
const enc=new TextEncoder(),dec=new TextDecoder();
const to64=b=>btoa(String.fromCharCode(...new Uint8Array(b)));
const from64=s=>Uint8Array.from(atob(s),x=>x.charCodeAt(0));
let syncBusy=false;
function syncStatus(t){document.getElementById('sync-status').textContent=t;const summary=document.getElementById('sync-summary');if(summary){summary.textContent=t.startsWith('Censo recibido:')?'Censo actualizado':t.startsWith('Borrador enviado')?'Borrador enviado':t.startsWith('Error:')?'Error de sincronización':t;}}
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

let lastSnapshot=null;
async function withSync(fn,quiet=false){
 if(syncBusy||cloudBusy){if(!quiet)syncStatus('Conexión ocupada. Intenta de nuevo.');return}
 syncBusy=true;cloudBusy=true;
 try{const pid=localStorage.getItem(PAIR_KEY);if(!pid){if(!quiet)syncStatus('Primero vincula Desktop');return}
 if(await cloudRPC('maya_pairing_status',{p_pairing_id:pid})!=='connected'){syncStatus('Vinculación no autorizada');return}
 const key=await syncKey(pid);if(!key){syncStatus('Canal preparado. Comparte el censo desde Desktop.');return}
 await fn(pid,key)
 }catch(e){syncStatus('Error: '+e.message)}finally{cloudBusy=false;syncBusy=false}
}
async function pullPilot(quiet=false){
 if(page==='edit'||document.hidden)return;
 await withSync(async(pid,key)=>{
 const rows=await cloudRPC('maya_sync_read',{p_pairing_id:pid});
 let newest=null;
 for(const row of rows.slice().reverse()){
 const data=from64(row.encrypted_payload);
 const obj=JSON.parse(dec.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:data.slice(0,12),additionalData:enc.encode(pid)},key,data.slice(12))));
 if(obj.type==='pilot_snapshot'&&Array.isArray(obj.patients)&&obj.patients.length&&obj.census?.id){newest={row,obj};break}
 }
 if(!newest){syncStatus('Canal preparado. Esperando censo de Desktop.');return}
 if(newest.row.id===lastSnapshot)return;
 if(page==='edit')return;
 const {obj,row}=newest;
 const names=new Set(['Cama','Nombre','Expediente','Diagnóstico']);
 const labels=new Map();
 for(const p of obj.patients)for(const f of p.fields||[]){if(labels.has(f.id))continue;let t=String(f.title||'Campo');const n=t.normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLowerCase().trim();const core={cama:'Cama',nombre:'Nombre',registro:'Expediente',expediente:'Expediente',diagnostico:'Diagnóstico'}[n];if(core){labels.set(f.id,core);continue}while(names.has(t))t+=' ·';names.add(t);labels.set(f.id,t)}
 patients=obj.patients.map(p=>{const out={id:String(p.id),remotePatientId:String(p.patientId),censusId:String(obj.census.id),Cama:String(p.Cama||''),Nombre:String(p.Nombre||''),Expediente:String(p.Expediente||''),Diagnóstico:String(p['Diagnóstico']||''),tasks:(p.tasks||[]).map(t=>({id:t.id,text:String(t.text||''),done:!!t.done}))};for(const f of p.fields||[]){const label=labels.get(f.id);if(label&&(!['Cama','Nombre','Expediente','Diagnóstico'].includes(label)||!out[label]||['Diagnóstico','Cama'].includes(label)&&String(f.value??'').trim()))out[label]=String(f.value??'')}return out}).sort((a,b)=>String(a.Cama).localeCompare(String(b.Cama),'es',{numeric:true,sensitivity:'base'}));
 window.pocketCensusName=obj.census.name;columns=[...names];index=0;query='';lastSnapshot=row.id;if(!quiet)page='census';render();
 syncStatus('Censo recibido: '+obj.census.name+' · '+patients.length+' pacientes · '+new Date(row.created_at).toLocaleString());
 },quiet)
}
async function sendPilotDraft(d){
 if(!d?.remotePatientId||!d.censusId){syncStatus('Este borrador no pertenece a un censo sincronizado.');return}
 if(d.photo&&!confirm('Por ahora solo se transmite texto y OCR revisado, no la imagen. ¿Enviar texto?'))return;
 if(!Object.values(d.fields||{}).some(v=>String(v).trim())){syncStatus('No hay texto para enviar.');return}
 await withSync(async(pid,key)=>{
 const obj={type:'pilot_draft',draftId:d.draftId||(d.draftId=crypto.randomUUID()),memberId:d.patientId,patientId:d.remotePatientId,censusId:d.censusId,documentType:d.type,fields:d.fields};
 const nonce=crypto.getRandomValues(new Uint8Array(12)),cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv:nonce,additionalData:enc.encode(pid)},key,enc.encode(JSON.stringify(obj)));const data=new Uint8Array(12+cipher.byteLength);data.set(nonce);data.set(new Uint8Array(cipher),12);
 if(data.length>149000)throw Error('Borrador demasiado grande');
 await cloudRPC('maya_sync_send',{p_pairing_id:pid,p_payload:to64(data)});syncStatus('Borrador enviado para revisión en Desktop');d.sent=true;render();alert('Borrador enviado a Desktop para revisión.');
 })
}
document.addEventListener('DOMContentLoaded',()=>{document.getElementById('sync-read').addEventListener('click',()=>pullPilot());setInterval(()=>{if(localStorage.getItem(PAIR_KEY))pullPilot(true)},12000);if(localStorage.getItem(PAIR_KEY))pullPilot(true)});
