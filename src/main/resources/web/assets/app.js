const themeSelect=document.querySelector('#theme');const savedTheme=localStorage.getItem('plf-theme')||'obsidian';document.body.dataset.theme=savedTheme;if(themeSelect){themeSelect.value=savedTheme;themeSelect.addEventListener('change',()=>{document.body.dataset.theme=themeSelect.value;localStorage.setItem('plf-theme',themeSelect.value)})}
const $=s=>document.querySelector(s);let token=sessionStorage.getItem('plf-token')||'';if(token&&!token.startsWith('plfs_')){sessionStorage.removeItem('plf-token');token=''}let timer=null;let selectedIncident=null;
function auth(){return {'Authorization':'Bearer '+token}}
function formBody(values){return new URLSearchParams(values).toString()}
function niceDate(value){return value?new Date(value).toLocaleString():'—'}
function pill(v){return `<span class="tag ${v?'yes':'no'}">${v?'YES':'NO'}</span>`}
function riskClass(v){return 'risk-'+String(v||'low').toLowerCase()}
function sevClass(v){return 'sev-'+String(v||'info').toLowerCase()}
function esc(v){return String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
async function loadIncidents(){
  if(!token)return;
  try{
    const r=await fetch('/api/incidents',{headers:auth(),cache:'no-store'});if(!r.ok)return;
    const d=await r.json();const body=$('#incidents');if(!body)return;body.innerHTML='';
    (d.items||[]).forEach(i=>{const tr=document.createElement('tr');tr.className='incident-row';tr.tabIndex=0;tr.setAttribute('role','button');tr.setAttribute('aria-label','Ver incidente '+i.id);tr.innerHTML=`<td><code>${esc(i.id)}</code></td><td><span class="severity ${sevClass(i.severity)}">${esc(i.severity)}</span></td><td><b>${esc(i.player)}</b></td><td>${esc(i.type)}</td><td>${i.occurrences}</td><td>${new Date(i.last_seen).toLocaleTimeString()}</td>`;tr.addEventListener('click',()=>openIncident(i.id));tr.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();openIncident(i.id)}});body.appendChild(tr)});
    $('#incident-empty').style.display=(d.items||[]).length?'none':'block';
  }catch(e){}
}
async function openIncident(id){
  try{const r=await fetch('/api/incidents?id='+encodeURIComponent(id),{headers:auth(),cache:'no-store'});if(!r.ok)throw new Error('No se pudo cargar el incidente.');const d=await r.json();const i=d.item;selectedIncident=i.id;
    const meta=Object.entries(i.metadata||{}).map(([k,v])=>`<div class="detail-row"><span>${esc(k)}</span><b>${esc(v)}</b></div>`).join('');
    $('#incident-detail').innerHTML=`<div class="incident-summary"><span class="severity ${sevClass(i.severity)}">${esc(i.severity)}</span><span class="incident-state">${esc(i.status)}</span></div><div class="detail-grid"><div class="detail-row"><span>ID</span><b>${esc(i.id)}</b></div><div class="detail-row"><span>Tipo</span><b>${esc(i.type)}</b></div><div class="detail-row"><span>Jugador</span><b>${esc(i.player)}</b></div><div class="detail-row"><span>Actor</span><b>${esc(i.actor||'—')}</b></div><div class="detail-row"><span>Ocurrencias</span><b>${i.occurrences}</b></div><div class="detail-row"><span>Creado</span><b>${esc(niceDate(i.created))}</b></div><div class="detail-row"><span>Última actividad</span><b>${esc(niceDate(i.last_seen))}</b></div><div class="detail-row"><span>Reconocido por</span><b>${esc(i.acknowledged_by||'—')}</b></div><div class="detail-row"><span>Cerrado por</span><b>${esc(i.closed_by||'—')}</b></div></div><div class="detail-description"><span>Resumen</span><p>${esc(i.summary||'Sin descripción adicional.')}</p></div>${i.close_note?`<div class="detail-description"><span>Nota de cierre</span><p>${esc(i.close_note)}</p></div>`:''}${meta?`<div class="detail-description"><span>Metadatos</span>${meta}</div>`:''}`;
    $('#incident-modal').classList.remove('hidden');$('#incident-action-note').textContent='Las acciones de incidentes están desactivadas por defecto. Puedes habilitarlas con web.soc.incident-actions.enabled: true.';
  }catch(e){$('#action-result').textContent=e.message}
}
async function incidentAction(action){if(!selectedIncident)return;if(!confirm(action==='close'?'¿Cerrar este incidente?':'¿Reconocer este incidente?'))return;try{const r=await fetch('/api/incidents',{method:'POST',headers:{...auth(),'Content-Type':'application/x-www-form-urlencoded'},body:formBody({id:selectedIncident,action})});if(!r.ok){const d=await r.json().catch(()=>({}));throw new Error(d.error==='incident-actions-disabled'?'Acciones desactivadas en web.yml.':'No se pudo aplicar la acción.');}$('#incident-modal').classList.add('hidden');await loadIncidents();}catch(e){$('#incident-action-note').textContent=e.message}}

async function load(){
  if(!token)return lock();
  try{
    const r=await fetch('/api/status',{headers:auth(),cache:'no-store'});
    if(r.status===401||r.status===429){throw new Error(r.status===429?'Rate limited. Wait before trying again.':'Invalid security token.');}
    if(!r.ok)throw new Error('Status '+r.status);
    const d=await r.json();
    $('#protected').textContent=d.protected_online;$('#locked').textContent=d.locked_online;$('#storage').textContent=d.storage;$('#storage-ready').textContent=d.storage_ready?'READY':'DEGRADED';$('#lockdown').textContent=d.lockdown?'ON':'OFF';$('#version').textContent='v'+d.version;$('#updated').textContent='Updated '+new Date(d.time).toLocaleTimeString();
    if($('#soc-open'))$('#soc-open').textContent=d.soc_open??0;if($('#soc-critical'))$('#soc-critical').textContent=(d.soc_critical??0)+' critical';if($('#adaptive'))$('#adaptive').textContent=d.adaptive||'OFF';if($('#maintenance'))$('#maintenance').textContent=d.maintenance?'maintenance '+(d.maintenance_seconds||0)+'s':'maintenance off';
    const body=$('#players');body.innerHTML='';
    (d.players||[]).forEach(p=>{const tr=document.createElement('tr');tr.innerHTML=`<td><b>${esc(p.name)}</b></td><td>${esc(p.ip)}</td><td>${pill(p.two_factor)}</td><td>${pill(p.new_ip)}</td><td>${pill(p.locked)}</td><td class="${riskClass(p.risk_level)}"><b>${p.risk}/100</b> · ${esc(p.risk_level)}</td>`;body.appendChild(tr)});
    $('#empty').style.display=(d.players||[]).length?'none':'block';
    $('#login').classList.add('hidden');$('#dashboard').classList.remove('hidden');$('#conn-state').textContent='SOC ONLINE';$('#conn-dot').className='dot online';
    loadIncidents();
  }catch(e){lock(e.message)}
}
function lock(msg=''){$('#dashboard').classList.add('hidden');$('#login').classList.remove('hidden');$('#conn-state').textContent='LOCKED';$('#conn-dot').className='dot offline';$('#login-error').textContent=msg;if(timer){clearInterval(timer);timer=null}}
$('#token-form').addEventListener('submit',async e=>{e.preventDefault();const submit=$('#token-form button');submit.disabled=true;$('#login-error').textContent='Verificando credenciales…';try{const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:formBody({username:$('#username').value.trim(),password:$('#password').value})});const d=await r.json();if(!r.ok)throw new Error(d.error==='rate-limited'?'Demasiados intentos. Espera unos minutos.':'Usuario o contraseña incorrectos.');token=d.token;sessionStorage.setItem('plf-token',token);$('#password').value='';await load();if(!timer)timer=setInterval(load,5000)}catch(err){$('#login-error').textContent=err.message}finally{submit.disabled=false}});
$('#refresh').addEventListener('click',load);if($('#refresh-incidents'))$('#refresh-incidents').addEventListener('click',loadIncidents);$('#logout').addEventListener('click',()=>{if(token.startsWith('plfs_'))fetch('/api/logout',{method:'POST',headers:auth()}).catch(()=>{});sessionStorage.removeItem('plf-token');token='';lock()});
$('#incident-close').addEventListener('click',()=>$('#incident-modal').classList.add('hidden'));$('#incident-modal').addEventListener('click',e=>{if(e.target.id==='incident-modal')$('#incident-modal').classList.add('hidden')});$('#incident-ack').addEventListener('click',()=>incidentAction('acknowledge'));$('#incident-resolve').addEventListener('click',()=>incidentAction('close'));document.addEventListener('keydown',e=>{if(e.key==='Escape')$('#incident-modal').classList.add('hidden')});
document.querySelectorAll('[data-action]').forEach(b=>b.addEventListener('click',async()=>{const action=b.dataset.action;if((action==='lockdown_on'||action==='lockdown_off')&&!confirm('Confirm security action: '+action+'?'))return;$('#action-result').textContent='Submitting '+action+'…';try{const r=await fetch('/api/action',{method:'POST',headers:{...auth(),'Content-Type':'application/x-www-form-urlencoded'},body:'action='+encodeURIComponent(action)});const text=await r.text();$('#action-result').textContent='HTTP '+r.status+' · '+text;setTimeout(load,450)}catch(e){$('#action-result').textContent=e.message}}));
if(token){load();timer=setInterval(load,5000)}
