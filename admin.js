const API='https://freetoolbox-admin-api.onrender.com/api';
let csrf='';
let setupToken='';
const $=s=>document.querySelector(s);
async function call(path,opts={}){const headers={'Content-Type':'application/json',...(opts.headers||{})};if(csrf)headers['X-CSRF-Token']=csrf;if(path==='/setup')headers['X-Setup-Token']=$('#setupToken').value.trim();const r=await fetch(API+path,{...opts,headers,credentials:'include'});let data={};try{data=await r.json()}catch{}if(!r.ok)throw new Error(data.error||'Request failed');return data}
function showDashboard(){ $('#auth').hidden=true;$('#dashboard').hidden=false;loadStats();loadContent();loadSettings();}
async function init(){try{const status=await call('/setup-status');if(!status.configured){$('#authTitle').textContent='Create administrator';$('#authHelp').textContent='First-time setup: choose a unique username and a strong password of at least 12 characters.';$('#authButton').textContent='Create administrator';$('#password').autocomplete='new-password';$('#authForm').dataset.mode='setup';$('#setupTokenWrap').hidden=false;return;}const me=await call('/me');csrf=me.csrfToken;showDashboard();}catch(e){if(e.message==='Authentication required'||e.message==='Request failed')return;$('#authMessage').textContent=e.message;}}
$('#authForm').addEventListener('submit',async e=>{e.preventDefault();$('#authMessage').textContent='';try{const mode=e.currentTarget.dataset.mode==='setup'?'setup':'login';const result=await call('/'+mode,{method:'POST',body:JSON.stringify({username:$('#username').value,password:$('#password').value})});csrf=result.csrfToken;showDashboard();}catch(err){$('#authMessage').textContent=err.message;}});
$('#logout').onclick=async()=>{try{await call('/logout',{method:'POST',body:'{}'});}catch{}csrf='';location.reload();};
document.querySelectorAll('nav button').forEach(b=>b.onclick=()=>{document.querySelectorAll('nav button').forEach(x=>x.classList.toggle('active',x===b));document.querySelectorAll('.tab').forEach(x=>x.hidden=x.id!==b.dataset.tab);});
async function loadStats(){try{const s=await call('/stats');$('#totalViews').textContent=s.total_views;$('#views7d').textContent=s.views_7d;$('#viewsToday').textContent=s.views_today;}catch(e){}}
async function loadContent(){try{const d=await call('/content');$('#contentList').textContent=JSON.stringify(d.items,null,2);}catch(e){$('#contentList').textContent=e.message;}}
async function loadSettings(){try{const d=await call('/settings');$('#settingsList').textContent=JSON.stringify(d.items,null,2);}catch(e){$('#settingsList').textContent=e.message;}}
$('#saveContent').onclick=async()=>{try{const key=$('#contentKey').value.trim(),value=JSON.parse($('#contentValue').value);await call('/content/'+encodeURIComponent(key),{method:'PUT',body:JSON.stringify({value})});await loadContent();alert('Saved');}catch(e){alert(e.message);}};
$('#loadContent').onclick=loadContent;
$('#saveSetting').onclick=async()=>{try{const key=$('#settingKey').value.trim(),value=JSON.parse($('#settingValue').value);await call('/settings/'+encodeURIComponent(key),{method:'PUT',body:JSON.stringify({value})});await loadSettings();alert('Saved');}catch(e){alert(e.message);}};
init();