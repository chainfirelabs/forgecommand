'use strict';
/* Stage 17a.4 (D-035): the sign-in page. It holds no data and decides nothing: the controller checks every password, setup code and authenticator code, answers a wrong
   name and a wrong password in exactly the same words, and makes a failing address and a failing account wait a little longer each time (never for good).
   A setup link (<dashboard address>/sign-in#setup=<code>) is handled like the token link: the code is read once into this page's memory and removed from the address bar
   and the history at once. The session credential that comes back is kept in this tab (sessionStorage), or in this browser's local storage only when the person chose
   "Remember this device", and travels only in the Authorization header. Passwords are never stored by this page: the fields are cleared as soon as they are sent. */
(function(){
const $=id=>document.getElementById(id);
const P={setup:'',busy:false,oidc:null,emergency:''};
const PENDING='forgecommand.oidc';   /* the trip to the identity provider and back: a random value that ties the way back to this tab, and where to go next. Never a credential, a code or a state. */
function el(tag,className,value){const result=document.createElement(tag);if(className)result.className=className;if(value!==undefined&&value!==null)result.textContent=String(value);return result;}
const TASK_ID=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;   /* (the controller's own rule for a task id, as in status.js) */
function safeNext(wanted){      /* a plain path of this site, or the Agent Map with one task id as #task=<encoded id> (R24-TASK-POLISH); nothing else, so no address of another site and no script can follow the sign-in */
  if(typeof wanted!=='string')return '';
  if(/^\/[A-Za-z0-9/_.-]{0,100}$/.test(wanted)&&wanted.indexOf('//')===-1&&wanted!=='/sign-in')return wanted;
  const found=/^\/agent-map#task=([A-Za-z0-9%._-]{1,400})$/.exec(wanted);
  if(found){try{const id=decodeURIComponent(found[1]);if(TASK_ID.test(id)&&wanted==='/agent-map#task='+encodeURIComponent(id))return wanted;}catch(error){}}
  return '';
}
function nextPath(){
  try{
    const query=new URLSearchParams(window.location.search||'');const wanted=safeNext(query.get('next')||'');
    if(wanted==='/agent-map'){      /* (the page that sent this person here kept the task of the Agent Map as the fragment of this address: a browser sends it to no server) */
      const task=safeNext('/agent-map'+String(window.location.hash||''));
      if(task)return task;
    }
    if(wanted)return wanted;
  }catch(error){}
  return '/work';
}
/* ---- the links a QR code holds: a setup code or a device token, taken once and removed from the address ---- */
(function takeLinks(){
  try{
    const hash=(window.location&&typeof window.location.hash==='string')?window.location.hash:'';
    if(!hash)return;
    if(/^#task=/.test(hash))return;      /* (R24-TASK-POLISH: an Agent Map task is no secret; it stays in the address so a reload of this page still carries it, and nextPath checks it) */
    const setup=/^#setup=([A-Za-z2-7-]{20,30})$/.exec(hash);
    if(setup)P.setup=setup[1];
    const emergency=/^#emergency=([A-Za-z0-9_-]{32,128})$/.exec(hash);   /* FC-EMERGENCY-EXEC: a one-time emergency link, read once into this page's memory and removed from the address like the others */
    if(emergency)P.emergency=emergency[1];
    const token=new RegExp('^#token=(fct'+'1\\.[0-9a-f]{16}\\.[0-9a-f]{64})$').exec(hash);   /* (written in two pieces so that no page asset holds a token-shaped string) */
    if(token)P.link=token[1];   /* (read once into this page's memory; stored only when the person presses "Use this token", so a link someone else sent never signs this tab in by itself) */
    if(window.history&&typeof window.history.replaceState==='function')window.history.replaceState(null,'',window.location.pathname+(window.location.search||''));
  }catch(error){}
})();
/* ---- the identity provider's way back: ?code=...&state=... (or ?error=...) is read once into this page's memory and removed from the address and the history at once ---- */
(function takeCallback(){
  try{
    const query=new URLSearchParams(window.location.search||'');
    const code=query.get('code')||'',state=query.get('state')||'',failure=query.get('error')||'',issuer=query.get('iss')||'';
    if(!code&&!state&&!failure)return;
    P.oidc={code:code,state:state,issuer:issuer.length<=300?issuer:'',failed:!!failure};
    if(window.history&&typeof window.history.replaceState==='function')window.history.replaceState(null,'',window.location.pathname);
  }catch(error){}
})();
/* ---- FC-31.9d, P2-04: "Emergency sign-in".  The emergency panel (/admin) answers only a browser on the workstation itself, so on a loopback address a quiet link goes there; on any
   other address the page itself says what to do (the guide is behind sign-in, so a link to it would bounce a locked-out person back here).  The page's own address decides; no server field, no probe. ---- */
(function emergencyLink(){
  const line=$('emergency-line'),help=$('emergency-help');if(!line||!help)return;
  let host='';try{host=String(window.location.hostname||'').toLowerCase();}catch(error){host='';}
  const here=host==='127.0.0.1'||host==='localhost'||host==='[::1]'||host==='::1';
  if(here){line.hidden=false;help.hidden=true;}
})();
function say(message){const target=$('sign-in-message');if(target)target.textContent=message;}
function showError(id,message){const node=$(id);node.textContent=message;node.hidden=false;}
function clearErrors(){['sign-in-error','setup-error'].forEach(id=>{const node=$(id);node.textContent='';node.hidden=true;});}
/* ---- FC-31.0: the ways to sign in are tabs (one panel at a time).  The identity provider's tab appears only when the controller says one is set up.  The tabs only show and hide
   the panels that were always there; every field, every id and every request is unchanged. ---- */
const METHODS=[['oidc','oidc-panel','method-oidc'],['password','password-panel','method-password'],['setup','setup-panel','method-setup'],['token','token-panel','method-token']];
function selectMethod(name){
  METHODS.forEach(([key,panelId,tabId])=>{
    const panel=$(panelId),tab=$(tabId);if(!panel||!tab)return;
    const on=key===name;panel.hidden=!on;tab.setAttribute('aria-selected',on?'true':'false');tab.tabIndex=on?0:-1;
  });
}
function methodKeydown(event){
  const key=event&&event.key;if(key!=='ArrowRight'&&key!=='ArrowLeft'&&key!=='Home'&&key!=='End')return;
  const shown=METHODS.filter(item=>{const tab=$(item[2]);return tab&&!tab.hidden;});if(!shown.length)return;
  const at=shown.findIndex(item=>$(item[2]).getAttribute('aria-selected')==='true');
  let next=at<0?0:at;
  if(key==='ArrowRight')next=(next+1)%shown.length;else if(key==='ArrowLeft')next=(next+shown.length-1)%shown.length;else if(key==='Home')next=0;else next=shown.length-1;
  if(typeof event.preventDefault==='function')event.preventDefault();
  selectMethod(shown[next][0]);const tab=$(shown[next][2]);if(tab&&typeof tab.focus==='function')tab.focus();
}
function wireMethods(){
  METHODS.forEach(([key,panelId,tabId])=>{const tab=$(tabId);if(!tab)return;tab.addEventListener('click',()=>selectMethod(key));tab.addEventListener('keydown',methodKeydown);});
}
const TOO_MANY='Too many sign-in attempts from here; wait a few minutes and try again. The failed attempts may not have been yours, and your password is unchanged.';
function refusalOf(result,fallback){
  /* a 429 from the controller says how long to wait; a 429 from a proxy in front of it is not our JSON, so it gets the plain words above */
  if(result.status===429&&!(result.body&&typeof result.body==='object'&&result.body.message&&result.body.not_controller!==true))return TOO_MANY;
  return messageOf(result.body,fallback);
}
function messageOf(body,fallback){if(body&&typeof body==='object'){if(body.error&&typeof body.error==='object'&&body.error.message)return body.error.message;if(body.message)return body.message;}return fallback;}
function keep(body,remember){
  /* the credential is kept where the person chose and nowhere else; the other place is emptied so an old one cannot linger */
  try{window.sessionStorage.removeItem('forgecommand.token');}catch(error){}
  try{window.localStorage.removeItem('forgecommand.token');}catch(error){}
  try{if(remember)window.localStorage.setItem('forgecommand.token',body.session);else window.sessionStorage.setItem('forgecommand.token',body.session);}catch(error){}
}
/* FC-37.1 (U9): this page loads no shared script (it has no sidebar and no safety bar), so it carries its own copy of the deadlines.  They are the numbers in shell.js (a read 20 s, a credential write 60 s); a test keeps the two
   in step.  The deadline covers the whole answer, the body too.  A sign-in that is not answered in time is reported as "could not be confirmed" and is never sent again by this page. */
const DEADLINES={read:20000,credential:60000};
const NO_ANSWER_IN_TIME='No answer came in time, so it could not be confirmed whether you are signed in. Nothing was sent again. Check your connection, then try again.';
function within(kind,path,init){
  const controller=typeof AbortController==='function'?new AbortController():null;
  let stop;const gate=new Promise((resolve,reject)=>{stop=()=>{const late=new Error(NO_ANSWER_IN_TIME);late.timedOut=true;reject(late);if(controller){try{controller.abort();}catch(error){}}};});
  gate.catch(()=>{});
  const timer=setTimeout(stop,DEADLINES[kind]);
  const options=Object.assign({},init||{});if(controller)options.signal=controller.signal;
  let whole;
  const reader=window.ForgeAnswer&&window.ForgeAnswer.read;      /* (R22: theme.js, the one reader of a post's answer: a refusal from a proxy in front reads as that, never as a wrong password) */
  try{whole=fetch(path,options).then(async response=>{if(reader)return reader(path,options,response);const text=typeof response.text==='function'?await response.text():null;return {status:response.status,ok:response.ok,headers:response.headers,json:async()=>text===null?response.json():JSON.parse(text)};});}
  catch(error){clearTimeout(timer);return Promise.reject(error);}
  return Promise.race([whole,gate]).finally(()=>clearTimeout(timer));
}
function noAnswer(error,fallback){return error&&error.timedOut&&error.message?error.message:fallback;}
async function post(payload){
  const response=await within('credential','/api/v1/sign-in',{method:'POST',credentials:'omit',cache:'no-store',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
  let body={};try{body=await response.json();}catch(error){body={};}
  return {status:response.status,body:body};
}
function finish(body,remember,wanted){
  keep(body,remember);
  say(body.message||'Signed in.');
  $('state').textContent='Signed in. Opening Work…';
  try{window.location.assign(wanted||nextPath());}catch(error){}
}
/* ---- sign in with the identity provider (Stage 17a.5): only when the controller says one is set up ---- */
function showProvider(label){
  const panel=$('oidc-panel');if(!panel)return;
  $('oidc-label').textContent=label||'your identity provider';
  const tab=$('method-oidc');if(tab)tab.hidden=false;
  const first=$('method-password');
  if(!first||first.getAttribute('aria-selected')!=='false')selectMethod('oidc');   /* (the provider comes first, unless the person already moved to another way, for example through a setup link; then its tab is there to choose) */
}
function rememberOffer(days){   /* AUTH-12: the administrator's remembered sign-in lifetime; 0 means the box is not offered */
  for(const id of ['sign-in-remember','setup-remember']){
    const box=$(id);if(!box)continue;
    const row=box.parentElement;const label=row?row.querySelector('label[for="'+id+'"]'):null;
    if(days===0){box.checked=false;if(row)row.hidden=true;continue;}
    if(label)label.textContent='Remember this device for '+days+' day'+(days===1?'':'s');
  }
}
async function checkProvider(){
  try{
    const response=await within('read','/api/v1/sign-in/oidc/start?check=true',{method:'GET',credentials:'omit',cache:'no-store'});
    if(!response.ok)return false;
    const body=await response.json();
    if(body&&typeof body.remember_days==='number')rememberOffer(body.remember_days);
    if(body&&body.configured===true&&typeof body.label==='string'){showProvider(body.label);return true;}
  }catch(error){}
  return false;
}
function providerError(message){
  say(message);
  const node=$('oidc-error');if(node){node.textContent=message;node.hidden=false;}
}
async function providerStart(){
  if(P.busy)return;
  const node=$('oidc-error');if(node){node.textContent='';node.hidden=true;}
  P.busy=true;$('oidc-start').disabled=true;
  try{
    const bytes=new Uint8Array(24);window.crypto.getRandomValues(bytes);
    const binding=Array.prototype.map.call(bytes,b=>('0'+b.toString(16)).slice(-2)).join('');
    try{window.sessionStorage.setItem(PENDING,JSON.stringify({binding:binding,next:nextPath()}));}catch(error){}
    const response=await within('read','/api/v1/sign-in/oidc/start',{method:'GET',credentials:'omit',cache:'no-store',headers:{'X-ForgeCommand-Sign-In-Binding':binding,'X-ForgeCommand-Dashboard':window.location.origin}});
    let body={};try{body=await response.json();}catch(error){body={};}
    if(response.status===200&&typeof body.authorization_url==='string'){
      const target=new URL(body.authorization_url);
      if(target.protocol==='https:'||target.protocol==='http:'){window.location.assign(target.href);return;}
    }
    try{window.sessionStorage.removeItem(PENDING);}catch(error){}
    providerError(refusalOf({status:response.status,body:body},'Sign-in with the identity provider could not be started. Use your password, or try again in a moment.'));
  }catch(error){
    providerError(noAnswer(error,'The controller did not answer, so nothing was done. Check your connection and try again.'));
  }finally{P.busy=false;$('oidc-start').disabled=false;}
}
async function providerFinish(){
  let info={binding:'',next:''};
  try{const text=window.sessionStorage.getItem(PENDING);if(text)info=Object.assign(info,JSON.parse(text));window.sessionStorage.removeItem(PENDING);}catch(error){}
  const wanted=safeNext(info.next)||'/work';
  const callback=P.oidc;P.oidc=null;
  if(callback.failed||!callback.code||!callback.state){
    await checkProvider();
    providerError('The identity provider did not complete the sign-in. Start it again, or use your password.');
    return;
  }
  if(typeof info.binding!=='string'||info.binding.length<32){
    await checkProvider();
    providerError('This sign-in was not started in this browser tab, so it was not finished. Start it again from this page.');
    return;
  }
  $('state').textContent='Finishing your sign-in…';
  P.busy=true;
  try{
    const sent={code:callback.code,state:callback.state,binding:info.binding};
    if(callback.issuer)sent.iss=callback.issuer;
    const result=await post({oidc:sent});
    if(result.status===200&&result.body.session){finish(result.body,false,wanted);return;}
    await checkProvider();
    providerError(refusalOf(result,'The sign-in was not accepted. Nothing was done. Start it again, or use your password.'));
  }catch(error){
    await checkProvider();
    providerError(noAnswer(error,'The controller did not answer, so nothing was done. Check your connection and try again.'));
  }finally{P.busy=false;$('state').textContent='Sign in with your name and password.';}
}
async function passwordSubmit(event){
  event.preventDefault();if(P.busy)return;
  clearErrors();
  const name=$('sign-in-name').value.trim(),password=$('sign-in-password').value,code=$('sign-in-code').value.trim();
  if(!name||!password){showError('sign-in-error','Enter your name and your password.');return;}
  const payload={name:name,password:password,remember:$('sign-in-remember').checked};
  if(!$('code-wrap').hidden&&code)payload.code=code;
  P.busy=true;$('sign-in-submit').disabled=true;
  try{
    const result=await post(payload);
    if(result.body&&result.body.error==='authenticator_required'){
      /* P3-04: the password was accepted and only the code is missing, so the password stays in its field (no retyping), the request is a notice, not an error, and the cursor goes to the code */
      $('code-wrap').hidden=false;
      say(messageOf(result.body,'Enter the 6-digit code from your authenticator app to finish signing in.'));$('sign-in-code').focus();
      return;
    }
    $('sign-in-password').value='';
    if(result.status===200&&result.body.session){$('sign-in-code').value='';finish(result.body,payload.remember);return;}
    showError('sign-in-error',refusalOf(result,'The sign-in was not accepted. Nothing was done.'));
  }catch(error){showError('sign-in-error',noAnswer(error,'The controller did not answer, so nothing was done. Check your connection and try again.'));}
  finally{P.busy=false;$('sign-in-submit').disabled=false;}
}
async function setupSubmit(event){
  event.preventDefault();if(P.busy)return;
  clearErrors();
  const code=$('setup-code').value.trim(),first=$('setup-password').value,again=$('setup-again').value,auth=$('setup-auth').value.trim();
  if(!code){showError('setup-error','Enter the setup code an administrator gave you.');return;}
  if(!first){showError('setup-error','Choose a password.');return;}
  if(first!==again){showError('setup-error','The two passwords are different. Type the same password twice, so a typing slip does not lock you out.');return;}
  const payload={setup_code:code,password:first,remember:$('setup-remember').checked};
  if(!$('setup-code-wrap').hidden&&auth)payload.code=auth;
  P.busy=true;$('setup-submit').disabled=true;
  try{
    const result=await post(payload);
    if(result.body&&result.body.error==='authenticator_required'){
      /* P3-04: as on the Password tab, the chosen password stays and only the code is asked for, as a notice */
      $('setup-code-wrap').hidden=false;
      say(messageOf(result.body,'Enter the 6-digit code from your authenticator app as well.'));$('setup-auth').focus();
      return;
    }
    $('setup-password').value='';$('setup-again').value='';
    if(result.status===200&&result.body.session){$('setup-code').value='';P.setup='';$('setup-auth').value='';finish(result.body,payload.remember);return;}
    showError('setup-error',refusalOf(result,'The setup code was not accepted. Nothing was done.'));
  }catch(error){showError('setup-error',noAnswer(error,'The controller did not answer, so nothing was done. Check your connection and try again.'));}
  finally{P.busy=false;$('setup-submit').disabled=false;}
}
/* ---- FC-EMERGENCY-EXEC: a one-time emergency link (issued at the command line inside the controller's container or pod).  The secret is sent once, in the body, and never stored here; what comes
   back is an emergency session for the Admin page, kept in this tab only. ---- */
function emergencyError(message){const node=$('emergency-link-error');if(node){node.textContent=message;node.hidden=false;}say(message);}
async function redeemEmergency(secret){
  if(P.busy)return;
  const node=$('emergency-link-error');if(node){node.textContent='';node.hidden=true;}
  P.busy=true;
  try{
    const response=await within('credential','/api/v1/sign-in/emergency-link',{method:'POST',credentials:'omit',cache:'no-store',headers:{'Content-Type':'application/json'},body:JSON.stringify({link:secret})});
    let body={};try{body=await response.json();}catch(error){body={};}
    if(response.status===200&&typeof body.session==='string'){
      try{window.sessionStorage.removeItem('forgecommand.token');window.localStorage.removeItem('forgecommand.token');}catch(error){}
      try{window.sessionStorage.setItem('forgecommand.emergency',body.session);}catch(error){}
      say(body.message||'Signed in as the emergency administrator.');
      try{window.location.assign('/admin');}catch(error){}
      return;
    }
    emergencyError(refusalOf({status:response.status,body:body},'The emergency link was not accepted. Nothing was done.'));
  }catch(error){emergencyError(noAnswer(error,'The controller did not answer, so nothing was done. Check your connection and try again.'));}
  finally{P.busy=false;}
}
function emergencySubmit(event){
  event.preventDefault();
  const input=$('emergency-link-input');let value=input.value.trim();input.value='';
  const at=value.indexOf('#emergency=');if(at>=0)value=value.slice(at+'#emergency='.length);   /* (a whole pasted link works as well as the secret alone) */
  if(!/^[A-Za-z0-9_-]{32,128}$/.test(value)){emergencyError('That is not an emergency link. Paste the whole link, or the secret alone, exactly as it was shown.');return;}
  redeemEmergency(value);
}
function tokenSubmit(event){
  event.preventDefault();
  const input=$('token-input');const entered=input.value.trim();input.value='';if(!entered)return;
  try{window.sessionStorage.removeItem('forgecommand.token');window.localStorage.removeItem('forgecommand.token');}catch(error){}
  try{window.sessionStorage.setItem('forgecommand.token',entered);}catch(error){}
  try{window.location.assign(nextPath());}catch(error){}
}
function wire(){
  wireMethods();
  if($('oidc-start'))$('oidc-start').addEventListener('click',providerStart);
  if(P.oidc)providerFinish();else checkProvider();
  $('password-form').addEventListener('submit',passwordSubmit);
  $('setup-form').addEventListener('submit',setupSubmit);
  $('token-form').addEventListener('submit',tokenSubmit);
  if($('emergency-form'))$('emergency-form').addEventListener('submit',emergencySubmit);
  if(P.emergency){const held=P.emergency;P.emergency='';$('state').textContent='Signing in with the emergency link…';redeemEmergency(held);}
  if(P.link){
    selectMethod('token');
    $('token-input').value=P.link;P.link='';
    $('state').textContent='This sign-in link is for a device. Press "Use this token" only if you asked for it: this tab then acts as the device the link belongs to.';
    say('A device sign-in link was filled in. Use it only if you asked for it.');
  }
  if(P.setup){
    selectMethod('setup');
    $('setup-code').value=P.setup;
    $('state').textContent='Choose your password to finish setting up.';
    say('Your setup code was filled in. Choose a password below.');
    $('setup-password').focus();
  }
}
wire();
})();
