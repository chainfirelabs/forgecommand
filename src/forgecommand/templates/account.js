'use strict';
/* Stage 17a.4 (D-035): Your account. The password, the authenticator code and the person's own sign-ins. This page decides nothing: every change is an intent the
   controller checks (the current password or an authenticator code is part of the request), and a wrong one counts like a wrong sign-in. Passwords and codes are typed
   into fields that are cleared as soon as they are sent; nothing here keeps them. The authenticator key and QR code are shown once, when the setup starts, and removed
   when it is confirmed or cancelled. Nothing is built from markup: text is always set as text. */
(function(){
const $=id=>document.getElementById(id);
const C={view:null,pending:false,busy:false,prefs:false,prefBusy:false,who:null,rows:new Map(),lines:new Map()};
function shell(){return window.ForgeShell||null;}
function el(tag,className,value){const result=document.createElement(tag);if(className)result.className=className;if(value!==undefined&&value!==null)result.textContent=String(value);return result;}
function savedToken(){
  try{const value=window.sessionStorage.getItem('forgecommand.token');if(value)return value;}catch(error){}
  try{return window.localStorage.getItem('forgecommand.token')||'';}catch(error){return '';}
}
function forget(){try{window.sessionStorage.removeItem('forgecommand.token');}catch(error){}try{window.localStorage.removeItem('forgecommand.token');}catch(error){}}
function headers(extra){const result=Object.assign({},extra||{});const token=savedToken();if(token)result.Authorization='Bearer '+token;return result;}
/* FC-37.1 (U9): a read goes through the shared shell script when it is there, so it has the shared deadline (a stalled answer fails the read instead of freezing the page). */
async function get(path){const door=shell();const response=door&&typeof door.get==='function'?await door.get(path):await fetch(path,{credentials:'omit',cache:'no-store',headers:headers({})}).then(answer=>window.ForgeAnswer?window.ForgeAnswer.read(path,{},answer):answer);let body={};try{body=await response.json();}catch(error){body={};}return {status:response.status,body:body};}
function unknown(error,fallback){return error&&error.outcomeUnknown&&error.message?error.message:fallback;}      /* (a send that ended without an answer says the outcome is unknown, in the shell's words) */
/* FC-37.6b2: a block is drawn again only when what it shows changed (its signature); the same node is put back in place, so it is not announced again and keeps focus (ForgeShell.place) */
function put(box,nodes){const door=shell();if(door&&typeof door.place==='function')door.place(box,nodes,['refresh','main']);else box.replaceChildren(...nodes);}
function said(message){const target=$('account-message');if(target)target.textContent=message;}
function state(message){const target=$('state');if(target)target.textContent=message;}
function when(value,exact){if(!value)return 'never';const door=window.ForgeShell;const read=door&&typeof door.when==='function'?door.when(value,{exact:exact===true}):null;return read===null?String(value):read;}      /* FC-31.6g2 (D-129): the shell's one clock, in the viewer's time zone; a cell or a label before a value uses the default form, a time inside a sentence passes exact */
function messageOf(result,fallback){const body=result&&result.body||{};if(body.error&&typeof body.error==='object'&&body.error.message)return body.error.message;return body.message||fallback;}
function showError(id,message){const node=$(id);node.textContent=message;node.hidden=false;}
function clearError(id){const node=$(id);node.textContent='';node.hidden=true;}
function words(seconds){const say=(n,unit)=>n+' '+unit+(n===1?'':'s');if(seconds>=86400)return say(Math.round(seconds/86400),'day');if(seconds>=3600)return say(Math.round(seconds/3600),'hour');return say(Math.round(seconds/60),'minute');}

/* ---- an intent, the way the controller wants it: read the state, then send the change bound to it ---- */
async function act(intent,target,params){
  const reading=await get('/api/v1/intents/precondition?type='+encodeURIComponent(intent)+'&target='+encodeURIComponent(target));
  if(reading.status!==200)return {ok:false,status:reading.status,message:messageOf(reading,'The controller could not read your account, so nothing was done.')};
  const door=shell();
  const envelope=door.act.buildEnvelope(intent,target,params,reading.body.precondition_digest,door.act.randomKey());
  const result=await door.act.sendIntent(envelope);
  if(result.body&&result.body.idempotent_replay===true)return {ok:false,replay:true,status:200,message:result.body.message};      /* (R1) an answer from the record of an earlier request is never reported as this change */
  if(result.status===200&&result.body.outcome==='SUCCEEDED')return {ok:true,result:result.body.result||{},once:result.body.once||null};
  if(result.status===412)return {ok:false,status:412,message:'Your account changed while you were looking, so nothing was done. Select Refresh to see it as it is now, then try again.'};
  return {ok:false,status:result.status,message:messageOf(result,'The request was not accepted (status '+result.status+'). Nothing was done.')};
}

/* ---- the page ---- */
function renderWho(){
  const target=$('who');
  const view=C.view;
  const sig=JSON.stringify([view.account||null,view.sign_in||null]);
  const kind=(view.sign_in||{}).kind;$('sign-out').hidden=!view.account||(kind!=='password'&&kind!=='oidc');
  if(C.who&&C.who.sig===sig&&C.who.node.parentNode===target)return;      /* FC-37.6b2: the same account and sign-in as drawn: left as it is */
  const item=el('div','item');C.who={sig:sig,node:item};
  if(!view.account){
    item.append(el('p','','This device does not belong to a person\'s account, so there is nothing to manage here.'));
    item.append(el('p','quiet','An administrator can attach it to an account on the workstation (forgecommand account attach).'));
    put(target,[item]);return;
  }
  item.append(el('p','',view.account.name+' · '+(view.account.role==='admin'?'Admin':'Operator')));
  const how=view.sign_in||{};
  if(how.kind==='oidc'){
    item.append(el('p','quiet','Signed in through the identity provider on '+(how.device||'this browser')+'. '+(how.remembered?'Remembered on this device':'Not remembered')+'; it ends '+when(how.expires_at,true)+' at the latest, or after '+words(how.idle_limit_seconds)+' without use. Your role comes from your groups at the provider every time you sign in.'));
  }else if(how.kind==='password'){
    item.append(el('p','quiet','Signed in with a password'+(how.method==='password+authenticator'?' and an authenticator code':'')+' on '+(how.device||'this browser')+'. '+(how.remembered?'Remembered on this device':'Not remembered')+'; it ends '+when(how.expires_at,true)+' at the latest, or after '+words(how.idle_limit_seconds||7200)+' without use.'));
  }else{
    item.append(el('p','quiet','You are using an access token on this device. An administrator can revoke a token; there is no sign-out for it.'));
  }
  put(target,[item]);
}
function renderPassword(){
  const view=C.view;
  const section=$('password-section');section.hidden=!view.account;
  if(!view.account)return;
  if(view.provider){
    $('pw-status').textContent='Your account signs in through the identity provider, so it has no password here. Change your password, and your groups, at the provider.';
    $('pw-form').hidden=true;return;
  }
  $('pw-status').textContent=view.password&&view.password.set?('Your password was set '+when(view.password.set_at,true)+'.'):'Your account has no password yet. An administrator can give you a one-time setup code. Use it on the sign-in page to choose a password, then come back here to add an authenticator app.';
  $('pw-form').hidden=!(view.password&&view.password.set);
}
/* FC-31.6e3b (D-125): the authenticator's state is a pill, by exact match; anything else is neutral. An identity-provider account shows none (its second factor is managed there). */
const AUTH_PILL={active:['ok','On'],none:['','Off'],pending:['','Setup not finished']};
function authPill(view){
  const node=$('auth-pill'),door=shell();if(!node)return;
  if(view.provider||!door||typeof door.pill!=='function'){node.hidden=true;return;}
  const value=view.authenticator,found=typeof value==='string'&&Object.prototype.hasOwnProperty.call(AUTH_PILL,value)?AUTH_PILL[value]:['','State not recognized'];
  door.pill(found[0],found[1],node);node.hidden=false;
}
function renderAuthenticator(){
  const view=C.view;
  const section=$('auth-section');section.hidden=!view.account;
  if(!view.account){$('auth-pill').hidden=true;return;}
  authPill(view);
  if(view.provider){
    $('auth-start-form').hidden=true;$('auth-off-form').hidden=true;$('auth-pending').hidden=true;
    $('auth-status').textContent='Second-factor sign-in is managed at the identity provider for this account.';
    return;
  }
  const hasPassword=!!(view.password&&view.password.set);
  const active=view.authenticator==='active';
  $('auth-start-form').hidden=active||C.pending||!hasPassword;
  $('auth-off-form').hidden=!active;
  $('auth-pending').hidden=!C.pending;
  $('auth-status').textContent=active?'Signing in with your password also needs the 6-digit code from your app. If you lose the app, an administrator can clear it.':
    (hasPassword?'You can add an authenticator app: signing in then needs your password and a 6-digit code.':'An authenticator adds a code to your password, so it needs a password first. Choose one on the sign-in page with a one-time setup code from an administrator, then come back here.');
}
function renderSessions(){
  const target=$('sessions');
  const view=C.view;
  const list=view.sessions||[];
  $('sessions-others').hidden=!(list.length>1||(list.length===1&&!list[0].this_one));
  const door=shell(),back=door&&typeof door.holdFocus==='function'?door.holdFocus(target):()=>{};      /* FC-31.6f2: a changed entry is drawn anew and its Technical details move into the new item, which would drop focus from the summary; read it first, put it back after */
  const nodes=[],seen=new Set(),lineOf=message=>{const have=C.lines.get(message)||el('p','empty',message);C.lines.set(message,have);return have;};
  if(!view.account)nodes.push(lineOf('No account.'));
  else if(!list.length)nodes.push(lineOf('No browser sign-ins are active.'));
  else list.forEach(entry=>{
    const id=String(entry.session_id),sig=JSON.stringify(Object.assign({},entry,{last_seen_at:0}));      /* FC-37.6b2: the time of last use changes on its own; it is updated in its own span, not by a new block */
    seen.add(id);let have=C.rows.get(id);
    if(!have||have.sig!==sig){have=drawSession(entry,sig);C.rows.set(id,have);}
    const used=have.used,text=when(entry.last_seen_at);if(used.textContent!==text)used.textContent=text;
    nodes.push(have.node);
  });
  Array.from(C.rows.keys()).forEach(id=>{if(!seen.has(id))C.rows.delete(id);});
  put(target,nodes);
  back(['refresh','main']);
}
function techBlock(key,rows){
  const wrap=el('div','tech-rule'),door=shell(),fixed=rows.map(pair=>[pair[0],pair[1]===null||pair[1]===undefined||String(pair[1]).trim()===''?'Not recorded':String(pair[1])]);
  if(door&&typeof door.techDetails==='function')wrap.append(door.techDetails(key,fixed));
  return wrap;
}
function drawSession(entry,sig){
  const item=el('div','item');
  const title=el('h3','',entry.device||'A browser');
  const door=shell();
  if(entry.this_one===true&&door&&typeof door.pill==='function'){const head=el('div','pill-head');head.append(title,door.pill('ok','This sign-in'));item.append(head);}
  else item.append(title);
  item.append(el('p','',(entry.method==='oidc'?'Identity provider':entry.method==='password+authenticator'?'Password and authenticator':'Password')+' · '+(entry.remembered?'remembered':'not remembered')+' · from '+(entry.address||'an unknown address')));
  const used=el('span','');used.setAttribute('aria-live','off');used.textContent=when(entry.last_seen_at);
  const quiet=el('p','quiet');quiet.append('Signed in '+when(entry.signed_in_at)+' · last used ',used,' · ends '+when(entry.expires_at,true)+' at the latest, or after '+words(entry.idle_limit_seconds)+' without use');
  item.append(quiet);
  const row=el('div','buttons');
  const button=el('button','secondary',entry.this_one?'Sign out of this one':'End this sign-in');button.type='button';button.setAttribute('data-focus-key','end:'+entry.session_id);
  button.addEventListener('click',()=>endSession(entry,button));
  row.append(button);item.append(row);
  item.append(techBlock('account:session:'+entry.session_id,[['Sign-in id',entry.session_id]]));      /* FC-31.6f2 (D-127): the id is not a secret and proves nothing alone; address, method and times stay visible, as they answer "is this sign-in mine?" */
  return {sig:sig,node:item,used:used};
}
function renderAll(){
  renderWho();renderPassword();renderAuthenticator();renderSessions();
  $('account-sections').hidden=false;
  arriveAtPrefs();
}
/* FC-37.6c1 (D-113): the Work preferences section is below the fold; an address ending #prefs-heading scrolls to its heading once, when the section first shows (as dashboard.js does for #needs-heading) */
function arriveAtPrefs(){try{if(arriveAtPrefs.done)return;const hash=window.location&&typeof window.location.hash==='string'?window.location.hash:'';if(hash!=='#prefs-heading')return;const target=$('prefs-heading');if(!target||typeof target.scrollIntoView!=='function')return;arriveAtPrefs.done=true;target.scrollIntoView({block:'start'});}catch(error){}}
async function load(){
  try{
    const result=await get('/api/v1/account');
    if(window.ForgeAnswer&&window.ForgeAnswer.notController(result)){state(result.body.message);return false;}      /* (R22-READ-REFUSALS) */
    if(result.status===401){
      $('account-sections').hidden=true;
      if(!savedToken()||savedToken().indexOf('fcs1.')===0){$('token-panel').hidden=false;}
      else{$('token-panel').hidden=false;$('token-help').textContent='This controller no longer accepts the saved access token. Sign in with your password, or enter a new token.';}
      state('Sign in to see your account.');return false;
    }
    if(result.status!==200){$('account-sections').hidden=true;state(messageOf(result,'The controller refused to show your account.'));return false;}
    $('token-panel').hidden=true;
    C.view=result.body;
    state(result.body.account?'':'This device has no account.');
    renderAll();
    if(!C.prefs)loadPreference();
    if(shell())shell().markUpdated();
    return true;
  }catch(error){state('The controller did not answer. Select Refresh to try again.');return false;}
}

/* ---- FC-31.1: "When you press Enter in Work" (the person's own preference; the controller keeps it for the account, not in this browser) ---- */
/* Work makes its own read of the choice (readPreference in dashboard.js), so a read that failed here does not say what Enter does there */
const PREF_RETRY=' Select Refresh to try again. Work reads your choice itself. If it cannot read it either, Enter there queues your message unless you pick Steer.';
const enterSentence=value=>'Pressing Enter in Work will '+(value==='steer'?'steer the running work. When there is nothing you can steer, as on a new project, it queues your message.':'queue your message.');
function drawPreference(value){
  const queue=$('prefs-queue'),steer=$('prefs-steer');if(!queue||!steer)return;
  queue.checked=value==='queue';steer.checked=value==='steer';
}
async function loadPreference(){
  const form=$('prefs-form');if(!form)return;
  try{
    const result=await get('/api/v1/preferences');
    const value=result.status===200&&result.body&&result.body.preferences?result.body.preferences['work.submit_default']:null;
    if(value!=='queue'&&value!=='steer'){
      $('prefs-status').textContent='Your Enter choice could not be read just now, so the choice above is not shown.'+PREF_RETRY;
      drawPreference(null);return;
    }
    C.prefs=true;drawPreference(value);$('prefs-status').textContent=enterSentence(value);
  }catch(error){
    $('prefs-status').textContent='The controller did not answer, so your Enter choice could not be read.'+PREF_RETRY;
    drawPreference(null);
  }
}
async function savePreference(value){
  if(C.prefBusy||(value!=='queue'&&value!=='steer'))return;
  C.prefBusy=true;clearError('prefs-error');
  try{
    const outcome=await act('preference.set','work.submit_default',{value:value});
    if(!outcome.ok){showError('prefs-error',outcome.replay?outcome.message:outcome.message+' Your Enter choice was not changed.');await loadPreference();return;}
    drawPreference(value);
    $('prefs-status').textContent='Saved. '+enterSentence(value)+' A project already open in Work uses this after you select Refresh there.';
  }catch(error){
    showError('prefs-error',unknown(error,'The controller did not answer, so it is not known whether your choice was saved. Select Refresh to see which choice is kept.'));
  }finally{C.prefBusy=false;}
}

/* ---- actions ---- */
async function changePassword(event){
  event.preventDefault();if(C.busy)return;clearError('pw-error');
  const current=$('pw-current').value,first=$('pw-new').value,again=$('pw-again').value;
  if(first!==again){showError('pw-error','The two new passwords are different. Type the same password twice, so a typing slip does not lock you out.');return;}
  C.busy=true;$('pw-submit').disabled=true;
  try{
    const outcome=await act('account.password.change','password',{current_password:current,new_password:first});
    $('pw-current').value='';$('pw-new').value='';$('pw-again').value='';
    if(outcome.ok){const ended=outcome.result.other_sessions_ended||0;said('Your password was changed.'+(ended?' '+ended+(ended===1?' other sign-in was':' other sign-ins were')+' ended.':''));await load();}
    else showError('pw-error',outcome.message);
  }catch(error){showError('pw-error',unknown(error,'The controller did not answer, so it is not known whether the password was changed. Try signing in again to find out.'));}
  finally{C.busy=false;$('pw-submit').disabled=false;}
}
async function startAuthenticator(event){
  event.preventDefault();if(C.busy)return;clearError('auth-start-error');
  const password=$('auth-start-password').value;
  C.busy=true;$('auth-start').disabled=true;
  try{
    const outcome=await act('account.authenticator.begin','authenticator',{password:password});
    $('auth-start-password').value='';
    if(!outcome.ok){showError('auth-start-error',outcome.message);return;}
    const once=outcome.once||{};
    $('auth-key').textContent=once.authenticator_key||'';
    const image=$('auth-qr'),note=$('auth-qr-note');
    if(once.qr_svg){image.src='data:image/svg+xml;charset=utf-8,'+encodeURIComponent(once.qr_svg);image.hidden=false;note.hidden=true;note.textContent='';}
    else{image.removeAttribute('src');image.hidden=true;note.textContent=once.qr_note||'The QR code could not be drawn. Type the key into your app.';note.hidden=false;}
    C.pending=true;renderAuthenticator();$('auth-code').focus();
  }catch(error){showError('auth-start-error',unknown(error,'The controller did not answer, so nothing was done.'));}
  finally{C.busy=false;$('auth-start').disabled=false;}
}
function closePending(){
  C.pending=false;$('auth-key').textContent='';$('auth-qr').removeAttribute('src');$('auth-qr').hidden=true;$('auth-code').value='';clearError('auth-confirm-error');
}
async function confirmAuthenticator(event){
  event.preventDefault();if(C.busy)return;clearError('auth-confirm-error');
  const code=$('auth-code').value.trim();
  C.busy=true;$('auth-confirm').disabled=true;
  try{
    const outcome=await act('account.authenticator.confirm','authenticator',{code:code});
    $('auth-code').value='';
    if(!outcome.ok){showError('auth-confirm-error',outcome.message);return;}
    closePending();said('The authenticator is on. From now on, signing in needs your password and a code from the app.');await load();
  }catch(error){showError('auth-confirm-error',unknown(error,'The controller did not answer, so nothing was done.'));}
  finally{C.busy=false;$('auth-confirm').disabled=false;}
}
async function turnOff(event){
  event.preventDefault();if(C.busy)return;clearError('auth-off-error');
  const password=$('auth-off-password').value;
  C.busy=true;$('auth-off').disabled=true;
  try{
    const outcome=await act('account.authenticator.disable','authenticator',{password:password});
    $('auth-off-password').value='';
    if(!outcome.ok){showError('auth-off-error',outcome.message);return;}
    said('The authenticator is off.');await load();
  }catch(error){showError('auth-off-error',unknown(error,'The controller did not answer, so nothing was done.'));}
  finally{C.busy=false;$('auth-off').disabled=false;}
}
async function endSession(entry,button){
  if(C.busy)return;C.busy=true;button.disabled=true;
  try{
    const outcome=await act('account.session.end',entry.session_id,{});
    if(!outcome.ok){said(outcome.message);return;}
    if(entry.this_one){forget();say_signed_out();return;}
    said('That sign-in was ended.');await load();
  }catch(error){said(unknown(error,'The controller did not answer, so it is not known whether that sign-in ended.'));}
  finally{C.busy=false;button.disabled=false;}
}
function say_signed_out(){
  said('You are signed out.');
  try{window.location.assign('/sign-in');}catch(error){}
}
/* ---- FC-37.1 (U7): ending every other sign-in goes through a confirmation, like every other consequential action.  Opening it reads the sign-ins again and says how many it will end (or, if they could not
   be read, says so and still lets the person choose: ending sign-ins is safe if the count has moved).  Escape and Cancel send nothing and return focus to the button that opened it. ---- */
const ENDING={open:false,trigger:null,reading:0};
/* FC-37.6a (D-111): the shell's modal helper makes the sheet modal (the page behind is inert, Tab stays inside); without it the sheet works as it always did */
function modalOn(box,close){const door=shell()&&shell().modal;if(door)door.open(box,close);}
function modalOff(box){const door=shell()&&shell().modal;if(door)door.close(box);}
function endSheetClose(restore){
  const trigger=ENDING.trigger;ENDING.open=false;ENDING.trigger=null;ENDING.reading+=1;      /* (a read still on its way is ignored) */
  $('end-sheet').hidden=true;modalOff($('end-sheet'));$('end-error').textContent='';$('end-error').hidden=true;
  if(restore&&trigger&&typeof trigger.focus==='function'&&trigger.isConnected!==false)trigger.focus();
  else if(restore&&trigger)['account-message','main'].some(id=>{const node=$(id);if(!node||typeof node.focus!=='function')return false;node.focus();return typeof node.isConnected!=='boolean'||document.activeElement===node;});      /* (the button was replaced by a redraw: the page's message line, or the page itself when that line is empty) */
}
function othersIn(view){const list=view&&Array.isArray(view.sessions)?view.sessions:null;return list?list.filter(entry=>entry&&entry.this_one!==true).length:null;}
function endCountWords(count){
  if(count===null)return 'The list of your sign-ins could not be read just now, so how many other sign-ins there are is not known. You can still end them all.';
  if(count===0)return 'There are no other sign-ins to end.';
  return count===1?'This will end 1 other sign-in. It is signed out at once and must sign in again.':'This will end '+count+' other sign-ins. Each is signed out at once and must sign in again.';
}
async function openEndSheet(){
  if(C.busy||ENDING.open)return;
  ENDING.open=true;ENDING.trigger=$('sessions-others');const mine=++ENDING.reading;
  $('end-title').textContent='End all my other sessions';
  $('end-intro').textContent='Your other browser sign-ins end. This one stays signed in.';
  $('end-count').textContent='Reading your sign-ins…';$('end-confirm').disabled=true;
  $('end-error').textContent='';$('end-error').hidden=true;
  $('end-sheet').hidden=false;modalOn($('end-sheet'),restore=>endSheetClose(restore));$('end-title').focus();
  let count=null;
  try{
    const result=await get('/api/v1/account');
    if(result.status===200){C.view=result.body;count=othersIn(result.body);if(count!==null)renderSessions();}
  }catch(error){count=null;}
  if(mine!==ENDING.reading||!ENDING.open)return;      /* (cancelled while the list was being read) */
  $('end-count').textContent=endCountWords(count);
  $('end-confirm').disabled=count===0;
  $('end-confirm').focus();
}
/* FC-37.6c1 (D-113): the button is enabled again before the sheet closes, so focus can return to it (a disabled button cannot take focus, and it would fall to the page) */
function reenableOthers(){const button=$('sessions-others');if(button)button.disabled=false;}
async function endOthers(){
  if(C.busy||!ENDING.open)return;C.busy=true;$('end-confirm').disabled=true;$('sessions-others').disabled=true;
  try{
    const outcome=await act('account.sessions.end_others','others',{});
    if(outcome.replay){reenableOthers();endSheetClose(true);said(outcome.message);await load();return;}      /* (R1) */
    if(!outcome.ok){showEndError(outcome.message);$('end-confirm').disabled=false;return;}
    const ended=outcome.result.sessions_ended||0;reenableOthers();endSheetClose(true);said(ended?ended+(ended===1?' other sign-in was ended.':' other sign-ins were ended.'):'There were no other sign-ins to end.');await load();
  }catch(error){showEndError(unknown(error,'The controller did not answer, so it is not known whether the other sign-ins ended. Look at your sessions (select Refresh) before you try again.'));$('end-confirm').disabled=false;}
  finally{C.busy=false;$('sessions-others').disabled=false;}
}
function showEndError(message){$('end-error').textContent=message;$('end-error').hidden=false;}
async function signOut(){
  if(C.busy)return;C.busy=true;$('sign-out').disabled=true;
  try{
    const init={method:'POST',credentials:'omit',cache:'no-store',headers:headers({'Content-Type':'application/json'}),body:'{}'};
    const door=shell();
    const reader=window.ForgeAnswer&&window.ForgeAnswer.read;
    const response=await(door&&door.net?door.net.request('credential','/api/v1/sign-out',init):fetch('/api/v1/sign-out',init).then(answer=>reader?reader('/api/v1/sign-out',init,answer):answer));      /* (within the credential deadline) */
    if(response.status===200||(response.status===401&&!response.notController)){forget();say_signed_out();return;}      /* (R22: a 401 from a proxy in front says nothing about the sign-in, so it is kept) */
    let body={};try{body=await response.json();}catch(error){body={};}
    said(body.message||'The controller did not sign you out. Try again.');
  }catch(error){said(error&&error.timedOut&&error.message?error.message:'The controller did not answer, so it is not known whether you are signed out. Try again.');}
  finally{C.busy=false;$('sign-out').disabled=false;}
}

function wire(){
  $('pw-form').addEventListener('submit',changePassword);
  $('auth-start-form').addEventListener('submit',startAuthenticator);
  $('auth-confirm-form').addEventListener('submit',confirmAuthenticator);
  $('auth-cancel').addEventListener('click',()=>{closePending();renderAuthenticator();});
  $('auth-off-form').addEventListener('submit',turnOff);
  $('sessions-others').addEventListener('click',openEndSheet);
  $('end-confirm').addEventListener('click',endOthers);
  $('end-cancel').addEventListener('click',()=>endSheetClose(true));
  $('end-sheet').addEventListener('keydown',event=>{if(event.key==='Escape'){event.preventDefault();if(!C.busy)endSheetClose(true);}});
  $('sign-out').addEventListener('click',signOut);
  $('token-form').addEventListener('submit',event=>{
    event.preventDefault();const input=$('token-input');const entered=input.value.trim();input.value='';if(!entered)return;
    try{window.sessionStorage.setItem('forgecommand.token',entered);}catch(error){}
    $('token-panel').hidden=true;load().then(()=>{if(shell())shell().refreshNow();});
  });
  [$('prefs-queue'),$('prefs-steer')].forEach(radio=>{if(radio)radio.addEventListener('change',()=>{if(radio.checked)savePreference(radio.value);});});
  $('refresh').addEventListener('click',()=>{C.prefs=false;load();});
}
wire();
load();
if(shell())shell().onTick(()=>load());
})();
