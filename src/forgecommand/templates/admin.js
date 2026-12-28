'use strict';
/* Stage 17a.2 (D-028): the Admin page. People, devices and access tokens, sharing, sign-in activity and the emergency administrator (and, since Stage 17b.3a, groups, policies and limits).
   This page decides nothing. The controller refuses every request that is not allowed (an administrator's full device with a live admin session, or the
   emergency administrator at the workstation), so hiding a button here is a courtesy and never the control. Every change is read back from the controller
   as a preview (what changes, before and after) together with the state it was computed from, shown in a confirmation sheet, and only then sent bound to that
   state: if anything changed meanwhile the controller refuses it and the page asks to review again. Nothing is built from markup: text is always set as text.
   A new token or passphrase is shown once, here, in the issued panel, and removed from the page when it is closed. */
(function(){
const $=id=>document.getElementById(id);
const A={mode:'unknown',secret:null,session:null,overview:null,sheet:null,issued:false,tickWaiting:false,overviewTrouble:''};
const EMERGENCY_HEADER='X-ForgeCommand-Emergency-Session';
const LEVEL_WORDS={read:'can see the requests, plans, progress and results',edit:'can also cancel, clear and retry work and change plans before they start',review:'can also record review findings and ask for changes',approve:'can also confirm plans and approve changed work'};
const ROLE_WORDS={operator:'Operator',admin:'Admin'};
function shell(){return window.ForgeShell||null;}
function el(tag,className,value){const result=document.createElement(tag);if(className)result.className=className;if(value!==undefined&&value!==null)result.textContent=String(value);return result;}
function savedToken(){try{const value=window.sessionStorage.getItem('forgecommand.token');if(value)return value;}catch(error){}try{return window.localStorage.getItem('forgecommand.token')||'';}catch(error){return '';}}   /* this tab first; a remembered sign-in (Stage 17a.4) lives in this browser */
function headers(extra){
  const result=Object.assign({},extra||{});
  if(A.mode==='emergency'){if(A.secret)result[EMERGENCY_HEADER]=A.secret;}
  else{const token=savedToken();if(token)result.Authorization='Bearer '+token;}
  return result;
}
/* FC-37.1 (U9): every call is made within the shared deadline (a read 20 s; a sign-in or an intent 60 s), through the shared shell script when it is there. */
function within(kind,path,init){const door=shell();if(door&&door.net)return door.net.request(kind,path,init);const reader=window.ForgeAnswer&&window.ForgeAnswer.read;return fetch(path,init).then(response=>reader?reader(path,init,response):response);}
/* R22: a refusal that came from a proxy in front, not from the controller (theme.js): it never asks for a password, a code or a sign-in again */
function foreign(result){return !!(window.ForgeAnswer&&window.ForgeAnswer.notController(result));}
function unknown(error,fallback){return error&&(error.outcomeUnknown||(error.timedOut&&error.kind==='credential'))&&error.message?error.message:fallback;}      /* a send that ended without an answer: the outcome is unknown, in the shell's words */
async function api(path){const response=await within('read',path,{credentials:'omit',cache:'no-store',headers:headers({})});let body={};try{body=await response.json();}catch(error){body={};}return {status:response.status,body:body};}
async function send(path,payload,extra,kind){const file=typeof Blob==='function'&&payload instanceof Blob;const response=await within(kind||'credential',path,{method:'POST',credentials:'omit',cache:'no-store',headers:headers(Object.assign(file?{}:{'Content-Type':'application/json'},extra||{})),body:file?payload:JSON.stringify(payload)});let body={};try{body=await response.json();}catch(error){body={};}return {status:response.status,body:body};}
/* POSTM2-P12-08d: the preview of an admin change.  A change whose params can be long is previewed by POST (its params in the body, as the confirm sends them); every other change keeps the GET form.
   Add an intent here when its params can outgrow an address.  Read-only either way, and the params are never put in an address for a POST-previewed change. */
const PREVIEW_BY_POST=new Set(['admin.agent_setup.register','assessments.add','assessments.change','plan_template.set','admin.policy.set_check']);      /* (PX-1c: an assessment connection's profiles can be several KB; PX-1d: a plan template's specification is longer than an address allows) */
async function previewApi(intent,target,params){
  if(!PREVIEW_BY_POST.has(intent))return api('/api/v1/admin/preview?type='+encodeURIComponent(intent)+'&target='+encodeURIComponent(target)+'&params='+encodeURIComponent(JSON.stringify(params)));
  return send('/api/v1/admin/preview',{intent_type:intent,target:target,params:params},null,'read');      /* (a read's deadline: nothing is written) */
}
function said(message){const target=$('admin-message');if(target)target.textContent=message;}
function when(value,exact){if(!value)return 'never';const door=window.ForgeShell;const read=door&&typeof door.when==='function'?door.when(value,{exact:exact===true}):null;return read===null?String(value):read;}      /* FC-31.6g2 (D-129): the shell's one clock, in the viewer's time zone; a cell or a label before a value uses the default form, a time inside a sentence passes exact */
function state(message){const target=$('state');if(target)target.textContent=message;}
function plural(count,one,many){return count+' '+(count===1?one:many);}
function minutes(seconds){const count=Math.max(1,Math.ceil(seconds/60));return plural(count,'minute','minutes');}
function messageOf(result,fallback){const body=result&&result.body||{};if(body.error&&typeof body.error==='object'&&body.error.message)return body.error.message;return body.message||fallback;}

/* ---- which door: the workstation's emergency sign-in (loopback only) or an access token ---- */
async function detectMode(){
  try{const held=window.sessionStorage.getItem('forgecommand.emergency');if(held){A.mode='emergency';A.secret=held;A.viaLink=true;return;}}catch(error){}      /* FC-EMERGENCY-EXEC: a session opened with a one-time link (this tab only) */
  try{const result=await api('/api/v1/admin/emergency/state');if(result.status===200&&result.body&&result.body.emergency){A.mode='emergency';return;}}catch(error){}
  A.mode='token';
}
function forgetHeld(){try{window.sessionStorage.removeItem('forgecommand.emergency');}catch(error){}}
function hideSections(){const node=$('admin-sections');if(node)node.hidden=true;placeSession(false);const create=$('people-create');if(create)create.hidden=true;}
/* FC-31.9c (D5): a session that may not use Admin sees one panel and nothing else (no tabs, cards, session panel or token prompt) */
function showDenied(reason){
  const panelNode=$('denied-panel');if(!panelNode)return;
  const reasonNode=$('denied-reason');const door=window.ForgeShell;      /* FC-31.9g2 (r1): the role command is drawn as code */
  if(door&&typeof door.codeInto==='function')door.codeInto(reasonNode,reason||'');else reasonNode.textContent=reason||'';reasonNode.hidden=!reason;
  ['token-panel','emergency-panel','session-panel'].forEach(id=>{const node=$(id);if(node)node.hidden=true;});
  hideSections();panelNode.hidden=false;state('');   /* (FC-31.9g2: the panel says it; no second status line above it) */
}
function clearDenied(){const panelNode=$('denied-panel');if(panelNode)panelNode.hidden=true;}

/* ---- the admin session ---- */
function renderSession(){
  const panel=$('session-panel');panel.hidden=false;clearDenied();
  const text=$('session-text'),start=$('session-start'),end=$('session-end');
  start.hidden=true;end.hidden=true;
  if(A.mode==='emergency'){
    $('token-panel').hidden=true;
    const live=A.secret!==null;
    $('emergency-panel').hidden=live;
    text.textContent=live?(A.viaLink?'You are signed in as the emergency administrator with a one-time link, which is now spent. This session ends after 15 minutes without a request. Ask for a new link at the command line (forgecommand admin emergency link) before the next use.':'You are signed in as the emergency administrator. This session ends after 15 minutes without a request, and the passphrase you used is spent: set a new one on the workstation (forgecommand admin emergency rotate) before the next use.'):'Sign in with the emergency passphrase to see and change anything here.';
    end.hidden=!live;
    return;
  }
  const page=A.session&&A.session.admin_page;
  if(!page||!page.available){
    text.textContent=page&&page.reason?page.reason:'This device may not use the admin page.';
    showDenied(page&&page.reason?page.reason:'');return;
  }
  const session=page.session;
  if(session&&session.active){
    text.textContent='An admin session is active for '+(session.account||'you')+'. It ends after '+minutes(session.idle_limit_seconds||900)+' without an admin request (about '+minutes(session.idle_seconds_left||0)+' left), when this token is revoked or restricted, or when the controller restarts.';
    end.hidden=false;
  }else{
    text.textContent='No admin session is active. Start one to see and change people, devices and sharing. Every change is shown first and asked for again. A session ends after 15 minutes without use.';
    start.hidden=false;hideSections();
  }
}
async function loadSession(){
  if(A.mode!=='token')return;
  const seq=A.sessionSeq=(A.sessionSeq||0)+1;      /* (F16: an answer to a read that started before a newer one is stale and is dropped, so a slow read of the page's last tick cannot redraw "no admin session" over a session that has just started) */
  try{
    const result=await api('/api/v1/session');
    if(seq!==A.sessionSeq)return;
    if(foreign(result)){state(result.body.message);return;}      /* (R22-READ-REFUSALS: what is known of the session stays) */
    if(result.status===401){$('token-panel').hidden=false;$('token-help').textContent='This controller needs an access token. Enter one to continue.';state('Sign in with an access token to use the admin page.');clearDenied();hideSections();return;}
    if(result.status===403){const reason=messageOf(result,'');state(messageOf(result,'This device may not use the admin page.'));showDenied(reason);return;}
    $('token-panel').hidden=true;
    A.session=result.body;
    const page=A.session.admin_page;
    state(page&&page.available?(page.session&&page.session.active?A.overviewTrouble:'Start an admin session to continue.'):'This device may not use the admin page.');
    renderSession();
  }catch(error){state('The controller did not answer. Select Refresh to try again.');}
}

/* ---- the lists ---- */
/* F-101: every card is collapsible (the shared theme script draws the header and keeps what is open in memory).  card(title, summary, options) returns the card's body: the page
   appends the card's content to it and mounts it with mount(target, item).  The summary is the one line of state next to the title (status, warnings and refusals stay visible while
   the card is collapsed); options.level is 'ok', 'amber' or 'red' for it.  Without the shared script the card is a plain titled block, as before. A card is keyed by the panel
   it is drawn in plus its title, so a redraw keeps it open.  needsYou(item) shows a card, and needsYouIn(item, node) a part of it, under the collapsed header of what holds it. */
let scope='';
function panel(key){return window.ForgeCards?window.ForgeCards.get(key):null;}
function say(key,summary,level){const found=panel(key);if(found)found.setSummary(summary,level);}
function begin(key){scope=key;const found=panel(key);if(found)found.reset();}
function card(title,summary,options){
  const opts=options||{};
  if(!window.ForgeCards){const plain=el('div','item');if(title){plain.heading=el('h3','',title);plain.append(plain.heading);}return plain;}
  const made=window.ForgeCards.card(scope+'/'+(opts.key||title),title,summary,{level:opts.level,info:opts.info});
  made.body.cardRoot=made.root;made.body.cardCtl=made;
  return made.body;
}
function mount(target,item){target.append(item&&item.cardRoot?item.cardRoot:item);return item;}
function needsYou(item){const outer=panel(scope);if(outer&&item&&item.cardRoot)outer.attention(item.cardRoot);}
function needsYouIn(item,node){if(item&&item.cardCtl&&node)item.cardCtl.attention(node);}
/* F-098: an explanation sits behind an information button (the shared theme script draws it); without that script the explanation is simply shown. */
function infoToggle(label,words){return window.ForgeInfo?window.ForgeInfo.toggle(label,words):{button:null,text:el('p','quiet',words),id:''};}
function infoAfter(node,label,words){return window.ForgeInfo?window.ForgeInfo.attach(node,label,words):[node,el('p','quiet',words)];}
/* a card whose title is followed by the information button and the hidden explanation (an empty explanation adds nothing) */
function infoCard(title,label,words,summary,options){
  const lines=(Array.isArray(words)?words:[words]).filter(line=>line);
  if(window.ForgeCards)return card(title,summary,Object.assign({},options||{},{info:lines.length?{label:label,text:lines}:null}));
  const item=el('div','item');if(!lines.length){item.append(el('h3','',title));return item;}item.append(...infoAfter(el('h3','',title),label,lines));return item;
}
/* a "What are these?" or "About" fold: its own body says what the things are, so it carries no information button */
function aboutCard(title,words,summary,options){
  const item=card(title,summary,options);
  (Array.isArray(words)?words:[words]).filter(line=>line).forEach(line=>item.append(el('p','',line)));
  return item;
}
function buttonRow(){return el('div','buttons');}
/* FC-31.6f3 (D-128): ids behind Technical details, below a rule, last in the card.  The shell keeps one details node per key, so a redraw keeps it open.  Admin always runs with the shell (it draws the pills through it), so
   there is no plain fallback: without the helper the rule is empty. */
function techBlock(key,rows){
  const wrap=el('div','tech-rule'),door=window.ForgeShell;
  if(door&&typeof door.techDetails==='function')wrap.append(door.techDetails(key,rows));
  return wrap;
}
function action(label,callback,tone){const button=el('button',tone==='danger'?'danger':tone===false?'':'secondary',label);button.type='button';button.addEventListener('click',()=>callback(button));return button;}
function people(){return (A.overview&&A.overview.people)||[];}
function usable(person){return person.state==='active';}
function accountOptions(){return people().filter(person=>!person.removed).map(person=>({value:person.name,label:person.name+' ('+(ROLE_WORDS[person.role]||person.role)+(person.state==='active'?'':', '+person.state)+')'}));}

/* FC-31.6e3a (D-124): the state of an account, by exact match; first match wins.  Anything unrecognised is neutral, never green. */
function personState(person){
  const state=person.state;
  if(person.removed||state==='removed')return {tone:'',word:'Removed'};
  if(state==='disabled')return {tone:'warn',word:'Disabled'};
  if(state==='active'&&person.setup_code)return {tone:'warn',word:'Setup code unused'};
  if(state==='active'&&person.setup_code_expired===true&&person.password===false)return {tone:'warn',word:'Setup code expired'};
  if(state==='active')return {tone:'ok',word:'Active'};
  return {tone:'',word:'State not recognized'};
}
/* FC-31.9c (FC-31.9 D4): the accounts are one table (Name, Role, State, Actions; Email only where the roster carries one).  The state is the same D-124 pill and the actions are the same buttons, intents and
   confirmation sheet as before; the devices, sign-in method and last-administrator note stay in the Name cell as a quiet line.  Under 40rem each row stacks as a labelled block (the shared .table-wrap). */
function cell(tag,label,scope){const node=el(tag);if(label)node.setAttribute('data-label',label);if(scope)node.setAttribute('scope',scope);return node;}
function renderPeople(){
  begin('people');const target=$('people');target.replaceChildren();
  const roster=people().filter(person=>!person.removed);const inactive=roster.filter(person=>person.state!=='active').length;
  say('people',roster.length?plural(roster.length,'account','accounts')+(inactive?' · '+inactive+' not active':''):'no accounts yet');
  placeCreate();
  if(!people().length){target.append(el('p','empty','There are no accounts yet. Create the first one.'));return;}
  const withEmail=people().some(person=>typeof person.email==='string'&&person.email!=='');
  const wrap=el('div','table-wrap accounts-table');const table=el('table');table.setAttribute('aria-label','Accounts');
  const head=el('tr');const heads=['Name'].concat(withEmail?['Email']:[],['Role','State','Actions']);
  heads.forEach(word=>{const th=el('th',word==='Actions'?'actions-col':'',word);th.setAttribute('scope','col');head.append(th);});
  const thead=el('thead');thead.append(head);table.append(thead);const body=el('tbody');
  people().forEach(person=>{
    const kind=personState(person);const mark=window.ForgeShell.pill(kind.tone,kind.word);const roleWords=ROLE_WORDS[person.role]||person.role;
    const rowNode=el('tr');
    const name=cell('th','Name','row');name.append(el('strong','',person.name));
    if(person.removed||person.state==='removed')name.append(el('p','quiet','Removed (cannot be used again)'));
    if(person.last_admin)name.append(el('p','quiet','The last active administrator'));
    name.append(el('p','quiet',person.devices.length?('Devices: '+person.devices.join(', ')):'No devices yet.'));
    if(person.provider&&!person.removed)name.append(el('p','quiet','Signs in through the identity provider: no password, and the role comes from their groups there at every sign-in.'));
    if(person.password!==undefined&&!person.removed&&!person.provider)name.append(el('p','quiet','Password sign-in: '+(person.password?'password set':'no password yet')+(person.authenticator==='active'?' · authenticator on':'')+(person.setup_code?' · setup code waiting until '+when(person.setup_code.expires_at,true):(person.setup_code_expired?' · the last setup code expired':''))+' · '+plural(person.sessions||0,'active sign-in','active sign-ins')));
    rowNode.append(name);
    if(withEmail){const mail=cell('td','Email');mail.textContent=person.email||'';rowNode.append(mail);}
    const role=cell('td','Role');role.textContent=roleWords;rowNode.append(role);
    const stateCell=cell('td','State');stateCell.append(mark);rowNode.append(stateCell);
    const acts=cell('td','Actions');const row=buttonRow();
    if(!person.removed&&person.state==='active'&&person.password!==undefined&&!person.provider){
      row.append(action('Issue a setup code',()=>issueSetupCode(person)));
      row.append(action('Reset password',()=>resetPassword(person)));
      if((person.sessions||0)>0)row.append(action('End all sign-ins',()=>openAction({title:'End every sign-in of '+person.name,requests:()=>[{intent:'admin.account.end_sessions',target:person.account_id,params:{}}],done:'Every sign-in of '+person.name+' ended.'}),'danger'));
    }
    if(!person.removed){
      row.append(action('Rename',()=>renameAccount(person)));
      if(!person.provider)row.append(action(person.role==='admin'?'Make an operator':'Make an administrator',()=>openAction({title:'Change the role of '+person.name,requests:()=>[{intent:'admin.account.set_role',target:person.account_id,params:{role:person.role==='admin'?'operator':'admin'}}],done:person.name+"'s role was changed."})));
      row.append(action(person.state==='active'?'Disable':'Enable',()=>openAction({title:(person.state==='active'?'Disable ':'Enable ')+person.name,requests:()=>[{intent:person.state==='active'?'admin.account.disable':'admin.account.enable',target:person.account_id,params:{}}],done:person.state==='active'?person.name+' is disabled.':person.name+' is enabled again.'}),person.state==='active'?'danger':undefined));
      row.append(action('Issue a token',()=>issueToken(person.name)));
      row.append(action('Remove account',()=>openAction({title:'Remove '+person.name,requests:()=>[{intent:'admin.account.remove',target:person.account_id,params:{}}],done:person.name+' was removed and its tokens were revoked.'}),'danger'));
    }
    acts.append(row);rowNode.append(acts);body.append(rowNode);
  });
  table.append(body);wrap.append(table);target.append(wrap);
}
/* the masthead's "Create an account": shown only where the session may send the create intent and the Accounts tab is selected, and never while the sections are hidden; seen again on every render and tab change.
   The session's action list never carries the admin.* intents (the admin session is their gate, and the sections are shown only while it is active or the emergency session is live), so the page shows the
   sections as the permission and still honours the list if it names the intent; the controller refuses a create the session may not send. */
function mayCreate(){return canAct('admin.account.create')||(A.mode==='emergency'?A.secret!==null:!!(A.session&&A.session.admin_page&&A.session.admin_page.available&&A.session.admin_page.session&&A.session.admin_page.session.active));}
function placeCreate(){
  const button=$('people-create');if(!button)return;
  const sections=$('admin-sections');
  button.hidden=!(sections&&!sections.hidden&&currentTab()==='accounts'&&mayCreate());
}
function setupParams(values){const origin=originFor(values);return origin?{origin:origin}:{};}
function issueSetupCode(person){
  openAction({title:'Issue a setup code for '+person.name,intro:'The person enters the code on the sign-in page and chooses their own password; you never see or set it. The code is shown once, as text and as a QR code, works once and expires in 24 hours.',
    requests:v=>[{intent:'admin.account.issue_setup_code',target:person.account_id,params:setupParams(v)}],done:'The setup code was issued.',issues:true,extraFields:originFields()});
}
function resetPassword(person){
  const fields=person.authenticator&&person.authenticator!=='none'?[{key:'clear',label:'Authenticator',kind:'checkboxes',options:[{value:'clear',label:'Also clear their authenticator (it was lost)'}]}]:[];
  openAction({title:'Reset the password of '+person.name,intro:'Their password stops working now and every sign-in of the account ends. A new setup code is shown once; they use it to choose a new password.',fields:fields,
    requests:v=>[{intent:'admin.account.reset_password',target:person.account_id,params:Object.assign({clear_authenticator:!!(v.clear&&v.clear.indexOf('clear')!==-1)},setupParams(v))}],done:'The password was reset and a setup code was issued.',issues:true,extraFields:originFields()});
}
function renameAccount(person){
  openAction({title:'Rename '+person.name,fields:[{key:'to',label:'New name',kind:'text',value:person.name}],requests:v=>[{intent:'admin.account.rename',target:person.account_id,params:{to:v.to}}],done:'The account was renamed.'});
}
function createAccount(){
  openAction({title:'Create an account',intro:'An account is a person. Give each person their own devices afterward.',fields:[{key:'name',label:'Name (for example Alex)',kind:'text',value:''},{key:'role',label:'Role',kind:'select',value:'operator',options:[{value:'operator',label:'Operator: submits and reviews work'},{value:'admin',label:'Admin: also manages people, devices and sharing'}]}],requests:v=>[{intent:'admin.account.create',target:'account',params:{name:v.name,role:v.role}}],done:'The account was created.'});
}

function renderDevices(){
  begin('devices');const target=$('devices');target.replaceChildren();
  const devices=(A.overview&&A.overview.devices)||[];
  const liveTokens=devices.filter(device=>device.status==='ACTIVE').length;const signIns=((A.overview&&A.overview.sessions)||[]).length;const strays=((A.overview&&A.overview.unattached_devices)||[]).length;
  say('devices',plural(liveTokens,'active token','active tokens')+(signIns?' · '+plural(signIns,'sign-in','sign-ins'):'')+(strays?' · '+strays+' belong to nobody':''));
  if(!devices.length)target.append(el('p','empty','There are no access tokens yet.'));
  devices.forEach(device=>{
    const words=[device.access==='full'?'Full access':'Read only',device.restricted?'restricted by an administrator':null,device.status==='ACTIVE'?'active':device.status==='REVOKED'?'revoked':'expired'].filter(Boolean).join(' · ');
    const item=card(device.device,words);
    item.append(el('p','',(device.account?'Belongs to '+device.account:'Belongs to nobody')+' · '+words+(device.you?' · the token you are using':'')));
    item.append(el('p','quiet','Created '+when(device.issued_at)+' · expires '+when(device.expires_at)+' · last sign-in '+when(device.last_sign_in)));
    let replace=null;
    if(device.replace_note){replace=el('p','warning',device.replace_note.words);item.append(replace);const pre=el('pre','commands',device.replace_note.commands.join('\n'));pre.tabIndex=0;item.append(pre);}   /* R27-FIXED-ACTORS: a name new devices can no longer take; there is no rename, so the note shows the replacement commands */
    const row=buttonRow();
    if(device.status==='ACTIVE'){
      row.append(action('Revoke',()=>openAction({title:'Revoke the token of '+device.device,requests:()=>[{intent:'admin.token.revoke',target:device.token_id,params:{}}],done:'The token was revoked.'}),'danger'));
      if(device.can_reissue)row.append(action('Re-issue',()=>openAction({title:'Re-issue the token of '+device.device,fields:[{key:'days',label:'Valid for (days, 1 to 366)',kind:'number',value:String(((A.overview&&A.overview.token_defaults)||{}).days||90)}],requests:v=>[{intent:'admin.token.reissue',target:device.token_id,params:{days:v.days,origin:originFor(v)}}],done:'The token was re-issued.',issues:true,extraFields:originFields()}))); /* the controller re-issues only a person's token on an active account, with the same permissions */
      else if(device.reissue_note)item.append(el('p','quiet',device.reissue_note));
      if(device.kind==='human'&&device.access==='full'&&!device.restricted)row.append(action('Make read-only',()=>openAction({title:'Make '+device.device+' read-only',requests:()=>[{intent:'admin.device.set_access',target:device.device,params:{mode:'read-only'}}],done:device.device+' is read-only now.'})));
      if(device.kind==='human'&&device.can_make_full)row.append(action('Make full again',()=>openAction({title:'Give '+device.device+' its full access back',requests:()=>[{intent:'admin.device.set_access',target:device.device,params:{mode:'full'}}],done:device.device+' has its full access back.'})));
      if(device.kind==='human'&&device.account)row.append(action('Detach from '+device.account,()=>openAction({title:'Detach '+device.device,requests:()=>[{intent:'admin.device.detach',target:device.device,params:{}}],done:device.device+' no longer belongs to an account.'}),true));
    }
    item.append(row);mount(target,item);
    if(replace){needsYouIn(item,replace);needsYou(item);}   /* shown under the collapsed headers, since it asks the administrator to act */
  });
  ((A.overview&&A.overview.sessions)||[]).forEach(entry=>{
    const item=card((entry.method==='oidc'?'Identity provider sign-in · ':'Password sign-in · ')+(entry.device||'a browser'),entry.account+(entry.you?' · the sign-in you are using':''),{key:'session/'+entry.session_id});
    item.append(el('p','',entry.account+' · '+(entry.method==='oidc'?'identity provider':entry.method==='password+authenticator'?'password and authenticator':'password')+(entry.remembered?' · remembered':'')+(entry.you?' · the sign-in you are using':'')));
    item.append(el('p','quiet','From '+(entry.address||'an unknown address')+' · signed in '+when(entry.signed_in_at)+' · last used '+when(entry.last_seen_at)+' · ends '+when(entry.expires_at,true)+' at the latest'));
    const row=buttonRow();
    row.append(action('End',()=>openAction({title:'End a sign-in of '+entry.account,requests:()=>[{intent:'admin.signin_session.end',target:entry.session_id,params:{}}],done:'The sign-in ended.'}),true));
    item.append(row);mount(target,item);
  });
  if(!devices.length&&!((A.overview&&A.overview.sessions)||[]).length){/* the empty line above already says it */}
  const loose=$('unattached');loose.replaceChildren();
  ((A.overview&&A.overview.unattached_devices)||[]).forEach(name=>{
    const item=card(name,'belongs to nobody',{key:'loose/'+name});item.append(el('p','quiet','This device sees and changes only what it asked for itself.'));
    const row=buttonRow();
    row.append(action('Attach to an account',()=>openAction({title:'Attach '+name+' to an account',fields:[{key:'account',label:'Account',kind:'select',value:'',options:accountOptions()}],requests:v=>[{intent:'admin.device.attach',target:name,params:{account:v.account}}],done:name+' now belongs to the account.'})));
    item.append(row);mount(loose,item);
  });
  if(!loose.children.length)loose.append(el('p','empty','Every device belongs to an account.'));
}
function allowedOrigins(){return (A.overview&&Array.isArray(A.overview.allowed_origins))?A.overview.allowed_origins:[];}
function originFields(){
  if(A.mode!=='emergency')return [];
  const known=allowedOrigins();
  return [{key:'origin',label:'Address of the pages for the QR code'+(known.length?' (one of: '+known.join(', ')+')':' (this controller has none set up)')+'; optional, without it the code holds the token only',kind:'text',value:'',optional:true}];
}
function originFor(values){
  /* the controller only makes a sign-in link for an address its listener was started for, so the page offers its own address only when that is one of them */
  if(A.mode==='emergency')return values.origin?values.origin:undefined;
  try{const own=window.location&&window.location.origin;return own&&own!=='null'&&allowedOrigins().indexOf(own)!==-1?own:undefined;}catch(error){return undefined;}
}
function issueToken(accountName){
  const defaults=(A.overview&&A.overview.token_defaults)||{days:90};
  openAction({title:'Issue an access token',intro:'The token is shown once, as text and as a QR code to scan on the device. Read only is the safe default.',
    fields:[{key:'device',label:'Device name (a new name, or an existing device; for example alex-phone)',kind:'text',value:accountName?accountName.toLowerCase().replace(/[^a-z0-9]+/g,'-')+'-phone':''},
      {key:'account',label:'Belongs to',kind:'select',value:accountName||'',options:accountOptions()},
      {key:'preset',label:'Access',kind:'select',value:'read-only',options:[{value:'read-only',label:'Read only: can look, cannot change anything'},{value:'full',label:'Full: can also approve, cancel, submit work and use the safety bar'}]},
      {key:'days',label:'Valid for (days, 1 to 366)',kind:'number',value:String(defaults.days||90)},...originFields()],
    requests:v=>[{intent:'admin.token.issue',target:v.device,params:Object.assign({preset:v.preset,days:v.days,account:v.account||undefined},originFor(v)?{origin:originFor(v)}:{})}],
    done:'The token was issued.',issues:true});
}

function renderSharing(){
  begin('sharing');const target=$('sharing');target.replaceChildren();
  const sharing=(A.overview&&A.overview.sharing)||{projects:[]};
  say('sharing',sharing.projects.length?plural(sharing.projects.length,'project','projects')+' · '+sharing.projects.filter(project=>project.grants.length).length+' shared':'no projects yet');
  const emergency=A.mode==='emergency';
  $('sharing-grant').hidden=emergency;
  if(emergency)target.append(el('p','quiet','Sharing is changed from an administrator\'s device or on the workstation (forgecommand share grant), not by the emergency administrator.'));
  if(!sharing.projects.length)target.append(el('p','empty','There are no projects yet.'));
  sharing.projects.forEach(project=>{
    const item=card(project.project,project.grants.length?'shared with '+plural(project.grants.length,'person','people'):'not shared');
    if(!project.grants.length)item.append(el('p','quiet','Not shared with anyone. Its owner and the administrators can see it.'));
    project.grants.forEach(grant=>{
      const row=el('div','buttons');
      row.append(el('p','',grant.account+' '+(grant.level)+' ('+(LEVEL_WORDS[grant.level]||grant.level)+')'+(grant.state==='active'?'':' · account '+grant.state)));
      if(!emergency)row.append(action('Stop sharing',()=>openAction({title:'Stop sharing '+project.project+' with '+grant.account,requests:()=>[{intent:'share.revoke',target:project.project,params:{to:grant.account}}],done:'The access was removed.'}),true));
      item.append(row);
    });
    mount(target,item);
  });
  renderWritableFolders(target);
}
/* FC-37.13a: the folders the host allows a person to receive work in (setting writable_folders).  This list has no buttons; NF3c's Settings card changes it. */
function renderWritableFolders(target){
  const found=(A.overview&&A.overview.writable_folders)||{readable:false,folders:[]};
  const folders=found.folders||[];
  const item=card('Folders for receiving work',found.readable?(folders.length?plural(folders.length,'folder','folders')+' allowed':'none allowed'):'list not readable',{key:'writable-folders',level:found.readable?'':'amber'});
  if(!found.readable)item.append(el('p','warning','The list of folders could not be read, so it is not known which are allowed. Nothing is assumed. Try Refresh; if it stays, run forgecommand setup setting list on the workstation to see what is wrong (forgecommand setup setting repair fixes a setting that does not load).'));
  else if(!folders.length)item.append(el('p','quiet','No folder is allowed for receiving work. An administrator adds one in the Settings card of this page (Folders for receiving work).'));
  folders.forEach(entry=>{
    const owner=entry.account_id===null?'the workstation only':entry.account||'an account that is not listed ('+entry.account_id+')';
    item.append(el('p','',entry.path+' · for '+owner));
  });
  item.append(el('p','quiet','Each folder is set for one account or for the workstation only. An administrator can read the copy of a person\'s work but cannot write to that person\'s folder; only the person it is set for, or the workstation, can. Only the workstation can write to a folder set for the workstation only. The list is changed in the Settings card.'));
  mount(target,item);
}
function shareProjects(){
  const sharing=(A.overview&&A.overview.sharing)||{projects:[],levels:[]};
  openAction({title:'Share projects',intro:'Choose a person, a level and one or several projects. Sharing covers all of a project\'s requests and tasks, present and future.',
    fields:[{key:'account',label:'Person',kind:'select',value:'',options:accountOptions()},
      {key:'level',label:'Level',kind:'select',value:'read',options:sharing.levels.map(level=>({value:level,label:level+': '+(LEVEL_WORDS[level]||level)}))},
      {key:'projects',label:'Projects',kind:'checkboxes',options:sharing.projects.map(project=>({value:project.project,label:project.project}))}],
    requests:v=>{if(!v.projects.length)throw new Error('Choose at least one project.');return v.projects.map(project=>({intent:'share.grant',target:project,params:{to:v.account,level:v.level}}));},
    done:'The projects were shared.'});
}

function renderCloud(){
  begin('cloud');const target=$('cloud');target.replaceChildren();
  const cloud=(A.overview&&A.overview.cloud)||null;
  const emergency=A.mode==='emergency';
  $('cloud-grant').hidden=emergency||!cloud;$('cloud-revoke').hidden=emergency||!cloud;
  if(!cloud){say('cloud','not available','amber');target.append(el('p','empty','The cloud settings are not available.'));return;}
  const repositoriesList=cloud.repositories||[];
  say('cloud',cloud.readable?(cloud.connections==='on'&&!cloud.air_gapped_lock?'connections on':'connections off')+(cloud.air_gapped_lock?' · air-gapped lock on':'')+' · '+repositoriesList.filter(repo=>repo.granted).length+' of '+repositoriesList.length+' repositories with cloud access':'settings could not be read: cloud connections are treated as off',cloud.readable?'':'amber');
  const summary=infoCard('What applies now','cloud connections','Cloud connections are agent command-line tools and hosted APIs. Off, locked, or for a repository that is not granted, planning and review use the local route, or a person. Nothing is inferred from the configuration file.',cloud.readable?'':'settings could not be read',{level:cloud.readable?'':'amber'});
  summary.append(el('p','',cloud.line));
  if(!cloud.readable)summary.append(el('p','warning',cloud.problem||'The stored cloud settings could not be read, so cloud connections are treated as off.'));
  mount(target,summary);
  const turnedOn=cloud.connections==='on';
  const connections=card('On or off',turnedOn?(cloud.air_gapped_lock?'on, but the air-gapped lock keeps them off':'on'):'off');
  connections.append(el('p','',turnedOn?(cloud.air_gapped_lock?'Set to on, but the air-gapped lock keeps them off.':'On.'):'Off.'));
  const row=buttonRow();
  if(cloud.air_gapped_lock)connections.append(el('p','quiet','They cannot be turned on while the air-gapped lock is on.'));
  else if(cloud.readable)row.append(action(turnedOn?'Turn cloud connections off':'Turn cloud connections on',()=>openAction({title:turnedOn?'Turn cloud connections off':'Turn cloud connections on',requests:()=>[{intent:'admin.cloud.set_connections',target:'cloud',params:{value:turnedOn?'off':'on',based_on:cloud.version}}],done:turnedOn?'Cloud connections are off.':'Cloud connections are on. Repositories stay local-only until each is granted.'}),!turnedOn));
  connections.append(row);mount(target,connections);
  const lock=card('Air-gapped lock',cloud.air_gapped_lock?'on':'off');
  lock.append(el('p','',cloud.air_gapped_lock?'On: every cloud connection is forbidden.':'Off.'));
  const lockRow=buttonRow();
  if(!cloud.air_gapped_lock&&cloud.readable)lockRow.append(action('Turn the lock on',()=>openAction({title:'Turn the air-gapped lock on',requests:()=>[{intent:'admin.cloud.set_lock',target:'cloud',params:{value:true,based_on:cloud.version}}],done:'The air-gapped lock is on.'}),true));
  if(cloud.air_gapped_lock&&cloud.can_remove_lock)lockRow.append(action('Remove the lock',()=>openAction({title:'Remove the air-gapped lock',requests:()=>[{intent:'admin.cloud.set_lock',target:'cloud',params:{value:false,based_on:cloud.version}}],done:'The air-gapped lock is removed. Cloud connections stay off until they are turned on.'}),true));
  if(cloud.air_gapped_lock&&!cloud.can_remove_lock)lock.append(el('p','quiet','The lock can be removed only on the workstation command line or by the emergency administrator, not from an admin device. On the workstation run: '+cloud.how_to_remove_lock));
  lock.append(lockRow);mount(target,lock);
  const preselect=cloud.new_projects_default==='cloud';
  const defaults=card('New projects on the request form',preselect?'cloud pre-selected':'cloud not pre-selected');
  defaults.append(el('p','',preselect?'Cloud planning and review is pre-selected for a new project (when cloud connections are on and the planner or reviewer is a cloud route). The person can still choose to keep the project local.':'Cloud is not pre-selected: a new project uses cloud planning and review only when the person chooses it. The form shows "Keep this project local" selected from the start. When no project is named, the controller picks the project and the work stays on this machine, with no cloud choice.'));
  const defaultsRow=buttonRow();
  if(cloud.readable)defaultsRow.append(action(preselect?'Stop pre-selecting cloud':'Pre-select cloud',()=>openAction({title:preselect?'Stop pre-selecting cloud for new projects':'Pre-select cloud planning and review for new projects',requests:()=>[{intent:'admin.cloud.set_new_projects_default',target:'cloud',params:{value:preselect?'local':'cloud',based_on:cloud.version}}],done:preselect?'The request form no longer pre-selects cloud.':'The request form pre-selects cloud planning and review for new projects.'}),true));
  defaults.append(defaultsRow);mount(target,defaults);
  const list=repositoriesList;
  const repos=card('Repositories',list.filter(repo=>repo.granted).length+' of '+list.length+' with cloud access');
  if(!list.length)repos.append(el('p','empty','There are no repositories yet.'));
  list.forEach(repo=>{
    const line=el('div','buttons');
    line.append(el('p','',repo.repository_id+': '+repo.words));
    if(!emergency)line.append(action(repo.granted?'Make local-only':'Grant cloud access',()=>openAction({title:(repo.granted?'Make ':'Grant cloud access to ')+repo.repository_id+(repo.granted?' local-only':''),requests:()=>[{intent:repo.granted?'cloud.revoke':'cloud.grant',target:'cloud',params:{repositories:[repo.repository_id]}}],done:repo.granted?repo.repository_id+' is local-only. A security assessment already running on its service keeps going: this machine still checks on it and collects its result, and a person can still stop it. No request body or project data is sent: the version check and the status or report read carry the run\'s id and the stored key. Nothing new is sent. Turning cloud connections off for everyone, or the air-gapped lock, stops that too.':repo.repository_id+' may use cloud connections while they are on.'}),true));
    repos.append(line);
  });
  if(emergency)repos.append(el('p','quiet','A repository\'s cloud access is changed from an administrator\'s device or on the workstation (forgecommand repo cloud grant), not by the emergency administrator.'));
  mount(target,repos);
}
/* ---- stored API keys (Stage 17b.2, D-040) ---- */
/* A key's value is typed here only when the workstation has allowed it, by an administrator who signed in as a person, with a fresh proof of presence (the current authenticator code, or a sign-in
   from the last five minutes). The field is write-only: it is never pre-filled or echoed, the browser is told not to remember it, it travels only in the body of the request that carries the
   change out (never in an address or a preview), and it is cleared as soon as that request has been sent. Admins can always see every key's name, source, hosts, status, version, stated expiry and users. */
function keysView(){return (A.overview&&A.overview.keys)||null;}
function proofFields(keys){
  return keys&&keys.entry&&keys.entry.proof==='authenticator-code'?[{key:'code',label:'Your current authenticator code (it proves you are present; each code works once)',kind:'secret'}]:[];
}
function proofSecret(keys,v){return keys&&keys.entry&&keys.entry.proof==='authenticator-code'?{code:String(v.code||'').trim()}:{};}
function hostList(text){return String(text||'').split(',').map(item=>item.trim().toLowerCase()).filter(Boolean);}
function addKey(){
  const keys=keysView();if(!keys||!keys.entry||!keys.entry.available)return;
  openAction({title:'Add a stored key',
    intro:'A stored key is the secret a hosted API connection uses. It is bound to the hosts you name and is never sent anywhere else. '+(keys.entry.proof==='authenticator-code'?'Confirm with your current authenticator code. ':'You signed in through the identity provider, so this works for five minutes after you sign in. ')+'You have '+keys.entry.attempts_left+' of '+keys.entry.limit+' attempts left this hour.',
    fields:[{key:'name',label:'A short name for it (lowercase letters, digits and hyphens, for example hosted-one)',kind:'text'},
      {key:'source',label:'Where its value lives',kind:'select',options:[{value:'encrypted',label:'Kept encrypted in the controller\'s database'},{value:'openbao',label:'A key store (OpenBao or Vault compatible): the value is written to the path below, which must hold nothing yet'}]},
      {key:'hosts',label:'The hosts it may be sent to (comma separated host names, for example api.example.test)',kind:'text'},
      {key:'expires_on',label:'Its stated expiry, YYYY-MM-DD (optional; Status warns 14 days before)',kind:'text'},
      {key:'value',label:'Its value (required; typed here, never shown again)',kind:'secret'},
      {key:'mount',label:'For a key store: the KV version 2 mount (optional otherwise)',kind:'text'},{key:'path',label:'For a key store: the secret\'s path',kind:'text'},{key:'field',label:'For a key store: the field that holds the key',kind:'text'}].concat(proofFields(keys)),
    requests:v=>{
      const params={source:v.source,hosts:hostList(v.hosts)};
      if(v.expires_on)params.expires_on=v.expires_on;
      if(v.source==='openbao'){params.mount=v.mount;params.path=v.path;params.field=v.field;}
      const secret=Object.assign({},proofSecret(keys,v));
      if(!v.value)throw new Error('Type the key\'s value. A key that already exists elsewhere (a systemd credential, or a secret in the key store) is added at the workstation: forgecommand secrets add.');
      secret.value=v.value;
      return [{intent:'admin.keys.add',target:String(v.name||''),params:params,secret:secret}];},
    done:'The key is stored. Its value is not shown anywhere. Choose it when you add a hosted API connection.'});
}
function rotateKey(key){
  const keys=keysView();if(!keys||!keys.entry||!keys.entry.available)return;
  const typed=key.source!=='systemd';
  openAction({title:'Rotate the key '+key.name,
    intro:'The new value is stored as pending and checked with one small call (the provider\'s model list, no prompt) for each connection that uses it: '+((key.users||[]).join(', ')||'none yet')+'. Only if every check passes is it switched in. '+(key.source==='systemd'?'This key is read from a systemd credential: replace the credential, restart the service, then rotate. ':'')+'To let it go to other hosts, name them and type the value again.',
    fields:[].concat(typed?[{key:'value',label:'The new value (typed here, never shown again)',kind:'secret'},{key:'hosts',label:'The hosts it may be sent to (comma separated; changing them needs the value typed again)',kind:'text',value:(key.hosts||[]).join(', ')}]:[]).concat([
      {key:'expires_on',label:'Its stated expiry, YYYY-MM-DD (empty clears it)',kind:'text',value:key.expires_on||''}]).concat(proofFields(keys)),
    requests:v=>{
      const params={};
      if(typed){const hosts=hostList(v.hosts);if(hosts.join(',')!==(key.hosts||[]).join(','))params.hosts=hosts;}      /* where a systemd key may go is changed at the workstation only */
      if((v.expires_on||'')!==(key.expires_on||''))params.expires_on=v.expires_on||'';
      const secret=Object.assign({},proofSecret(keys,v));
      if(typed&&v.value)secret.value=v.value;
      return [{intent:'admin.keys.rotate',target:key.name,params:params,secret:secret}];},
    done:'The key was rotated: the new value passed its check and is in use. The old value is retired.'});
}
function removeKey(key){
  const keys=keysView();if(!keys||!keys.entry||!keys.entry.available)return;
  const users=(key.users||[]);
  openAction({title:'Remove the key '+key.name,
    intro:'Removing a stored key deletes it and every version of it from the controller. Nothing is sent to any provider. '+(users.length?'It is used by '+users.join(', ')+', so it cannot be removed until that is changed or removed on this page. ':'Nothing uses it now. ')+(keys.entry.proof==='authenticator-code'?'Confirm with your current authenticator code. ':'You signed in through the identity provider, so this works for five minutes after you sign in. ')+'You have '+keys.entry.attempts_left+' of '+keys.entry.limit+' attempts left this hour.',
    fields:[].concat(proofFields(keys)),
    requests:v=>[{intent:'admin.keys.remove',target:key.name,params:{},secret:Object.assign({},proofSecret(keys,v))}],
    removal:true,again:keys.entry.proof==='authenticator-code'?'Type the code again, then select Review.':'Select Review again.',
    done:'The key was removed. Add a key again if a connection needs one.'});
}
function renderKeys(){
  begin('keys');const target=$('keys');target.replaceChildren();
  const keys=keysView();
  if(keys){const list=keys.keys||[];const bad=list.filter(key=>key.status!=='ok').length;say('keys',list.length?plural(list.length,'key','keys')+(bad?' · '+bad+' need attention':' · no problems'):'no stored keys yet',bad?'amber':'');}
  else say('keys','not available','amber');
  $('keys-add').hidden=!keys||!(keys.entry&&keys.entry.available);
  if(!keys){target.append(el('p','empty','The stored keys are not available.'));return;}
  const intro=aboutCard('What are these?','A stored key is the secret a hosted API connection uses. Its value is never shown on this page, in a log or in any record. Each key is bound to the hosts it may be sent to.');
  intro.append(el('p','quiet',(keys.entry&&keys.entry.note)||''));
  if(keys.store)intro.append(el('p','quiet','Key store: '+keys.store.address+' (AppRole).'));
  mount(target,intro);
  const list=keys.keys||[];
  if(!list.length)target.append(el('p','empty','There are no stored keys yet.'));
  list.forEach(key=>{
    const item=card(key.name,key.status==='ok'?'status: '+key.status_words:'status: '+key.status_words+' - needs attention',{level:key.status==='ok'?'':'amber'});
    item.append(el('p','',({systemd:'A systemd credential of the controller\'s service',encrypted:'Kept encrypted in the controller\'s database',openbao:'Read from the key store'})[key.source]+' · may be sent only to '+(key.hosts||[]).join(', ')));
    item.append(el('p','quiet','Version '+(key.version||'not recorded yet')+' · '+(key.expires_on?'stated expiry '+key.expires_on:'no stated expiry')+' · used by: '+((key.users||[]).join(', ')||'nothing yet')));
    item.append(el('p',key.status==='ok'?'quiet':'warning','Status: '+key.status_words+(key.fix&&key.status!=='ok'?'. Next: '+key.fix:'.')));
    const row=buttonRow();
    if(keys.entry&&keys.entry.available){row.append(action('Replace',()=>rotateKey(key),true));row.append(action('Remove',()=>removeKey(key),false));}
    if(row.children.length)item.append(row);
    mount(target,item);
  });
}
/* ---- model connections (Stage 17b.1) ---- */
/* A connection is a local model (an endpoint of the Fleet) or an agent command-line tool (a cloud route). The program a tool runs is set only at the workstation command line, never here:
   this page has no field for it and the controller refuses one. Operators choose which connections each job uses on the Status page. */
function modelsView(){return (A.overview&&A.overview.models)||null;}
function modelParams(values,models,extra){
  const params=Object.assign({based_on:models.version},extra||{});
  ['label','endpoint_id','model','effort','api','base_url','key'].forEach(key=>{if(values[key]!==undefined&&String(values[key]).trim()!=='')params[key]=String(values[key]).trim();});
  return params;
}
const EXAMPLE_ADDRESS='https'+'://api.example.test/v1 for a chat-completions API, https'+'://api.example.test for an API whose paths carry their own version';
function keyOptions(){return ((keysView()&&keysView().keys)||[]).map(item=>({value:item.name,label:item.name+' (may be sent to '+item.hosts.join(', ')+')'}));}
function addHostedModel(){
  const models=modelsView();if(!models)return;
  const hosted=(models.kinds||[]).find(kind=>kind.kind==='hosted-api');
  if(!hosted||!(hosted.apis||[]).length){said('No hosted API is available.');return;}
  if(!keyOptions().length){said('Add a stored key first (the Keys section above): a hosted API connection uses one.');return;}
  openAction({title:'Add a hosted API',
    intro:'A hosted API is a cloud route: it is used only while cloud connections are on and the project may use them, and only after an operator has qualified it for a job. Choose a stored key that is bound to the address\'s host; the key\'s value is never shown here.',
    fields:[{key:'id',label:'A short name for it (lowercase letters, digits and hyphens, for example hosted-1)',kind:'text'},{key:'label',label:'How it is named on the pages (optional)',kind:'text'},
      {key:'api',label:'Which API it speaks',kind:'select',options:hosted.apis.map(item=>({value:item.api,label:item.api+' - '+item.words}))},
      {key:'base_url',label:'Its address (it must start with the https scheme, for example '+EXAMPLE_ADDRESS+')',kind:'text'},{key:'model',label:'The model name, as the API spells it',kind:'text'},
      {key:'effort',label:'Reasoning effort, if the API has one (optional)',kind:'text'},{key:'key',label:'The stored key it uses',kind:'select',options:keyOptions()}],
    requests:v=>[{intent:'admin.models.add',target:String(v.id||''),params:modelParams(v,models,{kind:'hosted-api'})}],done:'The connection is added. Operators can now put it on a job\'s list once it is qualified.'});
}
function addModel(local){
  const models=modelsView();if(!models)return;
  const tools=(models.kinds||[]).filter(kind=>kind.kind!=='local-model'&&kind.kind!=='hosted-api');
  const endpoints=(models.endpoints||[]).map(item=>({value:item.endpoint_id,label:item.endpoint_id+' ('+item.model_identity+')'}));
  const fields=[{key:'id',label:'A short name for it (lowercase letters, digits and hyphens, for example local-1)',kind:'text'},{key:'label',label:'How it is named on the pages (optional)',kind:'text'}];
  if(local){
    if(endpoints.length)fields.push({key:'endpoint_id',label:'Which model endpoint of the Fleet it is',kind:'select',options:endpoints});
    else fields.push({key:'endpoint_id',label:'The id of its model endpoint in the Fleet (forgecommand fleet status lists them)',kind:'text'});
  }else{
    if(!tools.length){said('No kind of agent command-line tool is available.');return;}
    fields.push({key:'kind',label:'Which kind of agent command-line tool',kind:'select',options:tools.map(kind=>({value:kind.kind,label:kind.kind}))},
      {key:'model',label:'The model name the tool is asked to use (as the tool spells it)',kind:'text'},{key:'effort',label:'Reasoning effort, if the tool has one (optional; leave empty for its default)',kind:'text'});
  }
  openAction({title:local?'Add a local model':'Add an agent command-line tool',
    intro:local?'A local model is one of the Fleet\'s model endpoints. It can be used for a job only after the job\'s role has been qualified for it in the Fleet.':
      'An agent command-line tool is a cloud route: it is used only while cloud connections are on and the project may use them. It can be used for a job only after an operator has qualified it for that job. The program it runs is set on the workstation command line, not here.',
    fields:fields,requests:v=>[{intent:'admin.models.add',target:String(v.id||''),params:modelParams(v,models,{kind:local?'local-model':v.kind})}],done:'The connection is added. Operators can now put it on a job\'s list once it is qualified.'});
}
function changeModel(connection){
  const models=modelsView();if(!models)return;
  const local=connection.kind==='local-model',hosted=connection.kind==='hosted-api';
  const fields=[{key:'label',label:'How it is named on the pages',kind:'text',value:connection.label||''}];
  if(local)fields.push({key:'endpoint_id',label:'Its model endpoint in the Fleet',kind:'text',value:connection.endpoint_id||''});
  else fields.push({key:'model',label:'The model name',kind:'text',value:connection.model||''},{key:'effort',label:'Reasoning effort (empty for the tool\'s default)',kind:'text',value:connection.effort||''});
  if(hosted)fields.push({key:'base_url',label:'Its address (https)',kind:'text',value:connection.base_url||''},{key:'key',label:'The stored key it uses',kind:'select',options:keyOptions(),value:connection.key});
  openAction({title:'Change the connection '+connection.id,intro:'Changing the model or the effort makes this connection unqualified for the jobs that use it until it is qualified again. The program it runs is not changed here.',
    fields:fields,requests:v=>{const params={based_on:models.version,label:String(v.label||'').trim()};
      if(local)params.endpoint_id=String(v.endpoint_id||'').trim();else{params.model=String(v.model||'').trim();params.effort=String(v.effort||'').trim();}
      if(hosted){params.base_url=String(v.base_url||'').trim();params.key=String(v.key||'').trim();}
      return [{intent:'admin.models.change',target:connection.id,params:params}];},done:'The connection is changed.'});
}
function removeModel(connection){
  const models=modelsView();if(!models)return;
  openAction({title:'Remove the connection '+connection.id,intro:'A connection a job list still uses cannot be removed: take it off the job first.',
    requests:()=>[{intent:'admin.models.remove',target:connection.id,params:{based_on:models.version}}],done:'The connection is removed.'});
}
/* what a connection does for the jobs, as the controller worked it out (job_use): the card's summary and its lines count the same way */
function jobUse(connection){
  const use=connection.job_use,listed=connection.used_by||[];
  if(!use&&listed.length)return {summary:'on the list for '+plural(listed.length,'job','jobs'),lines:['On the list for: '+listed.join(', ')+'. Which job uses it now could not be checked.']};
  const inUse=(use&&use.in_use)||[],fallback=(use&&use.fallback)||[],stopped=(use&&use.first_not_usable)||[];
  const behind=fallback.reduce((count,group)=>count+group.jobs.length,0);
  const parts=[],lines=[];
  if(inUse.length){parts.push('in use for '+plural(inUse.length,'job','jobs'));lines.push('In use for: '+inUse.join(', ')+'.');}
  if(behind){parts.push('fallback for '+plural(behind,'job','jobs'));lines.push('Fallback for: '+fallback.map(group=>group.jobs.join(', ')+' (after '+group.after+')').join('; ')+'.');}
  if(stopped.length){parts.push('first for '+plural(stopped.length,'job','jobs')+', not usable now');lines.push('First on the list for: '+stopped.join(', ')+', but it cannot be used for '+(stopped.length===1?'it':'them')+' now.');}
  return parts.length?{summary:parts.join(' · '),lines:lines}:{summary:'no job uses it yet',lines:['No job uses it yet.']};
}
function renderModels(){
  begin('models');const target=$('models');target.replaceChildren();
  const models=modelsView();
  if(models)say('models',models.readable?plural((models.connections||[]).length,'connection','connections'):'settings could not be read',models.readable?'':'amber');
  else say('models','not available','amber');
  $('models-connect').hidden=!flowReadyForConnect();$('models-add-local').hidden=!models||!models.readable;$('models-add-tool').hidden=!models||!models.readable;$('models-add-hosted').hidden=!models||!models.readable;
  if(!models){target.append(el('p','empty','The model connections are not available.'));return;}
  if(!models.readable)target.append(el('p','','The stored settings could not be read.'));
  if(!models.readable)target.append(el('p','warning',models.problem||'The stored settings could not be read, so no model connection is used until they can be.'));
  mount(target,aboutCard('What are these?','A model connection is a local model (a model endpoint of the Fleet), an agent command-line tool (a cloud route) or a hosted API called with a stored key (a cloud route). Operators choose which connections each job uses, and in what order, on the Status page; nothing is assigned until they do. A fresh install has no connections at all.'));
  const list=models.connections||[];
  if(!list.length)target.append(el('p','empty','There are no model connections yet.'));
  list.forEach(connection=>{
    const jobs=jobUse(connection);
    const heading=(connection.label||connection.id)+' ('+connection.id+')';
    const item=card(heading,jobs.summary,{key:'model/'+connection.id});
    const told=String(connection.description||''),rest=told.startsWith(heading+': ')?told.slice(heading.length+2):'';      /* issue row 100: the heading already says the name and id */
    item.append(el('p','',rest?rest.charAt(0).toUpperCase()+rest.slice(1):told));
    if(typeof connection.not_dispatchable_reason==='string'&&connection.not_dispatchable_reason)item.append(el('p','quiet','Not used for work: '+connection.not_dispatchable_reason));   /* ECO-D-174: the controller's recorded reason, as text, the Status page's wording */
    jobs.lines.forEach(line=>item.append(el('p','quiet',line)));
    if(connection.kind!=='local-model'&&connection.kind!=='hosted-api')item.append(el('p','quiet',connection.program_set?'Its program was set at the workstation command line.':'Its program is found on the controller\'s path.'));
    const row=buttonRow();
    if(models.readable){row.append(action('Change',()=>changeModel(connection),true),action('Remove',()=>removeModel(connection),true));}
    item.append(row);mount(target,item);
  });
}
/* ---- connect an assistant (FC-ASSIST-KEY AK2b) ---- */
/* One guided sheet that chains the existing intents (the stored key, the connection, a test, a qualification, the job list), each as its own request with its own idempotency key. It reuses the
   confirmation sheet's markup, fields, modal and close; it does not preview everything first, because a later step cannot be previewed before the earlier ones exist. The state of the flow
   (never a key's value or a code) lives in page memory only: this flow does not use the browser's storage. Cloud connections are never turned on from here (that is the Cloud card's own change). */
const FLOW_NAME=/^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$/;
const POLL_MS=2000,POLL_LIMIT_MS=600000,HTTPS_SCHEME='https'+'://';
const FLOW_CLOUD_OFF='Cloud connections are off on this controller (or locked), so this stores the key and adds the connection and sends nothing anywhere. To test and use it, an administrator turns cloud connections on in the Cloud card on this page; then come back to Connect an assistant to continue.';
const FLOW_CLOUD_ON='When you confirm the second step, the key and short fixed test cases are sent to the address\'s host. No repository data is sent until a project may use cloud connections or a request consents.';
function guidedApis(){const hosted=((modelsView()&&modelsView().kinds)||[]).find(kind=>kind.kind==='hosted-api');return hosted?(hosted.apis||[]).filter(item=>item.guided_label):[];}
function cloudIsOn(){const cloud=A.overview&&A.overview.cloud;return !!cloud&&cloud.readable===true&&cloud.connections==='on'&&!cloud.air_gapped_lock;}
function flowHost(address){try{const url=new URL(address);return url.protocol==='https:'&&url.hostname?url.hostname.toLowerCase():'';}catch(error){return '';}}
function pageWords(text,fallback){      /* the controller's words with any sentence that tells a person to run a command removed: pages never tell people to run commands or edit files */
  const kept=String(text||'').split(/(?<=[.!?])\s+/).filter(part=>part&&!/forgecommand\s/i.test(part)&&!/\bcommand line\b/i.test(part)).join(' ').trim();
  return kept||fallback||'The controller did not accept this step.';
}
function flowKey(){const door=shell();return door&&door.act&&door.act.randomKey?door.act.randomKey():'ui-connect-'+Date.now().toString(36)+'-'+Math.random().toString(36).slice(2,10);}
function flowReadyForConnect(){const models=modelsView(),keys=keysView();return !!models&&models.readable===true&&!!keys&&!!keys.entry&&keys.entry.available===true&&guidedApis().length>0;}
async function readJobLists(){
  try{const result=await api('/api/v1/job-lists');if(result.status===200&&result.body&&result.body.jobs&&typeof result.body.jobs==='object'&&Array.isArray(result.body.jobs.jobs))return result.body.jobs;}catch(error){}
  return null;
}
function jobTitle(flow,job){return (flow.titles&&flow.titles[job])||job;}
function flowJobWords(flow,jobs){return (jobs||flow.jobs).map(job=>jobTitle(flow,job).toLowerCase()).join(', ');}
function newFlow(values,apiEntry,lists){
  const flow={name:values.name,keyName:values.name+'-key',api:apiEntry.api,apiWords:apiEntry.guided_label,address:values.address,host:flowHost(values.address),model:values.model,jobs:values.jobs.slice(),titles:{},
    digest:null,phase:'review',jobState:{},qJobs:values.jobs.slice(),finished:false,steps:[]};
  ((lists&&lists.jobs)||[]).forEach(job=>{flow.titles[job.job]=job.title;});
  const make=(id,phase,intent,target)=>({id:id,phase:phase,intent:intent,target:target,status:'waiting',words:'',key:null,digest:null,params:null,sent:false,unknown:false,accepted:false,prepared:null});
  flow.steps.push(make('K',1,'admin.keys.add',flow.keyName),make('C',1,'admin.models.add',flow.name),make('T',2,'admin.models.test',flow.name));
  if(flow.jobs.length){flow.steps.push(make('Q',2,'jobs.qualify',flow.name));flow.jobs.forEach(job=>flow.steps.push(make('A:'+job,2,'jobs.assign',job)));}
  return flow;
}
function stepLabel(flow,step){
  if(step.id==='K')return 'Store the key '+flow.keyName;
  if(step.id==='C')return 'Add the connection '+flow.name;
  if(step.id==='T')return 'Test the connection (one model-list call, no prompt)';
  if(step.id==='Q')return 'Qualify '+flow.name+' for: '+flowJobWords(flow,flow.jobs);
  return 'Put '+flow.name+' first for '+jobTitle(flow,step.id.slice(2)).toLowerCase();
}
function stepName(flow,step){return step.id==='K'?'storing the key':step.id==='C'?'adding the connection':step.id==='T'?'the test':step.id==='Q'?'qualifying':'putting it first for '+jobTitle(flow,step.id.slice(2)).toLowerCase();}
function flowStop(step,words,unknownOutcome){step.status='stopped';step.words=words;step.unknown=unknownOutcome===true;if(!step.unknown){step.sent=false;step.prepared=null;}return false;}
async function flowPreview(flow,step,params){
  const look=await previewApi(step.intent,step.target,params);
  if(look.status!==200)return {words:messageOf(look,'The controller could not describe this step, so nothing was done.')};
  const preview=look.body.preview||{};
  if(preview.blocked)return {words:'This cannot be done: '+pageWords(preview.blocked),preview:preview};
  const bound=preview&&typeof preview.plan_digest==='string'?Object.assign({},params,{plan_digest:preview.plan_digest}):params;
  return {prepared:{params:bound,digest:look.body.precondition_digest,key:flowKey()},preview:preview};
}
async function flowParams(flow,step){      /* the public parameters of a step, read from the current state; {words} when the step cannot be composed */
  if(step.id==='K')return {params:{source:'encrypted',hosts:[flow.host]}};
  if(step.id==='C'){await loadOverview();const models=modelsView();if(!models||models.readable!==true)return {words:'The stored settings could not be read, so nothing was done.'};
    return {params:{kind:'hosted-api',api:flow.api,base_url:flow.address,model:flow.model,key:flow.keyName,based_on:models.version}};}
  const bound={expected_connection:flow.digest,consented_host:flow.host};
  if(step.id==='T')return {params:bound};
  if(step.id==='Q'){flow.qJobs=flow.jobs.filter(job=>flow.jobState[job]!=='qualified');flow.qJobs.forEach(job=>{delete flow.jobState[job];});      /* a try again asks only the jobs that are not qualified */
    return {params:Object.assign({jobs:flow.qJobs.slice()},bound)};}
  const job=step.id.slice(2),lists=await readJobLists();      /* the list is read again now: another change may have filled it since the sheet opened */
  const found=lists&&(lists.jobs||[]).find(item=>item.job===job);
  if(!found)return {words:'The job lists could not be read, so nothing was done. Look at the Status page.'};
  const rest=(found.entries||[]).map(entry=>entry.connection_id).filter(id=>id!==flow.name),max=lists.max_entries||5;
  if(rest.length+1>max)return {words:found.title+' is full ('+max+'): take one off this job\'s list on the Status page first, then try this step again.'};
  return {params:Object.assign({entries:[flow.name].concat(rest),based_on:lists.settings_version,connection:flow.name},bound)};
}
async function flowStep(sheet,step,held){
  const flow=sheet.flow;
  step.status='running';step.words='';flowDraw(sheet);
  let result;
  try{
    if(!step.sent){      /* the first try, or a try again after a refusal: look first, then a new key */
      let prepared=step.prepared;
      if(!prepared){
        const composed=await flowParams(flow,step);if(composed.words)return flowStop(step,composed.words);
        const look=await flowPreview(flow,step,composed.params);if(look.words)return flowStop(step,look.words);
        prepared=look.prepared;
      }
      step.params=prepared.params;step.digest=prepared.digest;step.key=prepared.key;step.prepared=null;
    }
    const door=shell();
    const secret=step.id==='K'?held.secret:null;
    if(step.id==='K'&&!secret)return flowStop(step,'The key\'s value is not kept here. Type it again (and the code), then try again.');
    const envelope=door.act.buildEnvelope(step.intent,step.target,Object.assign({},step.params,secret||{}),step.digest,step.key);
    step.sent=true;
    if(secret){held.secret=null;wipeSecrets(sheet);}      /* the value and the code leave their fields the moment the request is built */
    try{result=door.act.sendIntent?await door.act.sendIntent(envelope,headers({'Content-Type':'application/json'})):await send('/api/v1/intents',envelope);}
    catch(error){return flowStop(step,unknown(error,'No answer came, so it is not known whether '+stepName(flow,step)+' was done. Try again: the same request is sent, and the controller answers from its record if it already ran.'),true);}
  }catch(error){return flowStop(step,'The controller did not answer, so nothing was done.');}
  step.unknown=false;
  const body=result.body||{};
  if(result.status===401&&!foreign(result))return flowStop(step,'The controller no longer accepts this sign-in. Sign in again, then open Connect an assistant to continue.');
  if(!(result.status===200&&body.outcome==='SUCCEEDED'))return flowStop(step,pageWords(messageOf(result,''),'The request was not accepted (status '+result.status+'). Nothing more was done for this step.'));
  const out=body.result||{};
  if(step.id==='C'){
    if(typeof out.connection_digest!=='string'||!/^[0-9a-f]{64}$/.test(out.connection_digest))return flowStop(step,'The controller did not say which connection it stored, so nothing more will be sent. Look at the connection on this page.');
    if(out.host&&out.host!==flow.host)return flowStop(step,'The controller reads the address as host '+out.host+', not '+flow.host+', so nothing will be sent. Change the connection on this page.');
    flow.digest=out.connection_digest;
  }
  if(step.id==='T'&&out.ok!==true){
    await loadOverview();
    return flowStop(step,cloudIsOn()?pageWords(out.words,'The test did not pass.')+' The connection stays as it is; change or remove it in the Model connections card.':FLOW_CLOUD_OFF);
  }
  if(step.id==='Q'){step.accepted=true;return await flowQualify(sheet,step);}
  step.status='done';step.words=step.id==='K'&&body.idempotent_replay===true?'Done (the controller answered from its record of the first request).':(step.id==='T'?'The provider accepted the key and lists the model.':'Done.');
  return true;
}
async function flowQualify(sheet,step){
  const flow=sheet.flow,started=Date.now();
  step.status='running';
  while(true){
    if(A.sheet!==sheet){step.status='stopped';step.words='Stopped waiting because the sheet was closed. Open Connect an assistant to keep watching.';return false;}
    const lists=await readJobLists();
    if(lists){
      flow.qJobs.forEach(job=>{
        if(flow.jobState[job]==='qualified')return;
        const last=(lists.last||[]).find(item=>item.connection_id===flow.name&&item.job===job);
        if(last)flow.jobState[job]=last.qualified===true?'qualified':'failed:'+pageWords(last.words,'It was not qualified.');
        else flow.jobState[job]='running';
      });
    }
    flowDraw(sheet);
    const pending=flow.qJobs.filter(job=>flow.jobState[job]==='running'||flow.jobState[job]===undefined);
    if(!pending.length)break;
    if(Date.now()-started>POLL_LIMIT_MS){step.status='stopped';step.words='This is taking longer than expected. Look at the Jobs and their model lists card on the Status page; it shows the result when it arrives. Then try again from here to keep watching.';return false;}
    await new Promise(resolve=>setTimeout(resolve,POLL_MS));
  }
  const failed=flow.qJobs.filter(job=>String(flow.jobState[job]).startsWith('failed:'));
  if(failed.length){step.status='stopped';step.sent=false;step.accepted=false;step.words=failed.map(job=>jobTitle(flow,job)+': '+flow.jobState[job].slice(7)).join(' ');return false;}
  step.status='done';step.words='Qualified for: '+flowJobWords(flow,flow.qJobs)+'.';return true;
}
function flowFirstStopped(flow){return flow.steps.find(step=>step.status==='stopped')||null;}
async function flowRun(sheet,phase,held){
  const flow=sheet.flow;sheet.busy=true;flow.busy=true;lockSheet(sheet);
  try{
    for(const step of flow.steps){
      if(step.phase!==phase||step.status==='done')continue;
      if(A.sheet!==sheet)break;
      if(step.id.startsWith('A:')&&flow.jobState[step.id.slice(2)]!=='qualified')continue;      /* only a qualified job is assigned */
      if(step.id==='Q'&&step.accepted&&step.sent){await flowQualify(sheet,step);flowDraw(sheet);continue;}      /* accepted earlier: only watch */
      const ok=await flowStep(sheet,step,held||{});
      flowDraw(sheet);
      if(!ok&&step.id!=='Q')break;
    }
  }finally{sheet.busy=false;flow.busy=false;}
  if(A.sheet!==sheet){const stopped=flowFirstStopped(flow);said(stopped?'Connect an assistant stopped: '+stopped.words:'Connect an assistant: '+flow.steps.filter(step=>step.phase===phase&&step.status==='done').length+' steps were done. Open Connect an assistant to continue.');return;}
  const stopped=flowFirstStopped(flow);
  if(!stopped&&flow.steps.filter(step=>step.phase===phase).every(step=>step.status==='done')){flow.phase=phase===1?'consent':'done';if(flow.phase==='done')flow.finished=true;}
  else flow.phase=phase===1?'phase1-stopped':'phase2-stopped';
  flowDraw(sheet);
  if(flow.finished){await loadOverview();if(A.mode==='token')await loadSession();}
}
function lockSheet(sheet){$('admin-review').hidden=true;$('admin-confirm').hidden=true;$('admin-confirm').disabled=true;$('admin-cancel').textContent='Close';$('admin-fields').hidden=true;}
function flowDraw(sheet){
  if(A.sheet!==sheet)return;
  const flow=sheet.flow,body=$('admin-sheet-body');body.replaceChildren();
  const confirm=$('admin-confirm'),cancel=$('admin-cancel');
  if(flow.phase==='review'){return;}      /* the review draws its own plan */
  const list=el('ul','plain');
  flow.steps.forEach(step=>{
    const skipped=step.id.startsWith('A:')&&step.status==='waiting'&&String(flow.jobState[step.id.slice(2)]).startsWith('failed:');
    const mark=step.status==='done'?'done':step.status==='running'?'running':step.status==='stopped'?'stopped':skipped?'not started: not qualified':'waiting';
    const row=el('li',step.status==='stopped'?'warning':'',mark+': '+stepLabel(flow,step)+(step.words?'. '+step.words:''));
    list.append(row);
    if(step.id==='Q'&&step.status!=='waiting')flow.jobs.forEach(job=>{const state=flow.jobState[job];row.append(el('div','quiet',state==='qualified'?jobTitle(flow,job)+': qualified.':String(state).startsWith('failed:')?jobTitle(flow,job)+': not qualified.':state==='running'?'Qualifying '+jobTitle(flow,job).toLowerCase()+'…':jobTitle(flow,job)+': waiting.'));});
  });
  body.append(list);
  confirm.hidden=true;cancel.textContent='Close';
  if(flow.phase==='consent'){
    const jobs=flow.jobs.length;
    if(cloudIsOn()){
      body.append(el('p','',FLOW_CLOUD_ON));
      body.append(el('p','','Send to '+flow.host+': one model-list call (no prompt)'+(jobs?', then the short test cases of: '+flowJobWords(flow)+'. Then put '+flow.name+' first in those jobs\' lists.':'.')));
      confirm.hidden=false;confirm.disabled=false;confirm.textContent='Send to '+flow.host;
    }else body.append(el('p','warning',FLOW_CLOUD_OFF));
  }
  const stopped=flowFirstStopped(flow);
  if(stopped){
    const note=el('p','error',stopped.words);note.setAttribute('role','alert');body.append(note);
    const row=buttonRow();row.append(action('Try again from '+stepName(flow,stopped),()=>flowRetry(sheet)));body.append(row);
  }
  if(flow.finished){body.append(el('p','',flow.jobs.length?flow.name+' is connected and first in the lists of: '+flowJobWords(flow)+'. Nothing is enabled for a job that is not listed above as done.':flow.name+' is connected and tested. Put it on a job\'s list on the Status page once it is qualified.'));}
}
async function flowRetry(sheet){
  if(A.sheet!==sheet||sheet.busy)return;
  const flow=sheet.flow,step=flowFirstStopped(flow);if(!step)return;
  clearSheetError();
  if(step.id==='K'){
    if(step.unknown){sheet.busy=true;try{await loadOverview();}finally{sheet.busy=false;}
      const key=((keysView()&&keysView().keys)||[]).find(item=>item.name===flow.keyName&&(item.hosts||[]).includes(flow.host));
      if(key){step.status='done';step.words='The key is stored (found on this page).';step.unknown=false;await flowRun(sheet,1,{});return;}}
    flow.phase='retype';showRetype(sheet);return;
  }
  await flowRun(sheet,step.phase,{});
}
function showRetype(sheet){
  const flow=sheet.flow;
  $('admin-fields').hidden=false;
  sheet.fields.forEach(field=>{if(field.spec.kind!=='secret'){field.input.disabled=true;if(field.input.boxes)field.input.boxes.forEach(box=>{box.disabled=true;});}});
  $('admin-sheet-body').replaceChildren(el('p','quiet','The key\'s value was removed from the sheet when it was sent. Type it again, and the code, then select the button.'));
  const confirm=$('admin-confirm');confirm.hidden=false;confirm.disabled=false;confirm.textContent='Store the key and add the connection';$('admin-review').hidden=true;
  const step=flow.steps[0];step.prepared=null;step.sent=false;step.unknown=false;
}
async function flowReview(){
  const sheet=A.sheet;if(!sheet||sheet.busy||!sheet.draft)return;
  clearSheetError();
  const v=readValues(sheet),keys=keysView();
  const apiEntry=guidedApis().find(item=>item.api===v.api);
  const fail=message=>{sheetError(message);return null;};
  if(!apiEntry)return fail('Choose which API this is.');
  if(!FLOW_NAME.test(v.name||''))return fail('A short name is lowercase letters, digits and hyphens (it cannot start or end with a hyphen), for example assistant-1.');
  const host=flowHost(v.address);
  if(!host)return fail('The address must start with '+HTTPS_SCHEME+' and name a host.');
  if(!v.model)return fail('Type the model name, as the API spells it.');
  if(!v.value)return fail('Type the API key. It is typed here, kept encrypted by the controller and never shown again.');
  if(keys&&keys.entry&&keys.entry.proof==='authenticator-code'&&!String(v.code||'').trim())return fail('Type your current authenticator code: it proves you are present.');
  const flow=newFlow(Object.assign({},v,{jobs:v.jobs||[]}),apiEntry,sheet.draft.lists);
  const body=$('admin-sheet-body');body.replaceChildren(el('p','quiet','Reading the current state from the controller…'));
  $('admin-confirm').disabled=true;sheet.busy=true;
  try{
    const first=flow.steps[0];
    const composed=await flowParams(flow,first);
    const look=await flowPreview(flow,first,composed.params);
    if(A.sheet!==sheet)return;
    body.replaceChildren();
    const plan=el('div','item');plan.append(el('h4','','What this does'));
    const lines=el('ul','plain');
    lines.append(el('li','','1. Store the key as '+flow.keyName+', kept encrypted in the controller\'s database and allowed to go only to '+flow.host+'.'));
    lines.append(el('li','','2. Add the connection '+flow.name+' ('+flow.apiWords+', '+flow.address+', model '+flow.model+') that uses that key.'));
    lines.append(el('li','','These two steps send nothing to '+flow.host+'.'));
    lines.append(el('li','',cloudIsOn()?'Then, after a second confirmation: test it with one model-list call (no prompt)'+(flow.jobs.length?', qualify it for '+flowJobWords(flow)+' with short fixed cases, and put it first in those lists.':'.'):'Then, once an administrator turns cloud connections on in the Cloud card: test it'+(flow.jobs.length?', qualify it for '+flowJobWords(flow)+' and put it first in those lists.':'.')));
    plan.append(lines);
    if(look.preview){(look.preview.changes||[]).forEach(line=>plan.append(el('p','quiet',line)));(look.preview.warnings||[]).forEach(line=>plan.append(el('p','warning',line)));}
    if(look.words){const stop=el('p','error',look.words);stop.setAttribute('role','alert');plan.append(stop);}
    body.append(plan);
    flow.steps[0].prepared=look.prepared||null;
    sheet.flow=flow;sheet.draft.flow=flow;
    const confirm=$('admin-confirm');confirm.textContent='Store the key and add the connection';confirm.disabled=!look.prepared;sheet.reviewed=!!look.prepared;
  }catch(error){body.replaceChildren();sheetError('The controller did not answer, so nothing was done.');}
  finally{sheet.busy=false;}
}
async function flowConfirm(){
  const sheet=A.sheet;if(!sheet||sheet.busy)return;
  const flow=sheet.flow;if(!flow)return;
  clearSheetError();
  if(flow.phase==='review'||flow.phase==='retype'){
    if(flow.phase==='review'&&!sheet.reviewed)return;
    const v=readValues(sheet),keys=keysView();
    if(!v.value){sheetError('Type the API key.');return;}
    if(keys&&keys.entry&&keys.entry.proof==='authenticator-code'&&!String(v.code||'').trim()){sheetError('Type your current authenticator code.');return;}
    const held={secret:Object.assign({},proofSecret(keys,v),{value:v.value})};
    A.flow=flow;flow.phase='phase1';
    await flowRun(sheet,1,held);
    held.secret=null;wipeSecrets(sheet);
    return;
  }
  if(flow.phase==='consent'){
    sheet.busy=true;try{await loadOverview();}finally{sheet.busy=false;}
    if(!cloudIsOn()){flowDraw(sheet);return;}
    flow.phase='phase2';
    await flowRun(sheet,2,{});
  }
}
function connectAssistant(){
  if(!flowReadyForConnect())return;
  const flow=A.flow;
  if(flow&&!flow.finished&&flow.phase!=='review'){
    openAction({title:'Connect an assistant',intro:'You have started connecting '+flow.name+'.',fields:[],requests:()=>[],hold:true});
    A.sheet.flow=flow;lockSheet(A.sheet);
    const body=$('admin-sheet-body');body.replaceChildren();
    const next=flowFirstStopped(flow)||flow.steps.find(step=>step.status!=='done'&&!(step.id.startsWith('A:')&&flow.jobState[step.id.slice(2)]!==undefined&&flow.jobState[step.id.slice(2)]!=='qualified'));
    const row=buttonRow();
    row.append(action('Continue connecting '+flow.name+(next?' (from '+stepName(flow,next)+')':''),()=>{const sheet=A.sheet;if(!sheet)return;sheet.flow=flow;continueFlow(sheet);}));
    row.append(action('Start a new one',()=>{A.flow=null;closeSheet(false);connectAssistant();},true));
    body.append(row);
    $('admin-review').hidden=true;$('admin-confirm').hidden=true;
    return;
  }
  A.flow=null;
  startConnect();
}
function continueFlow(sheet){
  const flow=sheet.flow;
  flowDraw(sheet);
  if(flow.busy){$('admin-sheet-body').append(el('p','quiet','A step is still being sent. Wait a moment, then open Connect an assistant again.'));return;}
  if(flowFirstStopped(flow)){flowRetry(sheet);return;}
  if(flow.phase==='consent')return;
  flowRun(sheet,flow.phase==='phase2'||flow.phase==='phase2-stopped'?2:1,{});      /* a run that was cut short by closing the sheet carries on where it was */
}
async function startConnect(){
  const apis=guidedApis(),keys=keysView();
  said('Reading the job lists…');
  const lists=await readJobLists();
  said('');
  const first=apis[0];
  const notes=[];
  if(lists===null)notes.push('The job lists could not be read for your account, so no job is offered here: choose the jobs on the Status page once the connection is qualified.');
  openAction({title:'Connect an assistant',
    intro:'This stores a key and adds a hosted API connection (nothing is sent anywhere), then, after a second confirmation, tests it and can qualify it and put it first in the lists of the jobs you choose. '+(cloudIsOn()?FLOW_CLOUD_ON:FLOW_CLOUD_OFF)+' '+notes.join(' ')+(keys.entry.proof==='authenticator-code'?' Confirm with your current authenticator code. ':' You signed in through the identity provider, so this works for five minutes after you sign in. ')+'You have '+keys.entry.attempts_left+' of '+keys.entry.limit+' attempts left this hour.',
    fields:[{key:'api',label:'Which API',kind:'select',options:apis.map(item=>({value:item.api,label:item.guided_label}))},
      {key:'address',label:'Its address (it must start with '+HTTPS_SCHEME+')',kind:'text',value:first.default_base_url||''},
      {key:'name',label:'A short name for it (lowercase letters, digits and hyphens, for example assistant-1)',kind:'text'},
      {key:'model',label:'The model name, as the API spells it',kind:'text'},
      {key:'value',label:'The API key (typed here, never shown again)',kind:'secret'}]
      .concat(lists&&(lists.jobs||[]).length?[{key:'jobs',label:'Jobs to use it for (none checked by default)',kind:'checkboxes',options:lists.jobs.map(job=>{const full=(job.entries||[]).length>=(lists.max_entries||5);return {value:job.job,label:job.title+(full?' - full ('+(lists.max_entries||5)+'): take one off this job\'s list on the Status page first':''),checked:false,full:full};})}]:[])
      .concat(proofFields(keys)),
    requests:()=>[]});
  const sheet=A.sheet;sheet.draft={lists:lists,edited:false};
  const address=sheet.fields.find(field=>field.spec.key==='address'),provider=sheet.fields.find(field=>field.spec.key==='api'),jobs=sheet.fields.find(field=>field.spec.key==='jobs');
  const apply=()=>{const entry=apis.find(item=>item.api===provider.input.value)||first;const fixed=entry.guided_address_editable!==true;if(fixed||!sheet.draft.edited){address.input.value=entry.default_base_url||'';sheet.draft.edited=false;}address.input.readOnly=fixed;};      /* (a fixed address is always the table's: an address typed for a compatible server never carries over to it) */
  provider.input.addEventListener('change',apply);
  address.input.addEventListener('input',()=>{sheet.draft.edited=true;});
  apply();
  if(jobs)jobs.input.boxes.forEach((box,index)=>{if(jobs.spec.options[index].full){box.disabled=true;}});
  sheet.flow=null;
  $('admin-confirm').textContent='Store the key and add the connection';
}
/* ---- end of connect an assistant ---- */
/* ---- settings (FC-NOFILE NF3c) ---- */
/* The controller settings the command line changes with `setup setting`, changed here with the same plan and apply (intent admin.settings.set): preview, then confirm.  The controller judges every
   value and refuses in its own words; nothing is written until the confirmation, and the page shows no path and tells no one to edit a file. */
function settingsView(){return (A.overview&&A.overview.settings)||null;}
function settingWords(value){
  if(value===null||value===undefined||value==='')return 'not set';
  if(value===true)return 'on';if(value===false)return 'off';
  if(Array.isArray(value))return value.length?value.map(item=>item&&typeof item==='object'&&item.path!==undefined&&item.allowed!==undefined?item.path+' ('+(item.allowed==='everyone'?'everyone':'only accounts '+(item.allowed||[]).join(', '))+')':item&&typeof item==='object'&&item.host!==undefined?item.scheme+'://'+item.host+':'+item.port+' ('+item.provider+'; profiles '+(item.profiles||[]).join(', ')+((item.allowed_networks||[]).length?'; also reachable on '+item.allowed_networks.join(', '):'')+')':item&&typeof item==='object'&&item.path!==undefined?item.path+' (for '+(item.account===null||item.account===undefined?'the workstation only':'account '+item.account)+')':String(item)).join('; '):'none';
  if(typeof value==='object'){const names=Object.keys(value);return names.length?names.map(name=>name+': '+value[name]).join('; '):'none';}
  return String(value);
}
function settingName(row){return row.title||row.key;}
function settingRequest(key,params){return [{intent:'admin.settings.set',target:key,params:params}];}
function changeSetting(row){
  const fields=[];
  if(row.key==='workspace_policy_profile'&&(row.choices||[]).length)fields.push({key:'value',label:'The profile',kind:'select',options:row.choices.map(name=>({value:name,label:name})),value:String(row.current)});
  else if(row.key==='inference_utility_enabled')fields.push({key:'value',label:'Use the utility model',kind:'select',options:[{value:'true',label:'On'},{value:'false',label:'Off'}],value:String(row.current===true)});
  else if(row.key==='listener_strict_transport_security')fields.push({key:'value',label:'Tell browsers to use https only',kind:'select',options:[{value:'true',label:'On'},{value:'false',label:'Off'}],value:String(row.current===true)});
  else fields.push({key:'value',label:row.key==='remembered_sign_in_days'?'Days a remembered sign-in lasts (0 to 30; 0: not offered)':row.key==='worker_limit'?'How many workers may run at once (a whole number, 1 or more)':row.key==='qualification_parallel'?'How many servers guided setup qualifies at once (a whole number, 1 to 8)':row.key==='model_watch_seconds'?'Seconds between checks (0 switches the check off, otherwise 60 to 3600)':row.key==='assessment_run_timeout_seconds'?'The longest a run may take, in seconds (900 to 172800)':row.key==='environment_advance_request_hours'?'Hours a start request stays valid (1 to 168)':row.key==='inference_slots'?'How many model requests may run at once (a whole number, 1 to 64)':row.key==='workspace_root'?'The folder on the controller machine (an absolute path, or one starting with ~/)':row.key==='workspace_estimate_default_bytes'?'The estimate in GiB (a whole number, 1 to 1024; a larger number is read as bytes). Only workers that use the project cache get it; other workers use 2 GiB':row.key==='project_size_cap_mib'?'The most an added project may hold, in MiB (a whole number, 1 to 102400)':'The new value',kind:'text',value:row.key==='workspace_estimate_default_bytes'&&row.current_gib?String(row.current_gib):row.current===null||row.current===undefined?'':String(row.current)});
  fields.push({key:'reason',label:'Why (optional, recorded with the change)',kind:'text'});
  openAction({title:'Change '+settingName(row),intro:row.does+' It takes effect '+row.takes_effect+'. The preview shows the change; nothing is written until you confirm.',fields:fields,
    requests:v=>settingRequest(row.key,{value:String(v.value||'').trim(),reason:String(v.reason||'').trim()||undefined}),done:outcomes=>(outcomes[0]&&outcomes[0].result&&outcomes[0].result.words)||'The setting was changed.'});
}
function clearSetting(row){
  openAction({title:'Clear '+settingName(row),intro:row.does+' Clearing it returns it to its default (when it has none, it is not set). It takes effect '+row.takes_effect+'.',fields:[{key:'reason',label:'Why (optional, recorded with the change)',kind:'text'}],
    requests:v=>settingRequest(row.key,{clear:true,reason:String(v.reason||'').trim()||undefined}),done:outcomes=>(outcomes[0]&&outcomes[0].result&&outcomes[0].result.words)||'The setting was cleared.'});
}
/* FC-UPLOAD-INTENT W2: import a settings file made by `forgecommand settings export`.  The file is staged first (POST /api/v1/uploads, purpose settings.import), then the same sheet previews it (intent
   settings.import) and confirms with a proof earned for exactly the previewed plan (POST /api/v1/step-up).  A refused confirm keeps the staged file, so a retry reuses it; the file's text is never shown or kept here. */
async function stageSettingsFile(file,purpose){
  const result=await send('/api/v1/uploads',file,{'Content-Type':'application/octet-stream','X-ForgeCommand-Upload-Purpose':purpose||'settings.import','X-ForgeCommand-Upload-Name':encodeURIComponent(String(file.name||'settings.json')).slice(0,200)});
  if(result.status!==200||!result.body.upload_id)throw new Error(messageOf(result,'The file was not accepted (status '+result.status+'). Nothing was changed.'));
  return result.body;
}
async function earnProof(sheet,entry){
  const values=readValues(sheet);const digest=entry.request.params.plan_digest;
  if(!digest){sheetError('There is no plan to confirm. Select Review again.');return null;}
  const payload={purpose:entry.request.intent,target:digest};  /* (the step-up purpose is the intent: settings.import) */
  if(values.password)payload.password=values.password;
  if(values.code)payload.code=String(values.code).trim();
  if(!payload.password&&!payload.code){sheetError(factorWords(sheet.factors,'Type your password (or the code from your authenticator) to confirm that it is you. Nothing was changed.','Type your password to confirm that it is you. Nothing was changed.','Type the code from your authenticator to confirm that it is you. Nothing was changed.'));return null;}
  const proved=await send('/api/v1/step-up',payload);
  wipeSecrets(sheet);
  if(A.sheet!==sheet)return null;
  if(proved.status===401&&!foreign(proved)){sheetError(refusedProofWords(sheet.factors,'. Nothing was changed, and you are still signed in',{both:'. Check them and try again'+CODE_ONCE+'.',password:'. Check it and try again.',code:'. Check it and try again'+CODE_ONCE+'.'}));return null;}
  if(proved.status!==200||!proved.body.step_up||!proved.body.step_up.proof){sheetError(messageOf(proved,'The confirmation was not accepted, so nothing was changed.'));return null;}
  return proved.body.step_up.proof;
}
function importSettingsFile(){
  const kept={file:null,staged:null};
  openAction({title:'Import a settings file',intro:f=>'Choose a file made by forgecommand settings export. It is sent to the controller, checked with the same rules as the command line, and shown here as what would change. Nothing is written until you confirm with your '+factorWords(f,'password or code','password','code')+'.',
    again:f=>'Type your '+factorWords(f,'password or code','password','code')+' again, then select Review.',
    fields:[{key:'file',label:'The settings file (a .json file, at most 1 MiB)',kind:'file',accept:'.json,application/json'},
      {key:'reason',label:'Why (optional, recorded with the change)',kind:'text'},
      {key:'password',label:'Your password, to confirm that it is you',kind:'secret',factor:true},
      {key:'code',label:'Or the code from your authenticator',aloneLabel:'Your authenticator code, to confirm that it is you',kind:'secret',factor:true}],
    requests:async v=>{
      if(!v.file)throw new Error('Choose the settings file first.');
      if(kept.file!==v.file||!kept.staged){kept.staged=null;kept.staged=await stageSettingsFile(v.file,'settings.import');kept.file=v.file;}      /* (a retry after a refused confirm reuses the staged file) */
      const params={upload_id:kept.staged.upload_id,upload_sha256:kept.staged.sha256,reason:String(v.reason||'').trim()||undefined};
      return [{intent:'settings.import',target:'settings',params:params,stepUp:true}];
    },
    done:outcomes=>(outcomes[0]&&outcomes[0].result&&outcomes[0].result.words)||'The settings were imported.'});
}
/* PX-1h-1: who may add projects from a folder (a picker, never raw JSON) and the Git hosts a project may come from (plain fields).  The controller checks every value and refuses in its own words. */
function addProjectRoot(row){
  const accounts=people().filter(person=>!person.removed&&person.account_id).map(person=>({value:String(person.account_id),label:person.name+' ('+person.account_id+')'}));
  const fields=[{key:'add',label:'The folder (its full path on the controller machine, for example /srv/projects)',kind:'text'},
    {key:'who',label:'Who can add projects from here',kind:'select',options:[{value:'everyone',label:'Everyone'},{value:'only',label:'Only these accounts'}]},
    {key:'everyone_note',kind:'note',label:'Anyone allowed here can add any folder in it as their own project.',showWhen:{key:'who',value:'everyone'}}];
  if(accounts.length)fields.push({key:'accounts',label:'Accounts that may add projects from here',kind:'checkboxes',options:accounts,showWhen:{key:'who',value:'only'}});
  else fields.push({key:'no_accounts',kind:'note',label:'There are no accounts to choose from yet. Create one first, or choose Everyone.',showWhen:{key:'who',value:'only'}});
  fields.push({key:'reason',label:'Why (optional, recorded with the change)',kind:'text'});
  openAction({title:'Add a folder people may add projects from',intro:row.does.split(' Change with ')[0]+' It takes effect '+row.takes_effect+'. The controller checks the folder exists, is not a protected one and is owned by its own account; the preview shows the result.',fields:fields,
    requests:v=>settingRequest(row.key,{add:String(v.add||'').trim(),allowed:v.who==='only'?(v.accounts||[]).join(','):'everyone',reason:String(v.reason||'').trim()||undefined}),done:outcomes=>(outcomes[0]&&outcomes[0].result&&outcomes[0].result.words)||'The folder was added.'});
}
function addProjectHost(row){
  const fields=[{key:'add',label:'The Git host\'s address, for example git.example.test, or ssh://git.example.test:2222 for SSH (no user name, no path)',kind:'text'},
    {key:'provider',label:'Which kind of host it is',kind:'select',options:[{value:'gitlab',label:'GitLab'},{value:'github',label:'GitHub'}]},
    {key:'profiles',label:'Credential profile names it may use, separated by commas (none for a host that needs no sign-in)',kind:'text',value:'none'},
    {key:'networks',label:'Extra networks it may be reached on (optional, for a host on your own network, for example 10.1.2.0/24; leave empty for public addresses only)',kind:'text'},
    {key:'reason',label:'Why (optional, recorded with the change)',kind:'text'}];
  openAction({title:'Add a Git host',intro:row.does.split(' Change with ')[0]+' It takes effect '+row.takes_effect+'. The controller checks the address and shows it in its normal form; the preview shows the result.',fields:fields,
    requests:v=>settingRequest(row.key,{add:String(v.add||'').trim(),provider:String(v.provider||''),profiles:String(v.profiles||'').trim(),networks:String(v.networks||'').trim()||undefined,reason:String(v.reason||'').trim()||undefined}),done:outcomes=>(outcomes[0]&&outcomes[0].result&&outcomes[0].result.words)||'The host was added.'});
}
function removeProjectSource(row,entry){
  const host=row.key==='project_git_hosts';const name=host?entry.scheme+'://'+entry.host+':'+entry.port:String(entry.path);
  openAction({title:(host?'Stop approving the host ':'Remove the folder ')+name,intro:'It is taken off '+settingName(row)+'. It takes effect '+row.takes_effect+'. '+(host?'Projects already added from it stay.':'The folder and its files are not touched, and projects already added stay.'),
    fields:[{key:'reason',label:'Why (optional, recorded with the change)',kind:'text'}],
    requests:v=>settingRequest(row.key,{remove:host?entry.scheme+'://'+(String(entry.host).indexOf(':')>=0?'['+entry.host+']':entry.host)+':'+entry.port:String(entry.path),reason:String(v.reason||'').trim()||undefined}),done:outcomes=>(outcomes[0]&&outcomes[0].result&&outcomes[0].result.words)||(host?'The host was removed.':'The folder was removed.')});
}
function addSettingFolder(row){
  const folders=row.key==='writable_folders';
  const accounts=people().filter(person=>!person.removed&&person.account_id).map(person=>({value:String(person.account_id),label:person.name+' ('+person.account_id+')'}));
  const origins=row.key==='api_allow_origins';
  const proxies=row.key==='trusted_proxies';
  const fields=[{key:'add',label:proxies?'The gateway or Ingress address or network, for example 192.0.2.10 or 192.0.2.0/24':origins?'The address the browser shows, as scheme://host[:port] (for example the HTTPS address of dashboard.example.test)':'The folder (its full path on the controller machine, for example /srv/example/shared)',kind:'text'}];
  if(folders)fields.push({key:'account',label:'Whose folder it is',kind:'select',options:[{value:'none',label:'The workstation only'}].concat(accounts)});
  fields.push({key:'reason',label:'Why (optional, recorded with the change)',kind:'text'});
  openAction({title:proxies?'Add a gateway address':origins?'Add an address of the pages':folders?'Add a folder for receiving work':'Add a folder agents may read',intro:row.does+' It takes effect '+row.takes_effect+'. '+((origins||proxies)?'The controller checks the address and shows it in its normal form; the preview shows the result.':'The controller checks the folder exists and is allowed; the preview shows the result.'),fields:fields,
    requests:v=>settingRequest(row.key,Object.assign({add:String(v.add||'').trim(),reason:String(v.reason||'').trim()||undefined},folders?{account:String(v.account||'none')}:{})),done:outcomes=>(outcomes[0]&&outcomes[0].result&&outcomes[0].result.words)||((origins||proxies)?'The address was added.':'The folder was added.')});
}
/* Issues row 151: the dashboard addresses on the running controller's start line (--api-allow-origin) stay allowed whatever the saved list says.  The card lists each as its own entry and names the command once;
   the Remove dialog says when the address stays allowed and names the command that withdraws them. */
function startLineOrigins(row){return row&&row.key==='api_allow_origins'&&Array.isArray(row.start_line)?row.start_line.map(String):[];}
const START_LINE_WITHDRAW=' To withdraw the start-line addresses, on a workstation install run forgecommand setup api-listener --no-origins --plan on the controller machine; in a container, unset FORGECOMMAND_API_ALLOW_ORIGIN in the compose environment and start again; on Kubernetes, change the chart value listener.allowOrigins and run helm upgrade.';
/* R44-ADMIN-STARTLINE-LIST: each start-line address is an entry of its own on the card (no Remove button), plus one sentence on how to change them. */
/* RC-ADMIN-SETTINGS-WORDS (issue 180): the heading counts both lists, so it never says "none" while the body lists an address from the start line. */
function originsSummary(row){
  const line=startLineOrigins(row);if(!line.length)return '';
  const saved=Array.isArray(row.current)?row.current.map(String):[];
  const total=new Set(saved.concat(line)).size;
  const count=total+(total===1?' address':' addresses');
  return saved.length?count+' ('+saved.length+' saved, '+line.length+' from the start line)':count+' (from the start line)';
}
function startLineEntry(address){return address+' (from the start line, not removable here)';}
function startLineWords(row){return startLineOrigins(row).length?START_LINE_WITHDRAW.trim():'';}
function removeSettingFolder(row,path){
  const origins=row.key==='api_allow_origins'||row.key==='trusted_proxies';
  const line=startLineOrigins(row),withdraw=START_LINE_WITHDRAW;
  const after=!origins?'The folder and its files are not touched.':line.indexOf(path)!==-1?path+' stays allowed, because the controller\'s start line allows it too.'+withdraw
    :line.length?'The start line\'s addresses stay allowed: '+line.join(', ')+'.'+withdraw:'Nothing else changes.';
  openAction({title:(origins?'Remove the address ':'Remove the folder ')+path,intro:'It is taken off '+settingName(row)+'. It takes effect '+row.takes_effect+'. '+after,fields:[{key:'reason',label:'Why (optional, recorded with the change)',kind:'text'}],
    requests:v=>settingRequest(row.key,{remove:path,reason:String(v.reason||'').trim()||undefined}),done:outcomes=>(outcomes[0]&&outcomes[0].result&&outcomes[0].result.words)||(origins?'The address was removed.':'The folder was removed.')});
}
function clearSettingService(row,endpoint,current){
  openAction({title:'Stop using the service of '+endpoint,intro:row.does.split(' Change with ')[0]+' Now: '+current+'. Qualification will no longer read that service for '+endpoint+'; the model server itself is not touched. It takes effect '+row.takes_effect+'. To choose a service again, use the guided setup of the model server\'s telemetry on the command line.',
    fields:[{key:'reason',label:'Why (optional, recorded with the change)',kind:'text'}],
    requests:v=>settingRequest(row.key,{endpoint:endpoint,clear:true,reason:String(v.reason||'').trim()||undefined}),done:outcomes=>(outcomes[0]&&outcomes[0].result&&outcomes[0].result.words)||'The service was cleared.'});
}
/* A model server's tier, max risk and slots: one card, three buttons per server, each through the same plan and confirm sheet as the other settings.  The emergency administrator is told to sign in instead (the controller refuses it too). */
const SERVER_LIMIT_WORDS={
  capability_tier:{name:'tier',title:'Change the tier of ',label:'The tier (your own statement of what the model can do; qualification does not test it)',done:'The tier was changed.'},
  max_risk:{name:'max risk',title:'Change the max risk of ',label:'The riskiest request this server may take (requests default to MEDIUM, so LOW holds them)',done:'The max risk was changed.'},
  slots:{name:'slots',title:'Change the slots of ',label:'How many requests the controller sends it at once (the model server itself must allow that many)',done:'The slot count was changed.'}};
function changeServerLimit(row,endpoint,current){
  const words=SERVER_LIMIT_WORDS[row.key];
  const field=row.key==='capability_tier'?{key:'value',label:words.label,kind:'select',options:['basic','standard','advanced'].map(name=>({value:name,label:name})),value:current}
    :row.key==='max_risk'?{key:'value',label:words.label,kind:'select',options:['LOW','MEDIUM','HIGH','CRITICAL'].map(name=>({value:name,label:name})),value:String(current)}
    :{key:'value',label:words.label+' (a whole number, 1 or more)',kind:'text',value:String(current)};
  openAction({title:words.title+endpoint,intro:row.does+' It takes effect '+row.takes_effect+'.',
    fields:[field,{key:'reason',label:'Why (optional, recorded with the change)',kind:'text'}],
    requests:v=>settingRequest(row.key,{endpoint:endpoint,value:String(v.value||'').trim(),reason:String(v.reason||'').trim()||undefined}),done:outcomes=>(outcomes[0]&&outcomes[0].result&&outcomes[0].result.words)||words.done});
}
function serverLimitsCard(target,rows){
  const find=key=>(rows||[]).find(row=>row.key===key);
  const tiers=find('capability_tier'),risks=find('max_risk'),slots=find('slots');
  const names=Object.keys((tiers&&tiers.current)||{});
  const item=card('Model servers',names.length?plural(names.length,'server','servers'):'none set up',{key:'setting/model_servers'});
  item.append(el('p','','Each model server has a capability tier, a highest risk of work it takes and a number of requests it takes at once. A request above a server\'s max risk waits for another server, and requests default to MEDIUM.'));
  if(!names.length){item.append(el('p','quiet','No model server is set up yet.'));mount(target,item);return;}
  const emergency=A.mode==='emergency';
  names.forEach(name=>{
    const risk=risks&&risks.current?risks.current[name]:'unknown',count=slots&&slots.current?slots.current[name]:'unknown';
    const line=el('div','limit-line');      /* RC-ADMIN-FIX: the row's layout is the limit-line class in dashboard.css, not an inline style */
    line.append(el('p','',name+': tier '+tiers.current[name]+', max risk '+risk+', '+(count===1?'1 slot':count+' slots')));
    if(!emergency){
      const choices=[['Tier',()=>changeServerLimit(tiers,name,tiers.current[name])]];
      if(risks)choices.push(['Max risk',()=>changeServerLimit(risks,name,risk)]);
      if(slots)choices.push(['Slots',()=>changeServerLimit(slots,name,count)]);
      line.append(limitMenuButton(name,line,choices));
    }
    item.append(line);
  });
  if(emergency)item.append(el('p','quiet','The emergency administrator cannot change these. Sign in as an administrator, or run forgecommand setup setting at the controller\'s own terminal.'));
  else item.append(el('p','quiet','A change takes effect '+(tiers&&tiers.takes_effect||'for new work')+'. The Fleet page shows a new slot count after the server\'s next qualification.'));
  mount(target,item);
}
/* RC-ADMIN-SETTINGS-WORDS (operator, ECO-D-601): one "Change" menu for each model server in place of a button for each limit.  The menu pattern of the project list: Enter or Space (or the down arrow) opens it, the arrows, Home and End move,
   Escape closes it and puts the focus back on the button, a click elsewhere or Tab closes it.  Choosing an entry opens the same plan and confirm sheet as before.  The buttons are the page's 44 px buttons. */
const LIMIT_MENU={open:null};
function closeLimitMenu(restore){
  const state=LIMIT_MENU.open;if(!state)return;LIMIT_MENU.open=null;
  if(typeof document!=='undefined'&&document.removeEventListener)document.removeEventListener('click',state.away,true);
  state.popup.remove();state.button.setAttribute('aria-expanded','false');
  if(restore&&typeof state.button.focus==='function')state.button.focus();
}
function limitMenuButton(name,line,choices){
  let open=null;   /* RC-ADMIN-CHANGE-BUTTON: the button is made by action(), the builder of every other Admin card button (Add an address and the rest), so its class and fill are theirs */
  const button=action('Change',()=>open(),true);
  button.setAttribute('aria-haspopup','menu');button.setAttribute('aria-expanded','false');button.setAttribute('aria-label','Change a limit of '+name);
  open=()=>{
    const wasOpen=LIMIT_MENU.open&&LIMIT_MENU.open.button===button;closeLimitMenu(false);if(wasOpen)return;
    const popup=el('div','proj-popup');popup.setAttribute('role','menu');popup.setAttribute('aria-label','Limits of '+name);
    const entries=choices.map(([label,run])=>{
      const entry=el('button','',label);entry.type='button';entry.setAttribute('role','menuitem');entry.tabIndex=-1;
      entry.addEventListener('click',()=>{closeLimitMenu(false);run();});
      entry.addEventListener('keydown',event=>{
        const at=entries.indexOf(entry);let to=-1;
        if(event.key==='ArrowDown')to=(at+1)%entries.length;else if(event.key==='ArrowUp')to=(at-1+entries.length)%entries.length;
        else if(event.key==='Home')to=0;else if(event.key==='End')to=entries.length-1;
        else if(event.key==='Escape'){event.preventDefault();closeLimitMenu(true);return;}
        else if(event.key==='Tab'){closeLimitMenu(false);return;}
        else return;
        event.preventDefault();entries[to].focus();
      });
      return entry;
    });
    popup.append(...entries);line.append(popup);button.setAttribute('aria-expanded','true');
    const away=event=>{if(!popup.contains||!popup.contains(event.target)&&event.target!==button)closeLimitMenu(false);};
    LIMIT_MENU.open={popup:popup,button:button,away:away};
    if(typeof document!=='undefined'&&document.addEventListener)document.addEventListener('click',away,true);
    entries[0].focus();
  };
  button.addEventListener('keydown',event=>{if(event.key==='ArrowDown'){event.preventDefault();if(!LIMIT_MENU.open||LIMIT_MENU.open.button!==button)open();}});
  return button;
}
/* ---- model server network (FC-ADMIN-NETSTMT) ---- */
/* The inference network policy, shown as `setup endpoint network` shows it, with two changes made here (intent admin.network.set): replace the plain-HTTP statement, or switch plain HTTP off.  Preview, then
   confirm; the controller judges the change and refuses in its own words.  The statement's text is sent once and never kept: only its fingerprint is recorded.  Removing an address stays on the command line. */
function networkView(){return (A.overview&&A.overview.network)||null;}
function networkRequest(target,params){return [{intent:'admin.network.set',target:target,params:params}];}
function replaceNetworkStatement(){
  openAction({title:'Replace the plain-HTTP statement',intro:'The statement is the sentence in which an administrator accepts unencrypted traffic to model servers on the network. Write the new one. Only its fingerprint is kept, never the text. Plain HTTP itself is not switched on or off by this. The preview shows the change; nothing is written until you confirm.',
    fields:[{key:'statement',label:'The statement (one line, for example: I accept unencrypted traffic to my model servers on my own network)',kind:'text'},{key:'reason',label:'Why (optional, recorded with the change)',kind:'text'}],
    requests:v=>networkRequest('statement',{statement:String(v.statement||'').trim(),reason:String(v.reason||'').trim()||undefined}),done:outcomes=>(outcomes[0]&&outcomes[0].result&&outcomes[0].result.words)||'The statement was replaced.'});
}
function switchPlainHttpOff(){
  openAction({title:'Switch plain HTTP off',intro:'Model servers on other machines will no longer be reachable over plain HTTP, and the acknowledgment is removed. The private addresses and pinned certificates stay. The controller refuses if a model server still uses plain HTTP off this machine; the preview says so.',
    fields:[{key:'reason',label:'Why (optional, recorded with the change)',kind:'text'}],
    requests:v=>networkRequest('clear_plain_http',{reason:String(v.reason||'').trim()||undefined}),done:outcomes=>(outcomes[0]&&outcomes[0].result&&outcomes[0].result.words)||'Plain HTTP was switched off.'});
}
function renderNetwork(){
  begin('network');const target=$('network');if(!target)return;target.replaceChildren();
  const view=networkView();
  if(!view){say('network','not available','amber');target.append(el('p','empty','The network policy is not available.'));return;}
  if(!view.readable){say('network','could not be read','amber');target.append(el('p','warning',view.problem||'The network policy could not be read, so none can be changed from here. Try Refresh.'));return;}
  const declared=view.policy==='declared';
  say('network',declared?(view.allow_plain_http?'plain HTTP on':'plain HTTP off'):'no policy');
  mount(target,aboutCard('About this card','This is the rule that decides which model servers on other machines the controller may reach. Changes are shown first; nothing is written until you confirm.'));
  const item=card('Network policy',declared?'declared':'none',{key:'network/policy'});
  if(!declared){
    item.append(el('p','',view.summary||'No network policy is declared, so only model servers on this machine are reachable.'));
    mount(target,item);return;
  }
  const targets=view.private_targets||[];
  item.append(el('p','',targets.length?'Private addresses:':'No private addresses are declared.'));
  targets.forEach(entry=>item.append(el('p','quiet',entry.target+((entry.used_by||[]).length?' (used by '+entry.used_by.join(', ')+')':' (not used by any model server)'))));
  const pins=view.tls||[];
  item.append(el('p','',pins.length?'Pinned certificates:':'No pinned certificates.'));
  pins.forEach(pin=>item.append(el('p','quiet',pin.address+':'+pin.port+' ('+pin.mode+')'+((pin.used_by||[]).length?', used by '+pin.used_by.join(', '):''))));
  item.append(el('p','','Plain HTTP: '+(view.allow_plain_http?'on':'off')));
  item.append(el('p','','Written acknowledgment held: '+(view.acknowledgement_held?'yes':'no')));
  const users=view.plain_http_used_by||[];
  if(users.length)item.append(el('p','warning','Model servers using plain HTTP: '+users.join(', ')));
  item.append(el('p','quiet','To remove an address, use the command line: forgecommand setup endpoint network --remove-target ADDRESS --plan'));
  const buttons=buttonRow();
  buttons.append(action('Replace the plain-HTTP statement',()=>replaceNetworkStatement(),true));
  if(view.allow_plain_http||view.acknowledgement_held)buttons.append(action('Switch plain HTTP off',()=>switchPlainHttpOff(),true));
  item.append(buttons);mount(target,item);
}
/* ---- end of model server network ---- */
/* ---- maintenance (FC-PX-7 W1): two operations that were command-line only (`runners clean`, `work-projects backfill-group-links`).  Each card opens the controller's preview (its dry run: what would change, in words),
   and only the Confirm there sends the change.  Nothing is typed and no path is sent: the controller decides what to clean. ---- */
function maintCard(key,title,subtitle,buttonLabel,spec){
  begin(key);const target=$(key);if(!target)return;target.replaceChildren();
  say(key,'ready');
  target.append(el('p','',subtitle));
  const buttons=buttonRow();
  buttons.append(action(buttonLabel,()=>openAction(spec),true));
  target.append(buttons);
}
function renderMaintenance(){
  maintCard('maint-runners','Finished worker folders','Folders left behind by workers that have ended. Only a folder whose worker is provably gone is removed; anything that may still be in use is kept.','Preview the clean-up',
    {title:'Clean up finished worker folders',intro:'The preview below is what would be removed. Each folder is checked again just before it is removed. Nothing is changed until you confirm.',
     requests:()=>[{intent:'admin.runners.clean',target:'runners',params:{}}],done:outcomes=>(outcomes[0]&&outcomes[0].result&&outcomes[0].result.words)||'The clean-up finished.'});
  maintCard('maint-links','Group links of older projects','Projects started before group-follow existed may not follow their group. This marks the right links as the group\'s own. It only adds marks and never unlinks anything.','Preview the links',
    {title:'Let older group projects follow their group',intro:'The preview below is which projects would have links marked. Nothing is unlinked. Nothing is changed until you confirm.',
     requests:()=>[{intent:'admin.work_projects.backfill_group_links',target:'work_projects',params:{}}],done:outcomes=>(outcomes[0]&&outcomes[0].result&&outcomes[0].result.words)||'The links were marked.'});
}
function renderProjectAddNotices(){
  begin('maint-adds');const target=$('maint-adds');if(!target)return;target.replaceChildren();
  const notices=(A.overview&&A.overview.project_add_notices)||[];
  say('maint-adds',notices.length?plural(notices.length,'notice','notices')+' waiting: needs an administrator':'no notices waiting',notices.length?'amber':'');
  if(!notices.length){target.append(el('p','quiet','No project add notices are waiting. Most adds that fail leave none: the person who confirmed the add is told why. A notice appears here and on Status in these cases: the controller starts and finds an add that was cut off, or an added project missing from its list of projects; a folder was moved or replaced during an add; or a .git folder that ForgeCommand made could not be removed.'));return;}
  const needs=el('div','needs-you');
  notices.forEach(notice=>{
    const item=el('div','item');
    item.append(el('p','',String(notice.notice||'An add of '+notice.project+' did not finish.')));
    item.append(el('p','quiet','Project '+notice.project+' · '+when(notice.updated_at)));
    const buttons=buttonRow();
    if(notice.kind==='cloud_wish'){
      /* ECO-D-616: a member asked for cloud access when adding the project.  One button opens the same grant preview as the Repositories line of the cloud card (same preview, same audit row); Dismiss closes the notice and grants nothing. */
      buttons.append(action('Open cloud access for this project',()=>openAction({title:'Grant cloud access to '+notice.project,requests:()=>[{intent:'cloud.grant',target:'cloud',params:{repositories:[notice.project]}}],done:notice.project+' may use cloud connections while they are on. Dismiss the notice when you are done.'}),false));
      buttons.append(action('Dismiss',()=>openAction({title:'Dismiss a cloud access request',intro:'The request is closed and nothing is granted. The project keeps working on this machine only.',
        requests:()=>[{intent:'admin.project_adds.acknowledge_notice',target:String(notice.add_id),params:{}}],done:'Dismissed. Nothing was granted.'}),true));
      item.append(buttons);needs.append(item);return;
    }
    buttons.append(action('Acknowledge',()=>openAction({title:'Acknowledge a project-add notice',intro:'Look at the folder the notice names first. Acknowledging removes the notice from Status; the record of it stays. Nothing on disk is touched.',
      requests:()=>[{intent:'admin.project_adds.acknowledge_notice',target:String(notice.add_id),params:{}}],done:'Acknowledged. The notice is gone from Status.'}),true));
    item.append(buttons);needs.append(item);
  });
  target.append(el('p','quiet',plural(notices.length,'notice is','notices are')+' waiting under the heading.'));
  const outer=panel('maint-adds');if(outer)outer.attention(needs);else target.append(needs);   /* waiting for a person: shown under the collapsed header */
}
/* ---- end of maintenance ---- */
function renderSettings(){
  begin('settings');const target=$('settings');if(!target)return;target.replaceChildren();
  const view=settingsView();
  if(view)say('settings',view.readable?plural((view.settings||[]).length,'setting','settings'):'settings could not be read',view.readable?'':'amber');
  else say('settings','not available','amber');
  if(!view){target.append(el('p','empty','The settings are not available.'));return;}
  if(!view.readable){target.append(el('p','warning',view.problem||'The controller\'s settings could not be read, so none can be changed from here. Try Refresh.'));return;}
  mount(target,aboutCard('About these settings','These are the controller settings an administrator can change here. Each change is shown first with the value before and after and when it takes effect; nothing is written until you confirm, and the previous value is kept so it can be set back.'));
  const importItem=card('Import a settings file','from a file',{key:'setting/import'});
  importItem.append(el('p','','Apply a settings file made with forgecommand settings export. The preview shows what would change, in the command line\'s words; then you confirm that it is you.'));
  const importButtons=buttonRow();importButtons.append(action('Import settings file',()=>importSettingsFile()));importItem.append(importButtons);mount(target,importItem);
  (view.settings||[]).forEach(row=>{
    if(row.key==='max_risk'||row.key==='slots')return;      /* shown on the one Model servers card */
    if(row.key==='capability_tier'){serverLimitsCard(target,view.settings);return;}
    const item=card(settingName(row),(originsSummary(row)||row.human||settingWords(row.current)).slice(0,60),{key:'setting/'+row.key});
    item.append(el('p','',row.does));
    item.append(el('p','',row.kind==='list'?(row.key==='writable_folders'?'Allowed now: ':startLineOrigins(row).length?'Saved in the settings: ':'Listed now: ')+settingWords(row.current):'Now: '+(row.human||settingWords(row.current))));
    startLineOrigins(row).forEach(address=>item.append(el('p','',startLineEntry(address))));
    if(startLineWords(row))item.append(el('p','quiet',startLineWords(row)));
    const door=window.ForgeShell,effect=(startLineOrigins(row).length?'A change to the saved list takes effect ':'A change takes effect ')+row.takes_effect+'.';      /* the controller marks commands with backticks; the shell draws them as code */
    item.append(door&&typeof door.codeText==='function'?door.codeText('p','quiet',effect):el('p','quiet',effect));
    const buttons=buttonRow();
    if(row.terminal_only){
      item.append(el('p','quiet','Changed only at the controller\'s own terminal: forgecommand setup setting '+row.key+' --set /full/path'));
    }else if(row.kind==='list'){
      const sources=row.key==='project_roots'||row.key==='project_git_hosts';
      buttons.append(action(row.key==='trusted_proxies'?'Add a gateway address':row.key==='api_allow_origins'?'Add an address':row.key==='project_git_hosts'?'Add a Git host':'Add a folder',()=>(row.key==='project_roots'?addProjectRoot(row):row.key==='project_git_hosts'?addProjectHost(row):addSettingFolder(row)),true));
      (Array.isArray(row.current)?row.current:[]).forEach(entry=>{
        if(sources){buttons.append(action('Remove '+(row.key==='project_git_hosts'?entry.host:entry.path),()=>removeProjectSource(row,entry),true));return;}
        const path=entry&&typeof entry==='object'?entry.path:entry;buttons.append(action('Remove '+path,()=>removeSettingFolder(row,String(path)),true));});
    }else if(row.kind==='endpoint'){
      const tiers=row.current&&typeof row.current==='object'?row.current:{};
      if(row.key==='qualification_service_units'){
        if(!Object.keys(tiers).length)item.append(el('p','quiet','No model server has a qualification service. One is chosen with the guided setup of the model server\'s telemetry on the command line.'));
        Object.keys(tiers).forEach(name=>{item.append(el('p','',name+': '+tiers[name]));buttons.append(action('Stop using the service of '+name,()=>clearSettingService(row,name,String(tiers[name])),true));});
      }
    }else{
      buttons.append(action('Change',()=>changeSetting(row),true));
      if(row.clearable&&row.written!==false)buttons.append(action('Clear',()=>clearSetting(row),true));
    }
    item.append(buttons);item.append(techBlock('admin:setting:'+row.key,[['Setting',row.key]]));mount(target,item);
  });
  renewalCard(target);
  workersCard(target);
}
/* FC-QUAL-FAST QF-6c: the unattended-renewal setting; the toggle goes through admin.qualification.set_unattended_renewal (an administrator session only). */
function renewalCard(target){
  const q=(A.overview&&A.overview.qualification)||null;
  if(!q||!q.readable)return;
  const on=q.unattended_renewal==='on';
  const item=card('Unattended renewal',on?'on':'off',{key:'setting/qualification.unattended_renewal'});
  const whenOn='On: the controller starts a renewal by itself when a qualification is within 7 days of expiry, no model needs requalifying for another reason and no work is ready or running, pausing new work for a few minutes. It tries once for the same expiring qualifications. It does not activate the result unless every role of every model passes and the renewed qualifications are the only change. It also leaves activation to a person if the settings changed after it started, the Fleet has assistant endpoints, or activating needs a confirmation at the workstation. If a model fails the checks, it stops taking work until it passes again. If a result is not activated, the earlier qualification still expires on its date.';
  item.append(el('p','',on?whenOn:'Off: when a model qualification is within 7 days of expiry, you are asked to renew it. '+whenOn));
  const buttons=buttonRow();
  buttons.append(action(on?'Turn unattended renewal off':'Turn unattended renewal on',()=>openAction({title:on?'Turn unattended renewal off':'Turn unattended renewal on',requests:()=>[{intent:'admin.qualification.set_unattended_renewal',target:'qualification',params:{value:on?'off':'on',based_on:q.version}}],done:on?'Unattended renewal is off.':'Unattended renewal is on.'}),true));
  item.append(buttons);item.append(techBlock('admin:setting:qualification.unattended_renewal',[['Setting','qualification.unattended_renewal']]));mount(target,item);
}
/* PX-11 W3 (D5 r1, D6): the two global worker settings (the project copy cache per machine, and the largest full bundle); one card, changed through admin.workers.set_cache_setting. */
function workersCard(target){
  const w=(A.overview&&A.overview.workers)||null;
  if(!w||!w.readable)return;
  const item=card('Project copies on machines',w.words['workers.project_cache_cap_bytes'].slice(0,60),{key:'setting/workers.project_cache_cap_bytes'});
  item.append(el('p','','Cache size per machine: '+w.words['workers.project_cache_cap_bytes']+'. A machine keeps project copies for later jobs up to this size; 0 turns the cache off. The most is 1 TiB. One setting for every machine. Only approved worker machines that connect with a machine certificate are offered the cache.'));
  const buttons=buttonRow();
  [['workers.project_cache_cap_bytes','Change the cache size','Cache size per machine, in bytes or with MiB, GiB, TiB (0 turns it off)',w.project_cache_cap_bytes]].forEach(entry=>{
    buttons.append(action(entry[1],()=>openAction({title:entry[1],intro:entry[2]+'. The change takes effect at the next report or bundle.',fields:[{key:'value',label:entry[2],kind:'text',value:String(entry[3])}],
      requests:v=>[{intent:'admin.workers.set_cache_setting',target:'workers',params:{key:entry[0],value:/^\d+$/.test((v.value||'').trim())?parseInt(v.value.trim(),10):(v.value||'').trim(),based_on:w.version}}],done:'The setting was changed.'}),true));
  });
  item.append(buttons);item.append(techBlock('admin:setting:workers',[['Settings','workers.project_cache_cap_bytes']]));mount(target,item);
}
/* ---- agent setup (FC-AGENT-CONFIG-UI, row 11r; FC-34.1, D-089) ---- */
/* Which agent setup (a registered, versioned, narrowing-only configuration) applies to what, and the choices the command line's `agent-config select` and `rollback` change, through the same plan and the same
   preview, confirmation and digest (intents admin.agent_setup.select and admin.agent_setup.rollback).  Registering one (POSTM2-P12-08b, intent admin.agent_setup.register, the command line's guided flags) and the on/off switch (POSTM2-P12-08c, intent admin.agent_setup.switch) are here too; the task-level and request-level choices stay at the command line. */
function agentView(){return (A.overview&&A.overview.agent_setup)||null;}
function agentRequest(intent,target,params){return [{intent:intent,target:target,params:params}];}
function agentSetupWords(entry){return entry?entry.id+' (version '+entry.version+')':'none (runs as without one)';}
function agentWho(row){return row.who+(row.task_type?' · task type '+row.task_type:'');}
function agentChoiceLabel(item){return item.id+' (version '+item.version+(item.description?' · '+item.description:'')+')';}
function agentChoose(view,level){
  const project=level==='project';
  const fields=[];
  if(project){
    fields.push({key:'target',label:'The project',kind:'select',options:view.projects.map(name=>({value:name,label:name}))});
  }else fields.push({key:'target',label:'The task type (for example implementation)',kind:'text'});
  fields.push({key:'config_id',label:'The agent setup',kind:'select',options:view.configurations.map(item=>({value:item.id,label:agentChoiceLabel(item)}))});
  fields.push({key:'reason',label:'Why (optional, recorded with the change)',kind:'text'});
  openAction({title:project?'Choose an agent setup for a project':'Choose an agent setup for a task type',intro:'The agent setup applies only to work of its kind, and only while agent setup is on. The preview shows the change; nothing is written until you confirm.',fields:fields,
    requests:v=>{if(!v.target)throw new Error('Say which '+(project?'project':'task type')+' it is for.');return agentRequest('admin.agent_setup.select',v.target,{level:level,config_id:v.config_id,reason:v.reason||undefined});},
    done:outcomes=>(outcomes[0]&&outcomes[0].result&&outcomes[0].result.words)||'The agent setup was chosen.'});
}
function agentClear(binding){
  const project=binding.level==='project';
  openAction({title:'Clear the agent setup for the '+(project?'project ':'task type ')+binding.target,intro:'Removes the choice of '+binding.config_id+' for the '+(project?'project ':'task type ')+binding.target+'. Work there then runs as it does without one, unless another choice applies. Nothing else changes.',
    fields:[{key:'reason',label:'Why (optional, recorded with the change)',kind:'text'}],
    requests:v=>agentRequest('admin.agent_setup.select',binding.target,{level:binding.level,config_id:binding.config_id,clear:true,reason:v.reason||undefined}),
    done:outcomes=>(outcomes[0]&&outcomes[0].result&&outcomes[0].result.words)||'The choice was cleared.'});
}
function agentFallback(project,on){
  openAction({title:(on?'Run the baseline when the agent setup cannot be used: turn on for ':'Stop work when the agent setup cannot be used: turn off for ')+project,
    intro:on?'When the agent setup chosen for '+project+' cannot be honored (for example the worker does not support it), the work runs as it does without one instead of stopping.':'When the agent setup chosen for '+project+' cannot be honored, the work stops and says why. This is the safe default.',
    fields:[{key:'reason',label:'Why (optional, recorded with the change)',kind:'text'}],
    requests:v=>agentRequest('admin.agent_setup.select',project,{level:'project',fallback:on?'on':'off',reason:v.reason||undefined}),
    done:outcomes=>(outcomes[0]&&outcomes[0].result&&outcomes[0].result.words)||'The choice was changed.'});
}
function agentRollback(item){
  const older=(item.versions||[]).filter(version=>version!==item.version);
  openAction({title:'Roll back '+item.id,intro:'Writes the content of an earlier stored version of '+item.id+' again as a NEW version; the history is never rewritten. It is version '+item.version+' now.',
    fields:[{key:'to_version',label:'The version to write again',kind:'select',options:older.map(version=>({value:String(version),label:'Version '+version})),value:String(older[0])},{key:'reason',label:'Why (optional, recorded with the change)',kind:'text'}],
    requests:v=>agentRequest('admin.agent_setup.rollback',item.id,{to_version:parseInt(v.to_version,10),reason:v.reason||undefined}),
    done:outcomes=>(outcomes[0]&&outcomes[0].result&&outcomes[0].result.words)||'The agent setup was rolled back.'});
}
/* POSTM2-P12-08b: register an agent setup (a new id, or the next version of a registered one).  The controller's own preview shows what would be stored; the instructions' text is never echoed back. */
const AGENT_INSTRUCTIONS_LIMIT=4000, INTENT_BODY_LIMIT=16*1024;
const AGENT_TOO_LONG='These instructions are too long to send from the page. Shorten them, or register from a file at the controller\'s command line: forgecommand agent-config register --id ID --adapter ADAPTER --instructions-file FILE (ADAPTER is worker, or planner-reviewer for the planner and the reviewer).';
function agentList(text){return String(text||'').split(',').map(word=>word.trim()).filter(word=>word!=='');}
function agentWholeNumber(text,name){
  if(text===''||text===null||text===undefined)return undefined;
  if(typeof text==='number')return text;
  if(!/^[0-9]+$/.test(text))throw new Error('The '+name+' is a whole number.');
  return parseInt(text,10);
}
/* the page measures what it would send, in UTF-8 bytes, before any request: the preview's body (POST, the params as they are) and the confirm's, which carries the envelope's fields too */
function agentFits(intent,target,params){
  const bytes=text=>new TextEncoder().encode(text).length;
  const body=bytes(JSON.stringify({intent_type:intent,target:target,params:params}));
  return body<=INTENT_BODY_LIMIT-1024;      /* (the controller takes 16 KiB; 1 KiB is left for the confirm's envelope and the plan digest) */
}
function agentRegister(view,item){
  const fresh=!item;
  const worker=value=>({value:value,label:value==='worker'?'workers':'the planner and the reviewer'});
  const fields=[];
  if(fresh){
    fields.push({key:'config_id',label:'The id of the new agent setup (lower-case letters, digits and hyphens)',kind:'text'});
    fields.push({key:'adapter',label:'It is for',kind:'select',options:[worker('planner-reviewer'),worker('worker')]});
  }else fields.push({key:'adapter',label:'It is for (it cannot change)',kind:'select',options:[worker(item.adapter_kind||'worker')]});
  fields.push({key:'description',label:'Description (one line, at most 200 characters)',kind:'text'});
  fields.push({key:'instructions',label:'Instructions (extra words for the agent; at most 4,000 characters)',kind:'textarea',limit:AGENT_INSTRUCTIONS_LIMIT});
  fields.push({key:'skills',label:'Skills it may use (workers only; names, separated by commas)',kind:'text'});
  fields.push({key:'roles',label:'Roles it serves (separated by commas)',kind:'text'});
  fields.push({key:'projects',label:'Limit it to these projects (repository ids, separated by commas; empty means every project)',kind:'text'});
  fields.push({key:'model',label:'The one model connection to use (a name)',kind:'text'});
  const only={key:'adapter',value:'worker'};
  fields.push({key:'runtime_limit',label:'Runtime limit in seconds (workers only; 1 to 86,400)',kind:'number',min:1,max:86400,showWhen:only});
  fields.push({key:'turn_limit',label:'Turn limit (workers only; 1 to 1,000)',kind:'number',min:1,max:1000,showWhen:only});
  fields.push({key:'context_limit',label:'Context limit (workers only; 1,024 to 4,000,000)',kind:'number',min:1024,max:4000000,showWhen:only});
  fields.push({key:'offline',label:'Where it may be used',kind:'checkboxes',options:[{value:'offline_required',label:'Offline required: only where there is no network'}]});
  if(!fresh)fields.push({key:'remove',label:'Remove from the new version',kind:'checkboxes',options:['instructions','skills','model','limits','roles','projects'].map(name=>({value:name,label:name}))});
  fields.push({key:'reason',label:'Why (optional, recorded with the change)',kind:'text'});
  const title=fresh?'Register an agent setup':'Register a new version of '+item.id;
  const intro=fresh?'Registers a new agent setup. It is not used until it is chosen for a project or task type and agent setup is on. The preview shows what would be stored; nothing is written until you confirm.'
    :'Registers version '+(item.version+1)+' of '+item.id+'. Fields left empty keep what version '+item.version+' has. The instructions are not shown here: read them with forgecommand agent-config show '+item.id+'. It is not used until it is chosen and agent setup is on.';
  openAction({title:title,intro:intro,fields:fields,
    requests:v=>{
      const id=fresh?v.config_id:item.id;
      if(!id)throw new Error('Give the new agent setup an id.');
      const params={};
      if(fresh)params.adapter=v.adapter;
      if(v.description)params.description=v.description;
      if(v.instructions)params.instructions=v.instructions;
      [['skills',v.skills],['roles',v.roles],['projects',v.projects]].forEach(pair=>{const list=agentList(pair[1]);if(list.length)params[pair[0]]=list;});
      if(v.model)params.model=v.model;
      [['runtime_limit','runtime limit'],['turn_limit','turn limit'],['context_limit','context limit']].forEach(pair=>{const number=agentWholeNumber(v[pair[0]],pair[1]);if(number!==undefined)params[pair[0]]=number;});
      if((v.offline||[]).includes('offline_required'))params.offline_required=true;
      if((v.remove||[]).length)params.remove=v.remove;
      if(v.reason)params.reason=v.reason;
      if(!agentFits('admin.agent_setup.register',id,params))throw new Error(AGENT_TOO_LONG);
      return agentRequest('admin.agent_setup.register',id,params);
    },
    done:outcomes=>(outcomes[0]&&outcomes[0].result&&outcomes[0].result.words)||'The agent setup was registered.'});
}
function agentEffectTable(view){
  const rows=view.in_effect||[];
  if(!rows.length){return el('p','quiet','There is no registered project to show.');}
  const wrap=el('div','table-wrap');const table=el('table');table.setAttribute('aria-label','What agent setup applies');
  const head=el('tr');['Project','Who','Agent setup','Why'].forEach(word=>{const th=el('th','',word);th.setAttribute('scope','col');head.append(th);});
  const thead=el('thead');thead.append(head);table.append(thead);const body=el('tbody');
  rows.forEach(row=>{
    const tr=el('tr');
    const project=cell('th','Project','row');project.textContent=row.project;tr.append(project);
    const who=cell('td','Who');who.textContent=agentWho(row);tr.append(who);
    const setup=cell('td','Agent setup');setup.textContent=(row.configuration?agentSetupWords(row.configuration):agentSetupWords(null))+(row.configuration&&!view.enabled?' (not used while agent setup is off)':'');tr.append(setup);
    const why=cell('td','Why');why.textContent=row.reason||'';tr.append(why);
    body.append(tr);
  });
  table.append(body);wrap.append(table);return wrap;
}
function renderAgentSetup(){
  begin('agent-setup');const target=$('agent-setup');if(!target)return;target.replaceChildren();
  const view=agentView();
  if(!view){say('agent-setup','not available','amber');target.append(el('p','empty','Agent setup is not available.'));return;}
  if(!view.readable){say('agent-setup','could not be read','amber');target.append(el('p','warning',view.problem||'Agent setup could not be read, so none can be changed from here. Try Refresh.'));return;}
  const configs=view.configurations||[];
  say('agent-setup',(view.enabled?'on':'off')+' · '+plural(configs.length,'agent setup','agent setups')+' registered',view.enabled?'':'amber');
  mount(target,aboutCard('About agent setup','An agent setup is a registered, versioned way to give the planner, the reviewer or a worker extra instructions or one model. For a worker it can also allow fewer skills or set lower limits. It can only narrow what an agent may do, never widen it. You choose one for a project or a task type; each change is shown first and nothing is written until you confirm.',null,{key:'agent-setup/about'}));
  const state=card('Switch',view.enabled?'on':'off',{key:'agent-setup/state',level:view.enabled?'':'amber'});
  state.append(el('p','',view.enabled?'Chosen agent setups are used for planning, review and work.':'Agent setup is off, so no agent setup is used now and work runs as it does without one. Registering and choosing still work; nothing applies until it is switched on.'));
  const switchRow=buttonRow();const switchTo=view.enabled?'off':'on';const switchTitle='Switch agent setup '+switchTo;
  switchRow.append(action(switchTitle,()=>openAction({title:switchTitle,intro:view.enabled?'Switches agent setup off: no agent setup is used any more. Registered setups and choices are kept. The preview shows the change; nothing is written until you confirm.':'Switches agent setup on: chosen agent setups start to apply. The preview shows which; nothing is written until you confirm.',
    fields:[{key:'reason',label:'Why (optional, recorded with the change)',kind:'text'}],
    requests:v=>agentRequest('admin.agent_setup.switch','agents.configurations_enabled',v.reason?{state:switchTo,reason:v.reason}:{state:switchTo}),
    done:outcomes=>(outcomes[0]&&outcomes[0].result&&outcomes[0].result.words)||('Agent setup is '+switchTo+'.')}),true));
  state.append(switchRow);
  mount(target,state);
  const effect=card('What applies now',plural((view.in_effect||[]).length,'line','lines'),{key:'agent-setup/applies'});
  effect.append(agentEffectTable(view));mount(target,effect);
  const choices=card('Choose an agent setup',plural(((view.choices||{}).bindings||[]).length,'choice','choices'),{key:'agent-setup/choices'});
  const bindings=(view.choices||{}).bindings||[];
  if(!bindings.length)choices.append(el('p','quiet','Nothing is chosen for any project or task type, so work runs as it does without an agent setup.'));
  bindings.forEach(binding=>{const row=el('div','buttons');row.append(el('p','',(binding.level==='project'?'Project ':'Task type ')+binding.target+': '+binding.config_id));row.append(action('Clear',()=>agentClear(binding),true));choices.append(row);});
  const buttons=buttonRow();
  if(!configs.length)choices.append(el('p','quiet','There is no agent setup to choose yet; register one first (see below).'));
  else{if((view.projects||[]).length)buttons.append(action('Choose for a project',()=>agentChoose(view,'project'),true));buttons.append(action('Choose for a task type',()=>agentChoose(view,'task_type'),true));choices.append(buttons);}
  const fallback=(view.choices||{}).fallback_to_baseline||[];
  if((view.projects||[]).length){
    choices.append(el('p','quiet','When an agent setup cannot be used for a project (for example the worker does not support it), the work stops and says why. A project can run the baseline instead.'));
    (view.projects||[]).forEach(project=>{const on=fallback.indexOf(project)>=0;const row=el('div','buttons');row.append(el('p','',project+': '+(on?'runs the baseline instead of stopping':'stops')));row.append(action(on?'Stop instead':'Run the baseline instead',()=>agentFallback(project,!on),true));choices.append(row);});
  }
  if(view.choices&&view.choices.other_levels)choices.append(el('p','quiet',plural(view.choices.other_levels,'choice','choices')+' for one task or one request '+(view.choices.other_levels===1?'is':'are')+' set at the command line and not shown here.'));
  choices.append(el('p','quiet',view.command_only||''));
  mount(target,choices);
  const rolls=card('Registered agent setups',plural(configs.length,'agent setup','agent setups'),{key:'agent-setup/registered'});
  if(!configs.length)rolls.append(el('p','quiet','No agent setup is registered yet. Register one with the button below.'));
  const registerRow=buttonRow();registerRow.append(action('Register an agent setup',()=>agentRegister(view,null),true));rolls.append(registerRow);
  configs.forEach(item=>{
    const box=el('div','');box.append(el('p','',item.id+' (version '+item.version+') · for '+(item['for']||'work')+(item.roles&&item.roles.length?' ('+item.roles.join(', ')+')':'')));
    if(item.description)box.append(el('p','quiet',item.description));
    box.append(el('p','quiet','Sets: '+((item.fields||[]).join(', ')||'nothing')+' · stored versions: '+((item.versions||[]).join(', ')||'none found')));
    const older=(item.versions||[]).filter(version=>version!==item.version);
    const row=buttonRow();row.append(action('Register a new version of '+item.id,()=>agentRegister(view,item),true));
    if(older.length)row.append(action('Roll back '+item.id,()=>agentRollback(item),true));else box.append(el('p','quiet','There is no earlier stored version to roll back to.'));
    box.append(row);
    rolls.append(box);
  });
  mount(target,rolls);
}
/* ---- end of agent setup ---- */
/* ---- skills and tool connections (FC-20.6, D-058) ---- */
/* The registry the command line already manages (forgecommand skill, forgecommand mcp), shown with each skill's latest checks and each connection's latest probe health, and changed with the very
   same intents through the same preview, confirmation and precondition digest. The controller judges every one (an administrator with a live session, and never the emergency administrator).
   Adding a skill (a folder of files) and setting the program a tool server runs stay at the workstation. No address, key or program reaches this page: a connection shows its host only. */
function capsView(){return (A.overview&&A.overview.capabilities)||null;}
const CAP_STATUS_WORDS={registered:'registered, not enabled',validated:'validated',enabled:'enabled',disabled:'disabled'};
const CAP_CHECK_SHORT={not_checked:'not checked yet',passed:'checks passed',failed:'checks failed',stale:'checks out of date',unreadable:'checks not readable'};
const TARGET_KINDS=[{value:'deployment',label:'The whole deployment'},{value:'project',label:'A project (its id)'},{value:'role',label:'A role (for example reviewer)'},
  {value:'account',label:'An account (an id like ac-0123456789abcdef)'},{value:'agent',label:'A model connection (its id)'}];
const EXAMPLE_TOOLS_ADDRESS='https'+'://tools.example.test/mcp';
function capAction(caps,intent,item,params,title,done,intro){
  openAction({title:title,intro:intro||'',requests:()=>[{intent:intent,target:item.id,params:Object.assign({based_on:caps.version},params||{})}],done:done});
}
function capAssign(caps,item,skill){
  const noun=skill?'skill':'tool connection';
  openAction({title:'Assign the '+noun+' '+item.name,intro:'An assignment is only a record. A step is given an enabled '+noun+' when an allow applies to it and no deny does; a deny always wins. Nothing is loaded or started by assigning.'+(skill?skillsStopWords():''),
    fields:[{key:'kind',label:'Who it is for',kind:'select',value:item.scope.startsWith('project:')?'project':'deployment',options:TARGET_KINDS},
      {key:'value',label:'Which one: the project, role, account or connection id (leave empty for the whole deployment, or for the item\'s own project)',kind:'text'},
      {key:'effect',label:'Allow or deny',kind:'select',value:'allow',options:[{value:'allow',label:'Allow it'},{value:'deny',label:'Deny it (a deny wins over any allow)'}]}],
    requests:v=>{
      const own=v.kind==='project'&&!v.value&&item.scope.startsWith('project:')?item.scope.slice('project:'.length):'';      /* a project's own skill, for its own project: nothing to type */
      if(v.kind!=='deployment'&&!v.value&&!own)throw new Error('Say which '+v.kind+' it is for.');
      const to=v.kind==='deployment'?'deployment':v.kind+':'+(v.value||own);
      return [{intent:skill?'skills.assign':'mcp.assign',target:item.id,params:{based_on:caps.version,to:to,effect:v.effect}}];},
    done:'The assignment is recorded. Nothing was loaded or started.'});
}
function capUnassign(caps,item,entry,skill){
  openAction({title:'Take the assignment away',intro:entry.words+'.',requests:()=>[{intent:skill?'skills.unassign':'mcp.unassign',target:item.id,params:{based_on:caps.version,to:entry.target}}],done:'The assignment was taken away.'});
}
function capLines(target,holder,entries,caps,skill,emergency){
  if(!entries.length){target.append(el('p','quiet','Not assigned to anyone yet, so no step is given it.'));return;}
  entries.forEach(entry=>{
    const row=el('div','buttons');row.append(el('p','',entry.words));
    if(!emergency&&caps.readable)row.append(action('Unassign',()=>capUnassign(caps,holder,entry,skill),true));
    target.append(row);
  });
}
function skillCard(caps,target,skill,emergency){
  const check=skill.check||{state:'unreadable',words:'not available',verdicts:[]};
  const item=card(skill.name||skill.id,(CAP_STATUS_WORDS[skill.status]||skill.status)+' · '+(CAP_CHECK_SHORT[check.state]||check.state),{key:'skill/'+skill.id,level:check.state==='failed'||check.state==='unreadable'?'amber':''});
  item.append(el('p','','Skill · '+(CAP_STATUS_WORDS[skill.status]||skill.status)+' · for '+skill.scope_words+(skill.version?' · version '+skill.version:'')));
  const declares=[(skill.adapter_kinds||[]).length?'for the agent tools: '+skill.adapter_kinds.join(', '):'',(skill.declared_tools||[]).length?'says it uses tools: '+skill.declared_tools.join(', '):'',(skill.declared_executables||[]).length?'says it uses programs: '+skill.declared_executables.join(', '):''].filter(Boolean);
  if(declares.length)item.append(el('p','quiet',declares.join(' · ')+' (declarations only: they grant nothing)'));
  item.append(el('p',check.state==='failed'?'warning':'quiet','Checks: '+check.words));
  (check.verdicts||[]).forEach(verdict=>{
    item.append(el('p',verdict.verdict==='FAIL'?'warning':'quiet','For the agent tool '+verdict.adapter_kind+': '+(verdict.verdict==='FAIL'?'failed':'passed')+(verdict.stale?' (by an older version of the checks)':'')+' · checked '+when(verdict.checked_at)+(verdict.warning_count?' · '+plural(verdict.warning_count,'warning','warnings'):'')));
    (verdict.failures||[]).forEach(message=>item.append(el('p','warning','Problem: '+message)));
    if(verdict.failure_count>(verdict.failures||[]).length)item.append(el('p','quiet','And '+(verdict.failure_count-verdict.failures.length)+' more.'));
  });
  capLines(item,skill,skill.assignments||[],caps,true,emergency);
  const row=buttonRow();
  if(!emergency&&caps.readable){
    const on=skill.status==='enabled'||skill.status==='validated';
    row.append(action(on?'Disable':'Enable',()=>capAction(caps,'skills.change',skill,{status:on?'disabled':'enabled'},(on?'Disable the skill ':'Enable the skill ')+skill.name,on?'The skill is disabled.':'The skill is enabled. It is given only to steps it is assigned to, and only if it passes its checks.',
      on?'Disabling records the decision not to use it. Nothing assigned to it changes.':'Enabling records the decision to use it. It is placed in a step only when it is assigned to that step and passes its checks for the agent tool that runs it.'+skillsStopWords())));
    row.append(action('Check',()=>capAction(caps,'skills.validate',skill,{},'Check the skill '+skill.name,'The skill was checked. Its verdicts are shown on this card.','The check reads the stored package and the declarations, never runs the skill, and changes no setting or status. The verdicts are kept.'),true));
    row.append(action('Assign',()=>capAssign(caps,skill,true),true));
    row.append(action('Remove',()=>capAction(caps,'skills.remove',skill,{},'Remove the skill '+skill.name,'The skill was removed from the registry.','A skill that is still assigned cannot be removed: unassign it first. The stored package files stay in the store.'),true));
  }
  item.append(row);item.append(techBlock('admin:skill:'+skill.id,[['Skill id',skill.id],['Package',skill.package]]));mount(target,item);
}
function callsWords(calls,scope){
  if(calls===null||calls===undefined)return 'The record of calls could not be read, so it is not known whether any call was made.';
  const names=Object.keys(calls).sort();
  if(!names.length)return 'No calls yet.';
  return 'Calls '+scope+': '+names.map(name=>String(calls[name])+' '+String(name).replace(/_/g,' ')).join(', ')+'.';
}
function loadedWords(loaded,tools){
  if(loaded===true)return 'Loaded through the controller\'s tool gateway: only '+(tools&&tools.length?tools.join(', '):'the accepted read-only tools')+' can be called, and every call is checked again.';
  return 'Not loaded: it lists no tool that can be called (a tool must be accepted, and marked read-only by an administrator), so nothing started or reached it for a step.';
}
function connectionCard(caps,target,connection,emergency){
  const health=connection.health||{state:'unreadable',words:'not available'};
  const bad=health.state==='failed'||health.state==='changed'||health.state==='unreadable';
  const item=card(connection.name||connection.id,(CAP_STATUS_WORDS[connection.status]||connection.status)+' · '+(health.state==='ok'?'reachable':health.state==='not_checked'?'not checked':health.state==='failed'?'not reachable':health.state==='changed'?'tool list changed':health.state),{key:'mcp/'+connection.id,level:bad?'amber':''});
  const external=connection.kind==='external-http',checkable=external||connection.kind==='managed-stdio';
  item.append(el('p','','Tool connection · '+(CAP_STATUS_WORDS[connection.status]||connection.status)+' · '+connection.kind_words+(external&&connection.host?' at '+connection.host:'')+' · for '+connection.scope_words));
  item.append(el('p','quiet',loadedWords(connection.loaded,connection.callable_tools)));
  item.append(el('p','quiet',callsWords(connection.calls,'across all attempts')));
  item.append(el('p','quiet',connection.has_key?'It names a stored key (the key is never shown here).':'It names no stored key.'));
  item.append(el('p',bad?'warning':'quiet','Health: '+health.words+(health.checked_at?' · checked '+when(health.checked_at):'')));
  if(checkable&&health.declared_count)item.append(el('p','quiet',plural(health.declared_count,'tool is','tools are')+' declared (names only; they grant nothing).'));
  const accepted=connection.declared_tools||[],marked=connection.read_only_tools||[];
  const whole=accepted.length>0&&accepted.length===connection.declared_count;
  if(accepted.length){
    item.append(el('p','quiet',whole?'Accepted tools, and whether an administrator marked each as only reading (a statement the controller cannot check; only marked tools can be called through the tool gateway):':'Some of the accepted tools (a mark is a statement the controller cannot check; only marked tools can be called through the tool gateway):'));
    accepted.forEach(name=>item.append(el('p','quiet','  '+name+(whole?' · '+(marked.indexOf(name)!==-1?'marked read-only':'not marked'):''))));
    if(emergency||!caps.readable)item.append(el('p','quiet','Only an administrator can mark a tool as read-only.'));
    else if(!whole)item.append(el('p','quiet',plural(connection.declared_count,'accepted tool','accepted tools')+', '+(connection.marked_count||0)+' marked. This card lists the first '+accepted.length+'; the full list opens with the button below.'));
  }
  capLines(item,connection,connection.assignments||[],caps,false,emergency);
  const row=buttonRow();
  if(!emergency&&caps.readable){
    const on=connection.status==='enabled'||connection.status==='validated';
    row.append(action(on?'Disable':'Enable',()=>capAction(caps,'mcp.change',connection,{status:on?'disabled':'enabled'},(on?'Disable the connection ':'Enable the connection ')+connection.name,on?'The connection is disabled.':'The connection is enabled. Nothing was started or contacted.',
      on?'Disabling records the decision not to use it.':'Enabling records the decision to use it. It starts and contacts nothing, and no step is given it as a working tool yet.')));
    if(checkable){
      row.append(action('Probe',()=>capAction(caps,'mcp.probe',connection,{},'Probe the connection '+connection.name,'The probe finished. Its result is shown on this card.',(external?'The controller asks the server which tools it lists (it never calls a tool) and keeps the answer as the connection\'s health. A cloud address needs the cloud policy to allow it.':'The controller starts the program in a sandbox with no network, none of its own files and no key, asks which tools it lists (it never calls a tool), stops it again and keeps the answer as the connection\'s health.')),true));
      if((health.state==='ok'&&!health.declared_count)||health.state==='changed')row.append(action('Accept the tools',()=>capAction(caps,'mcp.change',connection,{accept_tools:true},'Accept the tools of '+connection.name,'The tools the last probe found are now declared.','This declares the names the latest successful probe found, so a later change in the server\'s list is reported. A declaration grants nothing.'),true));
    }
    if(checkable&&connection.declared_count>0)row.append(action('Mark read-only tools',()=>markReadOnly(caps,connection),true));
    row.append(action('Assign',()=>capAssign(caps,connection,false),true));
    row.append(action('Remove',()=>capAction(caps,'mcp.remove',connection,{},'Remove the connection '+connection.name,'The connection was removed from the registry.','A connection that is still assigned cannot be removed: unassign it first.'),true));
  }
  item.append(row);item.append(techBlock('admin:connection:'+connection.id,[['Connection id',connection.id]]));mount(target,item);
}
/* PX-8a2: the mark sheet for any connection with accepted tools (up to 500): the full list and marks come from the controller's own read, and the change is bound to the version that read answered with. */
async function markReadOnly(caps,connection){
  let result;
  try{result=await api('/api/v1/admin/connections/'+encodeURIComponent(connection.id)+'/tools');}
  catch(error){result={status:0,body:{}};}
  const body=result.body||{};
  if(result.status!==200||!Array.isArray(body.declared)||body.version===undefined||body.version===null){
    said(messageOf(result,'The accepted tools of '+connection.name+' could not be read ('+(result.status?'the controller answered '+result.status:'no answer')+'). Nothing was changed. Check that your admin session is still open, then try again.'));return;
  }
  const marks=new Set(body.read_only||[]);
  openAction({title:'Mark the read-only tools of '+connection.name,
    intro:'Check the box for each accepted tool that only reads and changes nothing outside. This is your statement: the controller cannot check it. After this, agents whose step is assigned this connection can call these tools through the controller\'s gateway. Changing the connection\'s address or command clears every mark.',
    fields:[{key:'tools',label:'Accepted tools ('+plural(body.declared.length,'tool','tools')+')',kind:'checkboxes',filter:true,options:body.declared.map(name=>({value:name,label:name,checked:marks.has(name)}))}],
    requests:v=>[{intent:'mcp.change',target:connection.id,params:{based_on:body.version,read_only_tools:v.tools||[]}}],
    done:'The marks are saved. Nothing was started or called.'});
}
function addConnection(){
  const caps=capsView();if(!caps||!caps.readable)return;
  const projects=((A.overview&&A.overview.sharing&&A.overview.sharing.projects)||[]).map(project=>({value:'project:'+project.project,label:'Only the project '+project.project}));
  openAction({title:'Add a tool connection',intro:'A tool connection is a tool server reached at a web address. Adding it only records it, as registered and not enabled: nothing is contacted until you ask for a probe, and no step is given it. The address must not carry a user name, a password or a credential; to send a stored key, choose one below.',
    fields:[{key:'id',label:'A short name for it (lowercase letters, digits and hyphens, for example tools-one)',kind:'text'},{key:'name',label:'What people call it',kind:'text'},
      {key:'url',label:'Its web address (for example '+EXAMPLE_TOOLS_ADDRESS+')',kind:'text'},
      {key:'scope',label:'Who may use it',kind:'select',value:'deployment',options:[{value:'deployment',label:'The whole deployment'}].concat(projects)},
      {key:'auth_key',label:'The stored key it uses (optional)',kind:'select',value:'',options:[{value:'',label:'No stored key'}].concat(keyOptions())}],
    requests:v=>{
      if(!v.id||!v.name||!v.url)throw new Error('Give it a short name, a name people use and its web address.');
      const params={based_on:caps.version,name:v.name,kind:'external-http',url:v.url,scope:v.scope};
      if(v.auth_key)params.auth_key=v.auth_key;
      return [{intent:'mcp.add',target:v.id,params:params}];},
    done:'The connection is added as registered, not enabled. Nothing was contacted.'});
}
function renderCapabilities(){
  begin('capabilities');const target=$('capabilities');target.replaceChildren();
  const caps=capsView();const emergency=A.mode==='emergency';
  $('capabilities-add-connection').hidden=!caps||!caps.readable||emergency;
  if(!caps){say('capabilities','not available','amber');target.append(el('p','empty','The skills and tool connections are not available.'));return;}
  const skills=caps.skills||[],connections=caps.connections||[],assignments=caps.assignments||[];
  const trouble=skills.filter(skill=>skill.check&&(skill.check.state==='failed'||skill.check.state==='unreadable')).length+connections.filter(connection=>connection.health&&['failed','changed','unreadable'].indexOf(connection.health.state)!==-1).length;
  if(caps.readable)say('capabilities',plural(skills.length,'skill','skills')+' · '+plural(connections.length,'connection','connections')+' · '+plural(assignments.length,'assignment','assignments')+(trouble?' · '+trouble+' need attention':''),trouble?'amber':'');
  else say('capabilities','settings could not be read','amber');
  if(!caps.readable)target.append(el('p','','The stored settings could not be read.'));
  if(!caps.readable)target.append(el('p','warning',caps.problem||'The stored settings could not be read, so nothing here can be shown or changed until they can be.'));
  const intro=aboutCard('About Skills and Tools','A skill is a folder of instructions that a step may be given to read. A tool connection names a tool server. Registering, enabling and assigning only record a decision. An enabled skill that is assigned to a step is placed in its working copy as read-only reference files, and only if it passes its checks for the agent tool that runs the step. A tool connection is loaded for a step only when it lists a tool that can be called (accepted, and marked read-only by an administrator); until then it is recorded as assigned, and nothing starts or reaches it. A probe is the other time a program is started or an address reached. A deny always wins over an allow.');
  if(emergency)intro.append(el('p','quiet','The emergency administrator cannot change skills or tool connections. Change them from an administrator\'s device, or at the workstation (forgecommand skill, forgecommand mcp).'));
  if(!emergency&&caps.readable){const pageLink=el('p','quiet','Operators and administrators add and enable skills, approve scripts and set up tool connections on ');const link=el('a','','the Skills and Tools page');link.href='/skills';pageLink.append(link,'.');intro.append(pageLink);}
  mount(target,intro);
  const station=caps.workstation||{};
  const where=card('Adding a skill, and setting a program','what needs the workstation',{key:'workstation'});
  where.append(el('p','',station.skill_words||'A skill folder is added at the workstation command line.'));
  where.append(el('p','quiet','For example: '+(station.skill_command||'forgecommand skill add FOLDER --id NAME --name NAME --plan')));
  where.append(el('p','',station.program_words||'The program a tool server runs is set only at the workstation command line.'));
  where.append(el('p','quiet','For example: '+(station.program_command||'forgecommand mcp add --id NAME --name NAME --kind managed-stdio --plan -- PROGRAM')));
  mount(target,where);
  if(!caps.readable)return;
  if(!skills.length)target.append(el('p','empty','There are no skills yet.'));
  skills.forEach(skill=>skillCard(caps,target,skill,emergency));
  if(!connections.length)target.append(el('p','empty','There are no tool connections yet.'));
  connections.forEach(connection=>connectionCard(caps,target,connection,emergency));
  const all=card('All assignments',plural(assignments.length,'assignment','assignments'),{key:'assignments'});
  if(!assignments.length)all.append(el('p','empty','Nothing is assigned yet, so no step is given a skill or a tool connection.'));
  assignments.forEach(entry=>{const named=(entry.kind==='skill'?skills:connections).find(found=>found.id===entry.id);all.append(el('p','',(entry.kind==='skill'?'Skill ':'Tool connection ')+((named&&named.name)||entry.id)+': '+entry.words));});
  mount(target,all);
  const approvals=caps.command_approvals||[];
  if(approvals.length){
    const scripts=card('Approved skill scripts',plural(approvals.length,'approval','approvals'),{key:'approvals'});
    scripts.append(el('p','quiet','An approval lets an agent run one exact script of one exact package inside the networkless command sandbox, only while its status is active and its skill is allowed for the step. It is made and revoked on the Skills and Tools page (after you confirm that it is you) or at the workstation command line (forgecommand skill approve-command, forgecommand skill revoke-command); this list only shows them.'));
    approvals.forEach(entry=>{scripts.append(el('p','',entry.skill+': '+entry.asset+', '+entry.status+' · arguments an agent may give it: '+(entry.arguments||[]).join(' | ')));scripts.append(techBlock('admin:approval:'+entry.id,[['Approval id',entry.id]]));});
    mount(target,scripts);
  }
}
/* ---- security assessments (PX-1c) ---- */
/* The security-assessment connections the command line manages (forgecommand assessments add, change, remove), changed with the very same intents through the same preview, confirmation and
   precondition digest. The controller judges every one (an administrator with a live session, and never the emergency administrator). The key is chosen by name from the stored keys: no key value
   is ever typed or shown here. */
const ASSESS_STATUS_WORDS={registered:'registered, not enabled',enabled:'enabled',disabled:'disabled'};
const EXAMPLE_ASSESS_ADDRESS='https'+'://assess.example.test/api';
function lines(text){return String(text||'').split(/\r?\n/).map(line=>line.trim()).filter(line=>line);}
function assessScopeLines(scope){return Array.isArray(scope)?scope.map(item=>String(item).replace(/^project:/,'')):[];}
function assessScopeWords(scope){return Array.isArray(scope)&&scope.length?'only the project'+(scope.length===1?' ':'s ')+assessScopeLines(scope).join(', '):'the whole deployment';}
function assessProfiles(text){
  const raw=String(text||'').trim();
  if(!raw)throw new Error('List at least one profile, for example [{"name":"quick","config":{}}].');
  let value;try{value=JSON.parse(raw);}catch(error){throw new Error('The profiles are not written as a list. Use JSON such as [{"name":"quick","config":{}}] and check the brackets, quotes and commas.');}
  if(!Array.isArray(value)||!value.length||value.some(item=>!item||typeof item!=='object'||Array.isArray(item)||typeof item.name!=='string'))throw new Error('The profiles must be a list in which each entry has a "name" and a "config", for example [{"name":"quick","config":{}}].');
  return value;
}
function assessScopeParam(text){const items=lines(text);return items.length?items.map(item=>'project:'+item.replace(/^project:/,'')):'deployment';}
function assessFields(item){
  const options=keyOptions();
  if(item&&item.auth_key&&!options.some(option=>option.value===item.auth_key))options.unshift({value:item.auth_key,label:item.auth_key});
  return [].concat(item?[]:[{key:'id',label:'A short id (lowercase letters, digits and hyphens, for example assess-one)',kind:'text'}],
    [{key:'name',label:'What people call it',kind:'text',value:item?item.name:''},
     {key:'url',label:'Its web address, ending in /api (for example '+EXAMPLE_ASSESS_ADDRESS+')',kind:'text',value:item?item.url:''},
     {key:'auth_key',label:'The stored key it uses (chosen by name; no key value is typed here)',kind:'select',value:item?item.auth_key:'',options:[{value:'',label:'Choose a stored key'}].concat(options)},
     {key:'targets',label:'What it may assess: the service\'s own target ids, one per line',kind:'textarea',rows:4,value:item?item.targets.join('\n'):''},
     {key:'profiles',label:'Profiles: a JSON list of {"name","config"}',kind:'textarea',rows:6,value:item?JSON.stringify(item.profiles,null,1):''},
     {key:'scope',label:'Projects it is limited to, one repository id per line (empty: the whole deployment)',kind:'textarea',rows:3,value:item?assessScopeLines(item.scope).join('\n'):''}]);
}
function addAssessment(){
  const caps=capsView();if(!caps||!caps.readable)return;
  openAction({title:'Add an assessment connection',intro:'A connection names a security-assessment service. Adding it only records it, as registered and not enabled: nothing is contacted and no scan is started.',
    fields:assessFields(null),
    requests:v=>{
      if(!v.id||!v.name||!v.url)throw new Error('Give it a short id, a name people use and its web address.');
      if(!v.auth_key)throw new Error('Choose the stored key it uses. Add the key first under Stored API keys if there is none.');
      const targets=lines(v.targets);if(!targets.length)throw new Error('List at least one target, one per line.');
      const profiles=assessProfiles(v.profiles);
      return [{intent:'assessments.add',target:v.id,params:{based_on:caps.version,name:v.name,url:v.url,auth_key:v.auth_key,targets:targets,profiles:profiles,scope:assessScopeParam(v.scope)}}];},
    done:'The connection is added as registered, not enabled. Nothing was contacted.'});
}
function changeAssessment(item){
  const caps=capsView();if(!caps||!caps.readable)return;
  openAction({title:'Change the assessment connection '+item.name,intro:'Only what you change is sent. Changing the address or the key does not enable anything.',fields:assessFields(item),
    requests:v=>{
      const params={based_on:caps.version};const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
      if(v.name!==item.name)params.name=v.name;
      if(v.url!==item.url)params.url=v.url;
      if(v.auth_key!==item.auth_key)params.auth_key=v.auth_key;
      const targets=lines(v.targets);if(!same(targets,item.targets))params.targets=targets;
      const profiles=assessProfiles(v.profiles);if(!same(profiles,item.profiles))params.profiles=profiles;
      const scope=assessScopeParam(v.scope);if(!same(scope,item.scope))params.scope=scope;
      if(Object.keys(params).length===1)throw new Error('Nothing was changed. Edit a field first.');
      return [{intent:'assessments.change',target:item.id,params:params}];},
    done:'The change was recorded. Nothing was contacted.'});
}
function assessmentCard(caps,target,item,emergency){
  const words=ASSESS_STATUS_WORDS[item.status]||item.status;
  const box=card(item.name||item.id,words,{key:'assessment/'+item.id});
  box.append(el('p','','Security assessment connection · '+words+' · '+item.id));
  box.append(el('p','quiet','Address: '+item.url));
  box.append(el('p','quiet','Stored key: '+item.auth_key+' (the key is never shown here).'));
  box.append(el('p','quiet','Targets: '+(item.targets.join(', ')||'none')));
  box.append(el('p','quiet','Profiles: '+(item.profiles.map(profile=>profile.name).join(', ')||'none')));
  box.append(el('p','quiet','For '+assessScopeWords(item.scope)+'.'));
  if(!emergency&&caps.readable){
    const row=buttonRow();
    row.append(action('Change',()=>changeAssessment(item),true));
    const enable=item.status!=='enabled';
    row.append(action(enable?'Enable':'Disable',()=>openAction({title:(enable?'Enable the assessment connection ':'Disable the assessment connection ')+item.name,
      intro:enable?'Enabling only records the decision: nothing is contacted and no scan is started.':'Disabling only records the decision. Unfinished work that names it is not changed.',
      requests:()=>[{intent:'assessments.change',target:item.id,params:{based_on:caps.version,status:enable?'enabled':'disabled'}}],done:enable?'The connection is enabled. Nothing was contacted.':'The connection is disabled.'}),true));
    row.append(action('Remove',()=>openAction({title:'Remove the assessment connection '+item.name,intro:'Removing forgets the connection here. It is refused while unfinished work names it.',
      requests:()=>[{intent:'assessments.remove',target:item.id,params:{based_on:caps.version}}],done:'The connection was removed.'}),true));
    box.append(row);
  }
  box.append(techBlock('admin:assessment:'+item.id,[['Connection id',item.id]]));mount(target,box);
}
function renderAssessments(){
  begin('assessments');const target=$('assessments');target.replaceChildren();
  const caps=capsView();const emergency=A.mode==='emergency';
  $('assessments-add').hidden=!caps||!caps.readable||emergency;
  if(!caps){say('assessments','not available','amber');target.append(el('p','empty','The security assessments are not available.'));return;}
  if(!caps.readable){say('assessments','settings could not be read','amber');target.append(el('p','warning',caps.problem||'The stored settings could not be read, so nothing here can be shown or changed until they can be.'));return;}
  const list=caps.assessment_connections||[];const enabled=list.filter(item=>item.status==='enabled').length;
  say('assessments',list.length?plural(list.length,'connection','connections')+' · '+enabled+' enabled':'none registered');
  target.append(el('p','quiet','A connection names an assessment service. Registering and enabling only record a decision; removing forgets it here and is refused while unfinished work names it.'));
  if(emergency)target.append(el('p','quiet','The emergency administrator cannot change security assessments. Change them from an administrator\'s device, or at the workstation (forgecommand assessments).'));
  if(!list.length)target.append(el('p','empty','There are no assessment connections yet.'));
  list.forEach(item=>assessmentCard(caps,target,item,emergency));
}
/* ---- end of security assessments ---- */
/* ---- plan templates (PX-1d) ---- */
/* The plan templates the command line manages (forgecommand plan-template set and revoke), set and revoked with the very same two intents through the same preview, confirmation and precondition
   digest. The controller judges every one (who may set a template, what it may name, every limit); this page only lists the templates and builds the specification from the form. */
const PT_RISKS=['LOW','MEDIUM','HIGH','CRITICAL'];
const PT_TIERS=['basic','standard','advanced'];
const PT_STANDING={IN_FORCE:'usable',REVOKED:'revoked',EXPIRED:'expired',CONFIRMER_LOST:'not usable: the person who confirmed it no longer holds approve',MEMBERS_CHANGED:'not usable: the repositories in its group changed, so it needs confirming again',SUPERSEDED:'replaced by a newer version',UNREADABLE:'cannot be read, so not usable'};
function ptView(){const caps=capsView();return (caps&&Array.isArray(caps.plan_templates))?caps.plan_templates:null;}
function ptLocal(value){const date=new Date(value);if(!value||isNaN(date.getTime()))return '';const pad=n=>String(n).padStart(2,'0');return date.getFullYear()+'-'+pad(date.getMonth()+1)+'-'+pad(date.getDate())+'T'+pad(date.getHours())+':'+pad(date.getMinutes());}
function ptFields(item){
  const groupsBox=groupsView()||{};const repositories=(groupsBox.repositories||[]).map(name=>({value:name,label:name}));const groupList=(groupsBox.groups||[]).map(group=>({value:group.group_id,label:group.group_id}));
  const kind=item?item.target_kind:'repository';
  const withCurrent=(options,wanted)=>{const list=options.slice();if(item&&item.target_kind===wanted&&!list.some(option=>option.value===item.target_id))list.unshift({value:item.target_id,label:item.target_id});return list;};
  const repositoryOptions=withCurrent(repositories,'repository'),groupOptions=withCurrent(groupList,'group');
  const pick=(key,label,options,noun)=>options.length?{key:key,label:label,kind:'select',value:item&&item.target_kind===noun?item.target_id:'',options:options,showWhen:{key:'target_kind',value:noun}}
    :{key:key,label:label+' (type its id)',kind:'text',value:item&&item.target_kind===noun?item.target_id:'',showWhen:{key:'target_kind',value:noun}};
  return [{key:'principal',label:'The automation principal that may use it (its id)',kind:'text',value:item?item.principal_id:''},
    {key:'target_kind',label:'It applies to',kind:'select',value:kind,options:[{value:'repository',label:'One repository'},{value:'group',label:'A repository group'}]},
    pick('repository','The repository',repositoryOptions,'repository'),pick('group','The group',groupOptions,'group'),
    {key:'risk',label:'The highest risk it may submit',kind:'select',value:item?item.risk_ceiling:'LOW',options:PT_RISKS.map(name=>({value:name,label:name}))},
    {key:'write_scope',label:'Paths the work may change, one per line (for example src/**)',kind:'textarea',rows:3,value:item?(item.write_scope||[]).join('\n'):''},
    {key:'checks',label:'Checks every plan must run, one per line (may be empty)',kind:'textarea',rows:3,value:item?(item.required_checks||[]).join('\n'):''},
    {key:'tier',label:'The highest capability tier it may use',kind:'select',value:item?item.max_tier:'basic',options:PT_TIERS.map(name=>({value:name,label:name}))},
    {key:'tasks',label:'The most tasks one plan may have (1 to 32)',kind:'number',min:1,max:32,value:item?String(item.max_tasks):'1'},
    {key:'expires',label:'Expires (your local time; at most 366 days away)',kind:'datetime',value:item?ptLocal(item.expires_at):''},
    {key:'description',label:'What it is for (up to 500 characters)',kind:'textarea',rows:3,limit:500,value:item?item.description||'':''}];
}
function ptSpec(v){
  if(!v.principal)throw new Error('Give the automation principal\'s id.');
  const name=v.target_kind==='group'?v.group:v.repository;
  if(!name)throw new Error('Choose '+(v.target_kind==='group'?'the group':'the repository')+' it applies to.');
  if(typeof v.tasks!=='number')throw new Error('The most tasks must be a whole number from 1 to 32.');
  if(!v.expires)throw new Error('Choose when it expires.');
  const when=new Date(v.expires);if(isNaN(when.getTime()))throw new Error('Choose a valid expiry date and time.');
  const scope=lines(v.write_scope);if(!scope.length)throw new Error('List at least one path the work may change, one per line.');
  return {principal_id:v.principal,target:v.target_kind==='group'?{group_id:name}:{repository_id:name},risk_ceiling:v.risk,write_scope:scope,required_checks:lines(v.checks),max_tier:v.tier,max_tasks:v.tasks,
    expires_at:when.toISOString().replace(/\.\d{3}Z$/,'Z'),description:String(v.description||'').trim()};
}
function addPlanTemplate(){
  if(!A.overview)return;
  openAction({title:'Add a plan template',intro:'A plan template lets an automation principal submit work inside the limits you set here, without a person confirming each plan. The preview shows what it allows before you confirm.',fields:ptFields(null),
    requests:v=>[{intent:'plan_template.set',target:'new',params:{spec:ptSpec(v)}}],done:'The plan template is saved.'});
}
function changePlanTemplate(item){
  if(!A.overview)return;
  openAction({title:'Change the plan template '+item.template_id,intro:'This confirms a new version with every field below; the earlier version stops being usable. The preview shows what changes.',fields:ptFields(item),
    requests:v=>[{intent:'plan_template.set',target:item.template_id,params:{spec:ptSpec(v)}}],done:'The plan template was changed.'});
}
function revokePlanTemplate(item){
  openAction({title:'Revoke the plan template '+item.template_id,intro:'Revoking stops the automation from submitting jobs under it, and a job whose plan is not yet confirmed will not be confirmed under it. Work whose plan was already confirmed is not canceled.',
    fields:[{key:'reason',label:'Why it is being revoked (1 to 500 characters)',kind:'textarea',rows:3,limit:500,value:''}],
    requests:v=>{const reason=String(v.reason||'').trim();if(!reason)throw new Error('Say why it is being revoked, in 1 to 500 characters.');if(reason.length>500)throw new Error('The reason is longer than 500 characters. Shorten it.');
      return [{intent:'plan_template.revoke',target:item.template_id,params:{reason:reason}}];},done:'The plan template is revoked.'});
}
/* A version can stand as IN_FORCE while the controller refuses every job under it, because its principal holds no usable job:submit token (the admission checks both). */
function ptUsable(item){return item.standing==='IN_FORCE'&&item.principal_has_token===true;}
function ptStanding(item){
  if(item.standing==='IN_FORCE'&&!ptUsable(item))return 'cannot start work: its principal has no usable job:submit token';
  if(item.standing==='MEMBERS_CHANGED'&&item.target_kind==='repository')return 'not usable: the repository is no longer registered';
  return PT_STANDING[item.standing]||String(item.standing||'unknown').toLowerCase();
}
function planTemplateCard(target,item,emergency){
  const standing=ptStanding(item);
  const box=card(item.template_id,standing,{key:'plan-template/'+item.template_id,level:ptUsable(item)?'':'amber'});
  box.append(el('p','','Plan template · '+standing));
  if(item.standing!=='REVOKED'&&item.principal_has_token!==true)box.append(el('p','quiet','The principal '+item.principal_id+' has no active access token with the job:submit scope, so every job under this template is refused. The token may be missing, revoked, expired, without the scope or limited to reading, or its account may be disabled.'));
  box.append(el('p','quiet','For the automation principal '+item.principal_id+', on '+(item.target_kind==='group'?'every repository in the group ':'the repository ')+item.target_id+'.'));
  box.append(el('p','quiet','Risk ceiling: '+item.risk_ceiling+' · highest tier: '+item.max_tier+' · at most '+plural(Number(item.max_tasks)||0,'task','tasks')+' per plan.'));
  box.append(el('p','quiet','May change: '+((item.write_scope||[]).join(', ')||'nothing')));
  box.append(el('p','quiet','Required checks: '+((item.required_checks||[]).join('; ')||'none')));
  box.append(el('p','quiet','Expires '+when(item.expires_at,true)+'.'));
  if(item.description)box.append(el('p','quiet',item.description));
  if(!emergency){
    if(item.standing!=='REVOKED'){      /* the controller refuses to change a revoked template, so neither button is offered for one */
      const row=buttonRow();
      row.append(action('Change',()=>changePlanTemplate(item),true));
      row.append(action('Revoke',()=>revokePlanTemplate(item),true));
      box.append(row);
    }else box.append(el('p','quiet','A revoked template cannot be changed. To allow this work again, select Add a plan template.'));
  }
  box.append(techBlock('admin:plan-template:'+item.template_id,[['Template id',item.template_id],['Version',String(item.version)],['Specification digest',item.spec_sha256]]));mount(target,box);
}
function renderPlanTemplates(){
  begin('plan-templates');const target=$('plan-templates');target.replaceChildren();
  const emergency=A.mode==='emergency';
  $('plan-templates-add').hidden=!A.overview||emergency;
  const list=ptView();
  if(!A.overview||!list){say('plan-templates','not available','amber');target.append(el('p','empty','The plan templates are not available.'));return;}
  const usable=list.filter(ptUsable).length;
  say('plan-templates',list.length?plural(list.length,'template','templates')+' · '+usable+' usable':'none');
  const about=el('p','quiet','A plan template is a set of limits you confirm once, so that a program can submit work inside them without a person approving each plan. ');
  const guide=el('a','','Open the guide: Let an automation submit work (plan templates)');guide.href='/docs#plan-templates';about.append(guide);target.append(about);
  if(emergency)target.append(el('p','quiet','The emergency administrator cannot change plan templates. Change them from an administrator\'s device, or at the workstation (forgecommand plan-template).'));
  if(!list.length)target.append(el('p','empty','There are no plan templates yet.'));
  list.forEach(item=>planTemplateCard(target,item,emergency));
}
/* ---- end of plan templates ---- */
/* ---- adapters (PX-1f-3): the list, turning one on or restarting it (with a fresh confirmation) and turning one off ---- */
/* The controller does the work and the refusing: administrators only, the plan digest, the step-up proof (purpose adapter.enable, bound to the plan digest) and the audit rows.  This is the page for it.
   The proof and its idempotency key are made once, when the proof is earned; a resend uses both, so one confirmation turns one adapter on, or restarts it, once. */
const AD={sheet:null};
const AD_WORKSTATION='forgecommand adapter enable ',AD_WORKSTATION_RESTART='forgecommand adapter restart ';
async function loadAdapters(){
  if(A.mode==='emergency'){A.adapters=null;renderAdapters();return;}      /* (the emergency administrator is refused by the controller; no read is made) */
  try{A.adapters=await api('/api/v1/adapters');}catch(error){A.adapters={status:0,body:{}};}
  renderAdapters();
}
function adapterLatest(item,type){
  let found=null;(item.events||[]).forEach(event=>{if(event.event_type===type&&(!found||String(event.recorded_at)>=String(found.recorded_at)))found=event;});return found;
}
function adapterStateWords(state){return {ENABLED:'turned on',DISABLED:'turned off',REGISTERED:'registered, not turned on',REMOVED:'removed'}[state]||String(state||'unknown').toLowerCase();}
function adapterConformanceWords(item){const c=item.registry_conformance;return c?(c==='CONFORMANT'?'passed its conformance check':'conformance check: '+String(c).toLowerCase().replace(/_/g,' ')):'no conformance check recorded';}
function adapterRoutingWords(routing){
  const lines=[];const serving=(routing&&routing.serving)||{},limit=routing&&routing.review_limit;      /* each line: [class, words] */
  Object.keys(serving).forEach(role=>{
    if(role==='planner')return;
    lines.push(['quiet',serving[role]?('For a review that goes to a model, the adapter selected now is '+serving[role]+' (the lowest id among the turned-on adapters that can be selected).'):'No adapter serves '+role+' work now, so later reviews pick a reviewer from the reviewer job list, or a person.']);
    if(role==='reviewer'&&serving[role]&&limit)lines.push(limit.short_words?['quiet',limit.short_words,['Open the guide: When a cloud adapter is given a review','/docs#adapters/when-a-cloud-adapter-is-given-a-review']]:[limit.blocked?'warning':'quiet',limit.words]);      /* (review_limit: when that adapter is not given the review; the third item is a guide link) */
  });
  if(routing&&routing.planner_note)lines.push(['quiet',routing.planner_note]);
  return lines;
}
function adapterEventLine(label,event){
  if(!event)return null;
  return label+' by '+event.actor+' on '+when(event.recorded_at,true)+(event.reason?'. Reason: '+event.reason:'.');
}
function renderAdapters(){
  begin('adapters');const target=$('adapters');target.replaceChildren();
  const emergency=A.mode==='emergency';
  if(emergency){say('adapters','not available','amber');target.append(el('p','quiet','The emergency administrator cannot turn adapters on or off. Sign in as an administrator, or at the workstation use forgecommand adapter status.'));return;}
  const got=A.adapters;
  if(!got){say('adapters','loading');target.append(el('p','empty','Loading the adapters…'));return;}
  if(got.status!==200){say('adapters','not available','amber');target.append(el('p','empty',messageOf(got,'The adapters could not be read. Select Refresh to try again.')));return;}
  const list=got.body.adapters||[];
  const on=list.filter(item=>item.state==='ENABLED').length,passed=list.filter(item=>item.not_selected).length;      /* (not_selected: the controller's own selection checks) */
  say('adapters',list.length?plural(list.length,'adapter','adapters')+' · '+on+' turned on'+(passed?' · '+passed+' not being selected':''):'none registered',passed?'amber':'');
  const about=el('p','quiet','An adapter connects ForgeCommand to an assistant through a Python module that you allow by name, and one that is turned on can review changes. ');
  const guide=el('a','','Open the guide: Review work with an adapter');guide.href='/docs#adapters';about.append(guide);target.append(about);
  target.append(el('p','quiet','Turning one on needs you to confirm that it is you again; turning one off does not. Restart turns a turned-on one off and on again in one step, with the same confirmation as turning it on. At the command line these are forgecommand adapter enable, disable and restart.'));
  adapterRoutingWords(got.body.routing).forEach(line=>{
    const said=el('p',line[0],line[2]?line[1]+' ':line[1]);
    if(line[2]){const more=el('a','',line[2][0]);more.href=line[2][1];said.append(more);}
    target.append(said);
  });
  if(got.body.load_note)target.append(el('p','quiet',got.body.load_note));
  if(!list.length)target.append(el('p','empty','No adapters are registered. Register one at the workstation (forgecommand adapter register).'));
  list.forEach(item=>{
    const passedOver=item.not_selected,state=adapterStateWords(item.state)+(passedOver?', not being selected':'');
    const box=card(item.adapter_id,state,{key:'adapter/'+item.adapter_id,level:item.state==='ENABLED'&&!passedOver?'':'amber'});
    box.append(el('p','','Adapter · '+state));
    if(passedOver){
      box.append(el('p','warning',passedOver.words));
      if(passedOver.command){const pre=el('pre','commands',passedOver.command);pre.tabIndex=0;box.append(pre);}
    }
    box.append(el('p','quiet','Serves: '+((item.roles||[]).join(', ')||'no role')+' · '+adapterConformanceWords(item)+'.'));
    const turnedOn=adapterEventLine('Turned on',adapterLatest(item,'ENABLED')),turnedOff=adapterEventLine('Turned off',adapterLatest(item,'DISABLED'));
    if(turnedOn)box.append(el('p','quiet',turnedOn));
    if(turnedOff)box.append(el('p','quiet',turnedOff));
    if(item.state==='ENABLED')box.append(el('p','quiet',item.benchmark_run_id?'Benchmark run on its current turned-on record: '+item.benchmark_run_id+'.':'No benchmark run is recorded on its current turned-on record.'));
    const row=buttonRow();
    if(item.state==='REGISTERED'||item.state==='DISABLED')row.append(action('Turn on',()=>adapterEnable(item),true));
    if(item.state==='ENABLED')row.append(action('Restart',()=>adapterRestart(item),true),action('Turn off',()=>adapterDisable(item),true));
    if(row.children.length)box.append(row);
    box.append(techBlock('admin:adapter:'+item.adapter_id,[['Adapter id',item.adapter_id],['Profile digest',item.digest],['Implementation',item.implementation_id||'not recorded until it is turned on']]));mount(target,box);
  });
}
function adapterError(message){const node=$('adapter-sheet-error');node.textContent=message;node.hidden=!message;}
function adapterBusy(on){const state=AD.sheet;if(state)state.busy=on;$('adapter-confirm').disabled=on||!state||!state.ready;}
function closeAdapterSheet(restore){
  const previous=AD.sheet;AD.sheet=null;$('adapter-password').value='';if(window.ForgeEye)window.ForgeEye.hideAll();$('adapter-code').value='';$('adapter-sheet').hidden=true;modalOff($('adapter-sheet'));
  if(!previous||!restore)return;
  if(previous.trigger&&typeof previous.trigger.focus==='function'&&previous.trigger.isConnected!==false)previous.trigger.focus();
}
function openAdapterSheet(kind,item,title,intro){
  closeSheet(false);closeAdapterSheet(false);
  const state={kind:kind,item:item,busy:false,ready:false,plan:null,digest:null,proof:null,key:null,factors:{password:false,code:false},trigger:document.activeElement||null};AD.sheet=state;
  $('adapter-sheet-title').textContent=title;$('adapter-sheet-intro').textContent=intro;$('adapter-sheet-body').replaceChildren(el('p','quiet','Reading the current state from the controller…'));
  $('adapter-sheet-form').hidden=true;$('adapter-stepup').hidden=true;$('adapter-reason').value='';adapterCount();adapterError('');
  $('adapter-password').value='';if(window.ForgeEye)window.ForgeEye.hideAll();$('adapter-code').value='';$('adapter-confirm').hidden=true;$('adapter-confirm').disabled=true;
  $('adapter-sheet').hidden=false;modalOn($('adapter-sheet'),restore=>closeAdapterSheet(restore));$('adapter-sheet-title').focus();
  return state;
}
function adapterCount(){const n=$('adapter-reason').value.replace(/\r\n/g,'\n').length;$('adapter-reason-count').textContent=n.toLocaleString('en-US')+' / 500';}
function adapterFacts(box,rows){const list=el('ul','plain');rows.forEach(row=>{if(row[1])list.append(el('li','',row[0]+': '+row[1]));});box.append(list);}
function adapterShort(value){return String(value||'').slice(0,12);}
function adapterEnable(item){
  const state=openAdapterSheet('enable',item,'Turn on '+item.adapter_id,'You will see exactly what turning it on records, and what it changes for routing, before you confirm that it is you.');
  return adapterReadPlan(state,()=>api('/api/v1/adapters/'+encodeURIComponent(item.adapter_id)+'/enable-plan'));
}
function adapterRestart(item){
  const state=openAdapterSheet('restart',item,'Restart '+item.adapter_id,'You will see exactly what the restart records, and what it changes for routing, before you confirm that it is you.');
  return adapterReadPlan(state,()=>api('/api/v1/adapters/'+encodeURIComponent(item.adapter_id)+'/restart-plan'));
}
async function adapterReadPlan(state,read){
  try{
    const result=await read();
    if(AD.sheet!==state)return;
    if(result.status!==200||!result.body.plan){$('adapter-sheet-body').replaceChildren(el('p','warning',messageOf(result,'The controller could not prepare this, so nothing was changed. Try again in a moment.')));return;}
    state.plan=result.body.plan;state.digest=result.body.precondition_digest;state.planDigest=result.body.plan_digest;
    let account=null;try{const read=await api('/api/v1/account');if(read.status===200)account=read.body;}catch(error){account=null;}
    if(AD.sheet!==state)return;
    state.factors={password:!!(account&&account.password&&account.password.set),code:!!(account&&account.authenticator==='active')};
    adapterShowPlan(state,result.body);
  }catch(error){if(AD.sheet===state)$('adapter-sheet-body').replaceChildren(el('p','warning','The controller did not answer, so nothing was changed. Try again in a moment.'));}
}
function adapterShowPlan(state,body){
  const plan=state.plan.payload||state.plan,box=$('adapter-sheet-body');box.replaceChildren();
  const restart=state.kind==='restart';
  $('adapter-sheet-intro').textContent=restart?'This is what restarting it records. It is turned off and on again in one step, which can change which adapter is selected for a role; reviews already running keep the adapter they started with. If turning it on is refused partway, it stays off and this sheet says why.':'This is what turning it on records. Turning it on can change which adapter is selected for a role; reviews already running keep the adapter they started with.';
  adapterFacts(box,[['Adapter',plan.adapter_id],['Implementation',plan.implementation_id],['Conformance check','passed for this exact profile'],['Fleet',plan.fleet_id],['Qualification',plan.qualification_id],['Plan digest',adapterShort(state.planDigest)+' (the first 12 characters)']]);
  if(restart)box.append(el('p','quiet',plan.benchmark_run_id?'The restart records benchmark run '+plan.benchmark_run_id+', carried over from the record of the last time this adapter was turned on.':'The record of the last time this adapter was turned on has no benchmark run id, so the restart records none.'));      /* (this page gives no id of its own, so an id here is always the carried one) */
  const roles=(body.effect&&body.effect.roles)||[];
  if(roles.length)roles.forEach(role=>box.append(el('p',role.takes_over?'warning':'quiet',role.words)));
  if(body.load_note)box.append(el('p','quiet',body.load_note));
  if(!state.factors.password&&!state.factors.code){
    box.append(el('p','warning','Your account has no password or authenticator that this page can ask for, so it cannot confirm that it is you. '+(restart?'Restart it':'Turn it on')+' at the workstation instead:'));
    const command=(restart?AD_WORKSTATION_RESTART:AD_WORKSTATION)+state.item.adapter_id;
    box.append(commandLine('1. Print the plan:',command+' --plan'),commandLine('2. Read the plan, then confirm it:',command+' --confirm <plan digest> --actor <your name> --reason "<why>"'),
      el('p','quiet','<plan digest> is the value step 1 prints as Plan digest in full. Step 1 also prints step 2 with the digest filled in.'));
    return;
  }
  $('adapter-sheet-form').hidden=false;$('adapter-stepup').hidden=false;
  $('adapter-password').hidden=!state.factors.password;$('adapter-password-label').hidden=!state.factors.password;
  const pwWrap=$('adapter-password').parentNode;if(pwWrap&&pwWrap.className==='pw')pwWrap.hidden=!state.factors.password;
  $('adapter-code').hidden=!state.factors.code;$('adapter-code-label').hidden=!state.factors.code;
  state.ready=true;$('adapter-confirm').hidden=false;$('adapter-confirm').disabled=false;$('adapter-confirm').textContent=adapterConfirmWords(state.factors);
}
/* the one place that picks words by the factors an account has: the password-only words, the code-only words, or the words for both (also used while the account is unread, or has neither) */
function factorWords(factors,both,password,code){return factors.password&&!factors.code?password:factors.code&&!factors.password?code:both;}
function adapterConfirmWords(factors){return factorWords(factors,'Confirm with your password or code','Confirm with your password','Confirm with your code');}
const CODE_ONCE=' (an authenticator code works once, so wait for the next one). Make sure your authenticator shows the code for ForgeCommand and this device\'s clock is right';      /* (said after a refusal only when the account has a code) */
function refusedProofWords(factors,middle,end){return 'That '+factorWords(factors,'password or code','password','code')+' was not accepted'+middle+factorWords(factors,end.both,end.password,end.code);}
async function adapterDisable(item){
  const state=openAdapterSheet('disable',item,'Turn off '+item.adapter_id,'Turning it off removes it from selection. Say why; the reason is kept in the audit record with your name.');
  try{
    const result=await api('/api/v1/intents/precondition?type=adapter.disable&target='+encodeURIComponent(item.adapter_id));
    if(AD.sheet!==state)return;
    if(result.status!==200||!result.body.precondition_digest){$('adapter-sheet-body').replaceChildren(el('p','warning',messageOf(result,'The controller could not read the current state, so nothing was changed. Try again in a moment.')));return;}
    state.digest=result.body.precondition_digest;
    let after=null;      /* what turning it off would change, read again now (the card may be older); a failed read never stops anyone turning an adapter off */
    try{const read=await api('/api/v1/adapters');if(read.status===200){const found=(read.body.adapters||[]).find(a=>a.adapter_id===item.adapter_id);after=(found&&found.if_turned_off)||null;}}catch(error){after=null;}
    if(AD.sheet!==state)return;
    const box=$('adapter-sheet-body');box.replaceChildren();
    box.append(el('p',after&&!after.changes_selection?'':'warning',after?after.words:'The controller could not say what later reviews would use: another turned-on adapter, the reviewer job list or a person.'));
    box.append(el('p','','Reviews already in flight keep their reviewer.'));
    box.append(el('p','quiet','Current state digest: '+adapterShort(state.digest)+' (the first 12 characters). If the adapter changes before you confirm, nothing is done.'));
    $('adapter-sheet-form').hidden=false;state.ready=true;$('adapter-confirm').hidden=false;$('adapter-confirm').disabled=false;$('adapter-confirm').textContent='Turn off';
  }catch(error){if(AD.sheet===state)$('adapter-sheet-body').replaceChildren(el('p','warning','The controller did not answer, so nothing was changed. Try again in a moment.'));}
}
async function adapterConfirm(){
  const state=AD.sheet;if(!state||state.busy||!state.ready)return;
  const reason=$('adapter-reason').value.trim();
  if(!reason||$('adapter-reason').value.replace(/\r\n/g,'\n').length>500){adapterError('Give a reason, 1 to 500 characters. It is kept in the audit record.');$('adapter-reason').focus();return;}
  adapterError('');adapterBusy(true);
  const gone=()=>AD.sheet!==state;
  const confirmed=state.kind!=='disable',unchanged=state.kind==='restart'?'nothing was changed':'nothing was turned on';
  try{
    if(confirmed&&!state.proof){
      const payload={purpose:'adapter.enable',target:state.planDigest};      /* (a restart is confirmed with the same purpose, bound to the restart plan's digest) */
      if(state.factors.password)payload.password=$('adapter-password').value;
      if(state.factors.code)payload.code=$('adapter-code').value.trim();
      const proved=await send('/api/v1/step-up',payload);
      $('adapter-password').value='';$('adapter-code').value='';      /* (the password and the code are gone from the page as soon as they are sent) */
      if(gone())return;
      if(proved.status===401&&!foreign(proved)){adapterError(refusedProofWords(state.factors,', so '+unchanged+', and you are still signed in',{both:'. Check them and try again'+CODE_ONCE+'.',password:'. Check it and try again.',code:'. Check it and try again'+CODE_ONCE+'.'}));return;}
      if(proved.status!==200||!proved.body.step_up||!proved.body.step_up.proof){adapterError(messageOf(proved,'The confirmation was not accepted, so '+unchanged+'.'));return;}
      state.proof=proved.body.step_up.proof;state.key=shell().act.randomKey();      /* one key from the moment the proof is earned; a resend reuses both */
    }
    if(!state.key)state.key=shell().act.randomKey();
    const params=confirmed?{confirm:state.planDigest,reason:reason,step_up:state.proof}:{reason:reason};
    const intent={enable:'adapter.enable',restart:'adapter.restart',disable:'adapter.disable'}[state.kind];
    const door=shell();
    const envelope=door.act.buildEnvelope(intent,state.item.adapter_id,params,state.digest,state.key);
    let result;
    try{result=door.act.sendIntent?await door.act.sendIntent(envelope,headers({'Content-Type':'application/json'})):await send('/api/v1/intents',envelope);}
    catch(error){if(!gone()){adapterError(unknown(error,'The controller did not answer, so it is not known whether this was done. Look first: read the adapters again to see whether it was done. Selecting the button again, from this page, within 15 minutes and until the page is reloaded, sends the same request, which is treated as the same request; after a reload, in another tab or later it may run again.'));$('adapter-confirm').textContent='Send again';}return;}
    if(gone())return;
    const body=result.body||{};
    if(result.status===200&&(body.outcome==='SUCCEEDED'||(body.idempotent_replay===true&&body.outcome!=='FAILED'))){
      const held=body.result&&'benchmark_run_id' in body.result?(body.result.benchmark_run_id?' The new record holds benchmark run '+body.result.benchmark_run_id+'.':' The new record holds no benchmark run.'):'';
      closeAdapterSheet(true);said({enable:'The adapter is turned on. Your confirmation and reason are recorded.'+held,restart:'The adapter was restarted: it was turned off and on again. Your confirmation and reason are recorded.'+held,disable:'The adapter is turned off. Your reason is recorded.'}[state.kind]);await loadAdapters();return;}
    state.proof=null;state.key=null;      /* any answer but success: the proof may be spent, so the next try asks again */
    adapterError(result.status===412?'This changed while you were looking, so nothing was done. Close this and open it again.':messageOf(result,'The request was not accepted (status '+result.status+'). Nothing was changed.'));
    if(confirmed)$('adapter-confirm').textContent=adapterConfirmWords(state.factors);
    if(state.kind==='restart'){      /* a refused restart may have left it off: read the cards again, so that they offer what can be done now */
      await loadAdapters();
      if(gone())return;
      const list=(A.adapters&&A.adapters.status===200&&A.adapters.body.adapters)||[],now=list.find(a=>a.adapter_id===state.item.adapter_id);
      if(now&&now.state!=='ENABLED'){state.ready=false;$('adapter-confirm').hidden=true;}
    }
  }catch(error){if(!gone())adapterError(error&&error.message?error.message:'The controller could not be reached, so nothing was changed.');}
  finally{if(!gone())adapterBusy(false);}
}
/* ---- end of adapters ---- */
/* ---- repository groups, policies and limits (Stage 17b.3a, D-041) ---- */
/* The controller holds the policies, the retry rules and the capacity pools as versioned documents. Every change here is one field or one profile, previewed (with every rule it weakens),
   confirmed and audited. A change that only the workstation may make (granting push, merge, self-deployment or public sync, changing the commands the controller runs as checks, turning off
   human approval of high-risk work, and creating or assigning a profile that does any of those) is refused by the controller, whoever signs in here, with the exact workstation command:
   the preview shows that refusal. A group grants nobody anything; a change applied to a group reaches its current members only. */
function groupsView(){return (A.overview&&A.overview.groups)||null;}
function policiesView(){return (A.overview&&A.overview.policies)||null;}
function limitsView(){return (A.overview&&A.overview.limits)||null;}
function chunked(list,limit){
  /* a preview's parameters travel in the address, which is short: many repositories go in several requests, each of them previewed and confirmed together */
  const groups=[];let current=[],size=0;
  list.forEach(name=>{if(current.length&&size+name.length+4>limit){groups.push(current);current=[];size=0;}current.push(name);size+=name.length+4;});
  if(current.length)groups.push(current);return groups;
}
function wholeNumber(text,what,low){
  const value=String(text===undefined||text===null?'':text).trim();
  if(!/^[0-9]+$/.test(value))throw new Error(what+' is a whole number, such as 3.');
  const number=parseInt(value,10);if(number<low)throw new Error(what+' is at least '+low+'.');return number;
}
function nameList(items){return (items||[]).join(', ')||'none';}

function renderGroups(){
  begin('groups');const target=$('groups');target.replaceChildren();
  const view=groupsView();
  if(!view)say('groups','not available','amber');
  else if(!view.readable)say('groups','could not be read','amber');
  else say('groups',view.groups.length?plural(view.groups.length,'group','groups'):'no groups yet');
  $('groups-create').hidden=!view||!view.readable;
  if(!view){target.append(el('p','empty','The repository groups are not available.'));return;}
  if(!view.readable){target.append(el('p','warning',view.problem||'The groups could not be read.'));return;}
  mount(target,aboutCard('What are these?',view.words));
  if(!view.groups.length)target.append(el('p','empty','There are no groups yet. Create one to name several repositories for a change.'));
  view.groups.forEach(group=>{
    const item=card(group.label||group.group_id,plural(group.members.length,'member','members'),{key:'group/'+group.group_id});
    item.append(el('p','',plural(group.members.length,'member','members')+(group.members.length?': '+group.members.join(', '):'. Add repositories to use it.')));
    if(group.pools.length)item.append(el('p','quiet','Limited together by the capacity pool(s): '+group.pools.join(', ')+'.'));
    if(group.assignments.length)item.append(el('p','quiet','A policy profile was assigned to '+group.assignments.join(', ')+' through this group.'));
    (group.actions||[]).forEach(entry=>item.append(el('p','quiet','Applied '+when(entry.at,true)+' by '+entry.by+' to '+plural(entry.members.length,'repository','repositories')+': '+entry.words+'.')));
    const row=buttonRow();
    row.append(action('Add repositories',()=>groupMembers(group,true),true),action('Remove repositories',()=>groupMembers(group,false),true),action('Rename',()=>renameGroup(group),true));
    if(view.can_apply&&group.members.length){
      row.append(action('Share the members',()=>shareGroup(group,true)),action('Stop sharing',()=>shareGroup(group,false),true),
        action('Grant cloud access',()=>groupCloud(group,true)),action('Make local-only',()=>groupCloud(group,false),true));
    }
    if(group.members.length&&policiesView()&&policiesView().readable)row.append(action('Assign a policy profile',()=>assignProfile({group:group}),true));
    row.append(action('Delete',()=>openAction({title:'Delete the group '+group.group_id,intro:'Deleting a group takes nothing away: a group grants nothing. It is refused while a capacity pool or a policy assignment names it.',
      requests:()=>[{intent:'admin.groups.delete',target:group.group_id,params:{}}],done:'The group was deleted.'}),true));
    item.append(row);item.append(techBlock('admin:group:'+group.group_id,[['Group id',group.group_id]]));mount(target,item);
  });
}
function createGroup(){
  openAction({title:'Create a group',intro:'A group names several registered repositories for a change that is previewed first. It starts with no members and grants nobody anything.',
    fields:[{key:'id',label:'A short id (lowercase letters, digits and hyphens, for example example-group)',kind:'text'},{key:'label',label:'How it is named (for example Example group)',kind:'text'}],
    requests:v=>[{intent:'admin.groups.create',target:String(v.id||''),params:{label:String(v.label||'')}}],done:'The group was created. Add its repositories next.'});
}
function renameGroup(group){
  openAction({title:'Rename the group '+group.group_id,fields:[{key:'label',label:'New label',kind:'text',value:group.label}],
    requests:v=>[{intent:'admin.groups.rename',target:group.group_id,params:{label:String(v.label||'')}}],done:'The group was renamed.'});
}
function groupMembers(group,add){
  const view=groupsView();
  const have=new Set(group.members);
  const options=(add?view.repositories.filter(name=>!have.has(name)):group.members).map(name=>({value:name,label:name}));
  if(!options.length){cloudNothing(add?'Add repositories to '+group.group_id:'Remove repositories from '+group.group_id,add?'Every registered repository is already a member.':'The group has no members.');return;}
  openAction({title:(add?'Add repositories to ':'Remove repositories from ')+group.group_id,
    intro:add?'The repositories join the group. They gain nothing from it: the preview lists what the group\'s earlier actions did not reach them with.':'The repositories leave the group. Everything already applied to them stays.',
    fields:[{key:'repositories',label:'Repositories',kind:'checkboxes',options:options}],
    requests:v=>{if(!v.repositories.length)throw new Error('Choose at least one repository.');
      return chunked(v.repositories,1200).map(part=>({intent:add?'admin.groups.add_members':'admin.groups.remove_members',target:group.group_id,params:{repositories:part}}));},
    done:add?'The repositories were added.':'The repositories were removed.'});
}
function shareGroup(group,grant){
  const view=groupsView();
  const fields=[{key:'account',label:'Person',kind:'select',value:'',options:accountOptions()}];
  if(grant)fields.push({key:'level',label:'Level',kind:'select',value:'read',options:view.levels.map(level=>({value:level,label:level+': '+((view.level_words||{})[level]||LEVEL_WORDS[level]||level)}))});
  openAction({title:(grant?'Share the members of ':'Stop sharing the members of ')+group.group_id,
    intro:'This reaches the '+plural(group.members.length,'repository','repositories')+' that are members now, each checked by the same rule as sharing one project (an owner can give up to their own level). A repository added later is not shared.',
    fields:fields,requests:v=>[{intent:grant?'admin.groups.share':'admin.groups.unshare',target:group.group_id,params:grant?{to:v.account,level:v.level}:{to:v.account}}],
    done:grant?'The members were shared.':'The members are no longer shared.'});
}
function groupCloud(group,grant){
  openAction({title:(grant?'Let the members of ':'Make the members of ')+group.group_id+(grant?' use cloud connections':' local-only again'),
    intro:'This reaches the current members only. A repository added later is not changed.'+(grant?'':' A security assessment already running on its service keeps going: this machine still checks on it and collects its result, and a person can still stop it. No request body or project data is sent: the version check and the status or report read carry the run\'s id and the stored key. Nothing new is sent. Turning cloud connections off for everyone, or the air-gapped lock, stops that too.'),
    requests:()=>[{intent:'admin.groups.cloud',target:group.group_id,params:{grant:grant}}],done:grant?'The members may use cloud connections while they are on.':'The members are local-only. A security assessment already running on its service keeps going: this machine still checks on it and collects its result, and a person can still stop it. No request body or project data is sent: the version check and the status or report read carry the run\'s id and the stored key. Nothing new is sent. Turning cloud connections off for everyone, or the air-gapped lock, stops that too.'});
}

/* ---- policies ---- */
const AUTHORITY_ONLY_WORDS=' (workstation only)';
function flagOptions(layer,view){
  const authority=new Set((view.workstation_only&&view.workstation_only.authority_flags)||[]);
  const names=layer==='operating'?view.flags.requirements.concat(view.flags.operating_permissions):view.flags.requirements.concat(view.flags.permissions);
  return names.map(name=>({value:name,label:name+(authority.has(name)||name==='human_approval_high'?AUTHORITY_ONLY_WORDS:'')}));
}
function changeFlag(profile,layer){
  const view=policiesView();
  openAction({title:'Change a flag of '+profile,intro:'Turning a protection off lists every rule it weakens. Granting push, merge, self-deployment or public sync, and turning off human approval of high-risk work, can be done only at the workstation: choosing one shows the refusal with the exact command.',
    fields:[{key:'flag',label:'Flag',kind:'select',value:'',options:flagOptions(layer,view)},{key:'value',label:'New value',kind:'select',value:'true',options:[{value:'true',label:'on'},{value:'false',label:'off'}]}],
    requests:v=>[{intent:'admin.policy.set_flag',target:profile,params:{based_on:view.versions.policies,layer:layer,flag:v.flag,value:v.value==='true'}}],done:'The flag was changed. New work and retries use the new version.'});
}
function changeGate(profile){
  const view=policiesView(),now=profile.gate;
  openAction({title:'Change the assessment gate of '+profile.id,intro:f=>'The assessment gate stops work from being integrated while a security assessment reports a finding at or above the chosen severity. Turning it off, or making it block only more severe findings, weakens it: the preview lists every rule that weakens, and then asks for your '+factorWords(f,'password or authenticator code','password','authenticator code')+' once more. Making it stricter does not.',
    stepUp:entry=>entry.preview.weakens&&entry.preview.plan_digest?{purpose:'policy.set_gate',target:entry.preview.plan_digest}:null,again:f=>'Select Review again, then type your '+factorWords(f,'password or code','password','code')+' again.',lookAt:'Policies card',
    fields:[{key:'enabled',label:'The gate',kind:'select',value:now.enabled?'true':'false',options:[{value:'true',label:'on'},{value:'false',label:'off'}]},
      {key:'block_at',label:'Blocks at this severity and above',kind:'select',value:now.block_at,options:view.flags.gate_levels.map(name=>({value:name,label:name}))},
      {key:'reason',label:'Why (required, recorded in the history and the audit)',kind:'text'}].concat(passwordProofFields()),
    requests:v=>{const reason=String(v.reason||'').trim();if(!reason)throw new Error('Say why you are changing the gate (the reason is recorded in the history and the audit). Nothing was changed.');
      return [{intent:'admin.policy.set_gate',target:profile.id,params:{based_on:view.versions.policies,enabled:v.enabled==='true',block_at_severity:v.block_at,reason:reason}}];},done:'The gate was changed. New work and retries use the new version.'});
}
function changeAllowlist(entry){
  const view=policiesView();
  openAction({title:'Change an allowlist of '+entry.id,intro:'An allowlist limits which providers, models, runtimes or machines a claim may use. Admitting more names, or removing the list, is listed as a weaker rule. A list is changed one name at a time.',
    fields:[{key:'dimension',label:'Which list',kind:'select',value:'machine',options:view.flags.allowlist_dimensions.map(name=>({value:name,label:name}))},
      {key:'how',label:'What to do',kind:'select',value:'add',options:[{value:'add',label:'Admit one more name'},{value:'without',label:'Stop admitting a name'},{value:'remove',label:'Remove the list (anything is admitted)'}]},
      {key:'name',label:'The name (not needed to remove the list)',kind:'text',optional:true,value:''}],
    requests:v=>{
      const params={based_on:view.versions.policies,dimension:v.dimension};
      if(v.how==='remove')params.values=null;
      else{if(!v.name)throw new Error('Type the name.');params[v.how]=v.name;}
      return [{intent:'admin.policy.set_allowlist',target:entry.id,params:params}];},done:'The allowlist was changed.'});
}
function changeLimit(entry){
  const view=policiesView();
  openAction({title:'Change a limit of '+entry.id,intro:'Attempt, runtime, turn and context limits. Raising a limit, or removing it, is listed as a weaker rule.',
    fields:[{key:'limit',label:'Which limit',kind:'select',value:'attempt_limit',options:view.flags.limits.map(name=>({value:name,label:name+(entry.limits[name]!==undefined?' (now '+entry.limits[name]+')':' (not set)')}))},
      {key:'value',label:'New value (a whole number; empty to remove the limit)',kind:'text',value:'',optional:true}],
    requests:v=>[{intent:'admin.policy.set_limit',target:entry.id,params:{based_on:view.versions.policies,limit:v.limit,value:v.value===''?null:wholeNumber(v.value,'A limit',1)}}],done:'The limit was changed.'});
}
function copyProfile(source,layer){
  const view=policiesView();
  const fields=[{key:'id',label:'The new profile\'s versioned id (for example '+source.replace(/-v[0-9]+$/,'')+'-v2)',kind:'text'}];
  if(layer==='policy')fields.push({key:'operating',label:'The operating profile it uses (optional)',kind:'select',value:'',options:[{value:'',label:'none (the copy keeps what the original uses)'}].concat(view.policies.operating_profiles.map(item=>({value:item.id,label:item.id})))});
  openAction({title:'Copy the '+(layer==='operating'?'operating ':'')+'profile '+source,intro:'The copy starts exactly like the original. It changes nothing until a repository is given it. A copy that grants push, merge, self-deployment or public sync can be created only at the workstation.',
    fields:fields,requests:v=>[{intent:'admin.policy.create_profile',target:String(v.id||''),params:Object.assign({based_on:view.versions.policies,layer:layer,source:source},v.operating?{operating:v.operating}:{})}],done:'The profile was created.'});
}
function createOperating(){
  const view=policiesView();
  openAction({title:'Create an operating profile',intro:'An operating profile adds allowlists, limits and stricter rules on top of a policy profile; it can only tighten. This one starts with no rules.',
    fields:[{key:'id',label:'A versioned id (for example example-strict-v1)',kind:'text'}],
    requests:v=>[{intent:'admin.policy.create_profile',target:String(v.id||''),params:{based_on:view.versions.policies,layer:'operating'}}],done:'The operating profile was created. Add a rule to it, then give a policy profile its name.'});
}
function deleteProfile(id,layer){
  const view=policiesView();
  openAction({title:'Delete the '+(layer==='operating'?'operating ':'')+'profile '+id,intro:'A profile that a repository or a policy profile uses cannot be deleted. Its history stays in the earlier versions.',
    requests:()=>[{intent:'admin.policy.delete_profile',target:id,params:{based_on:view.versions.policies,layer:layer}}],done:'The profile was deleted.'});
}
function assignProfile(which){
  const view=policiesView();
  const profiles=view.policies.profiles.map(item=>({value:item.id,label:item.id+(item.valid?'':' (cannot be used as it is)')}));
  const group=which.group;
  openAction({title:group?'Assign a policy profile to the members of '+group.group_id:'Choose the policy profile of '+which.repository,
    intro:(group?'The profile goes to the '+plural(group.members.length,'repository','repositories')+' that are members now; each line shows what it weakens. A repository added later gets nothing.':'The profile applies to new work, and a retry also takes it. Work that already started keeps the policy it was judged under, except for review.')+' '+REVIEW_REACH,
    stepUp:entry=>entry.preview.weakens&&entry.preview.plan_digest?{purpose:'policy.set_profile',target:entry.preview.plan_digest}:null,again:f=>'Select Review again, then type your '+factorWords(f,'password or code','password','code')+' again.',lookAt:'Policies card',
    fields:[{key:'profile',label:'Policy profile',kind:'select',value:which.profile||'',options:profiles},
      {key:'reason',label:'Why (required when the profile has a weaker assessment gate; recorded in the history and the audit)',kind:'text'}].concat(passwordProofFields()),
    requests:v=>{const reason=String(v.reason||'').trim(),params={based_on:view.versions.policies,profile:v.profile};if(reason)params.reason=reason;
      return [{intent:'admin.repos.set_profile',target:group?'group:'+group.group_id:which.repository,params:params}];},done:'The policy profile was assigned.'});
}
function changeRetry(rule){
  const view=policiesView();
  openAction({title:'Change the retry rule for '+rule.failure_class,intro:'Now: '+rule.action+', up to '+rule.max_retries+' time(s)'+(rule.delays.length?', waiting '+rule.delays.join(', ')+' seconds':'')+'. The newest rule is read when work fails, so a change also reaches work that already started. More retries, or an action other than asking a person or failing, is listed as a weaker rule.',
    fields:[{key:'max_retries',label:'Automatic retries a task may have, counting failures of every kind (a whole number; used with RETRY and DEFER)',kind:'text',value:String(rule.max_retries)},{key:'delays',label:'Seconds to wait before each retry (comma separated)',kind:'text',value:rule.delays.join(', '),optional:true},
      {key:'action',label:'What happens on this kind of failure (RETRY and DEFER try again until the task has had that many retries, then it fails)',kind:'select',value:rule.action,options:view.flags.actions.map(name=>({value:name,label:name}))}],
    requests:v=>{
      const params={based_on:view.versions.retry};
      const count=wholeNumber(v.max_retries,'Retries',0);if(count!==rule.max_retries)params.max_retries=count;
      const delays=String(v.delays||'').split(',').map(part=>part.trim()).filter(Boolean).map(part=>wholeNumber(part,'A delay',0));
      if(delays.join(',')!==rule.delays.join(','))params.delays=delays;
      if(v.action!==rule.action)params.action=v.action;
      if(Object.keys(params).length===1)throw new Error('Nothing is different from what it is now.');
      return [{intent:'admin.policy.set_retry',target:rule.failure_class,params:params}];},done:'The retry rule was changed.'});
}
const KEEP='__keep',CLEAR='__clear';
function optionChoice(label,values,clearWords){return {label:label,kind:'select',value:KEEP,optional:true,options:[{value:KEEP,label:'leave as it is'},{value:CLEAR,label:clearWords||'not set'}].concat(values.map(name=>({value:name,label:name})))};}
function chosen(params,key,value){if(value===KEEP||value===undefined||value==='')return;params[key]=value===CLEAR?null:value;}
const REVIEW_REACH='A change of review rules also reaches work that already started and is not yet reviewed: work prepared under a named review policy goes to a person if the review rules for its repository have changed by then, and work prepared under the built-in default is reviewed by the rules in force at that time.';
function changeProfileOptions(profile){
  const view=policiesView();
  openAction({title:'Change the options of '+profile.id,intro:'One option at a time. The minimum qualification is the weakest kind of qualification a capability may hold for this profile\'s work. The operating profile adds allowlists, limits and stricter rules. The review policy says how work is reviewed; none means the built-in default. '+REVIEW_REACH+' Detaching or removing one, or choosing a weaker minimum, lists every rule it weakens.',
    fields:[{key:'what',label:'What to change',kind:'select',value:'min_qualification_kind',options:[{value:'min_qualification_kind',label:'The minimum qualification'},{value:'operating',label:'The operating profile'},{value:'review_policy',label:'The review policy'}]},
      {key:'kind',label:'The minimum qualification (when changing it)',kind:'select',value:profile.min_qualification_kind||view.flags.qualification_kinds[0],options:view.flags.qualification_kinds.map(name=>({value:name,label:name+(profile.min_qualification_kind===name?' (now)':'')}))},
      {key:'operating',label:'The operating profile (when changing it)',kind:'select',value:profile.operating_profile||'',options:[{value:'',label:'none (use no operating profile)'}].concat(view.policies.operating_profiles.map(item=>({value:item.id,label:item.id+(item.id===profile.operating_profile?' (now)':'')})))},
      {key:'review_policy',label:'The review policy (when changing it)',kind:'select',value:profile.review_policy||'',options:[{value:'',label:'none (use the built-in default)'}].concat((view.policies.review_policies||[]).map(item=>({value:item.id,label:item.id+(item.valid?'':' (cannot be used as it is)')+(item.id===profile.review_policy?' (now)':'')})))}],
    requests:v=>{
      const params={based_on:view.versions.policies};
      if(v.what==='operating')params.operating=v.operating===''?null:v.operating;else if(v.what==='review_policy')params.review_policy=v.review_policy===''?null:v.review_policy;else params.min_qualification_kind=v.kind;
      return [{intent:'admin.policy.set_profile_option',target:profile.id,params:params}];},done:'The option was changed. New work and retries use the new version.'});
}
function changeOperatingOptions(entry){
  const view=policiesView();
  openAction({title:'Change the options of '+entry.id,intro:'Leave an option as it is, or choose a value; "not set" removes the option. A weaker choice, or removing one, lists every rule it weakens.',
    fields:[Object.assign({key:'minimum_review'},optionChoice('The minimum review'+(entry.review_mode?' (now '+entry.review_mode+')':' (not set)'),view.flags.review_modes)),
      Object.assign({key:'verification_depth'},optionChoice('The verification depth'+(entry.verification?' (now '+entry.verification+')':' (not set)'),view.flags.verification_depths)),
      Object.assign({key:'min_qualification_kind'},optionChoice('The minimum qualification'+(entry.min_qualification_kind?' (now '+entry.min_qualification_kind+')':' (not set)'),view.flags.qualification_kinds))],
    requests:v=>{
      const params={based_on:view.versions.policies};
      ['minimum_review','verification_depth','min_qualification_kind'].forEach(key=>chosen(params,key,v[key]));
      if(Object.keys(params).length===1)throw new Error('Choose at least one option to change.');
      return [{intent:'admin.policy.set_operating_option',target:entry.id,params:params}];},done:'The options were changed. New work and retries use the new version.'});
}
function changeOperatingRetry(entry){
  const view=policiesView();
  const rules=Object.keys(entry.retry||{}).map(name=>name+': '+entry.retry[name].action+(entry.retry[name].max_retries!==undefined?', up to '+entry.retry[name].max_retries+' time(s)':'')).join('; ')||'none';
  openAction({title:'Retry rules of '+entry.id,intro:'Rules of this operating profile replace the shared retry rule for one kind of failure, and can only make it stricter. Its rules now: '+rules+'. The change is checked against the shared rules in the preview.',
    fields:[{key:'failure_class',label:'The kind of failure',kind:'select',value:view.flags.failure_classes[0],options:view.flags.failure_classes.map(name=>({value:name,label:name+(entry.retry&&entry.retry[name]?' (has a rule)':'')}))},
      {key:'how',label:'What to do',kind:'select',value:'set',options:[{value:'set',label:'Add or change the rule'},{value:'remove',label:'Remove the rule (the shared rule applies)'}]},
      {key:'max_retries',label:'Automatic retries a task may have, counting failures of every kind (a whole number; empty to leave as it is)',kind:'text',value:'',optional:true},
      {key:'action',label:'What happens on this kind of failure (the more cautious of this and the shared rule applies)',kind:'select',value:KEEP,optional:true,options:[{value:KEEP,label:'leave as it is'}].concat(view.flags.actions.map(name=>({value:name,label:name})))}],
    requests:v=>{
      const params={based_on:view.versions.policies,operating:entry.id};
      if(v.how==='remove')params.remove=true;
      else{
        if(String(v.max_retries||'').trim()!=='')params.max_retries=wholeNumber(v.max_retries,'Retries',0);
        if(v.action!==KEEP&&v.action)params.action=v.action;
        if(Object.keys(params).length===2)throw new Error('Say the retries or the action.');
      }
      return [{intent:'admin.policy.set_retry',target:v.failure_class,params:params}];},done:'The retry rule was changed. New work and retries use the new version.'});
}
function ruleWords(rule){
  const parts=[rule.mode];
  parts.push(rule.risk?'for '+rule.risk.join(', ')+' risk':'for any risk');
  if(rule.task_kinds)parts.push('task kinds '+rule.task_kinds.join(', '));
  if(rule.repositories)parts.push('repositories '+rule.repositories.join(', '));
  if(rule.max_changed_files!==null&&rule.max_changed_files!==undefined)parts.push('up to '+rule.max_changed_files+' changed files');
  if(rule.max_changed_bytes!==null&&rule.max_changed_bytes!==undefined)parts.push('up to '+rule.max_changed_bytes+' changed bytes');
  if(rule.reviewer_role)parts.push('reviewer role '+rule.reviewer_role+(rule.min_tier?', at least tier '+rule.min_tier:''));
  return parts.join('; ');
}
function createReviewPolicy(){
  const view=policiesView();
  openAction({title:'Create a review policy',intro:'A review policy says, by risk and kind of work, how a change is reviewed. A new one does nothing until a policy profile names it. With no copy it starts with the built-in default\'s rule; you then add or change rules.',
    fields:[{key:'id',label:'A short id (for example example-review)',kind:'text'},
      {key:'copy',label:'Start from',kind:'select',value:'',options:[{value:'',label:'the built-in default\'s rule'}].concat((view.policies.review_policies||[]).map(item=>({value:item.id,label:'a copy of '+item.id})))}],
    requests:v=>[{intent:'admin.policy.create_review_policy',target:String(v.id||''),params:Object.assign({based_on:view.versions.policies},v.copy?{copy:v.copy}:{})}],done:'The review policy was created. Change its rules, then give a policy profile its name.'});
}
function deleteReviewPolicy(policy){
  const view=policiesView();
  openAction({title:'Delete the review policy '+policy.id,intro:'A review policy that a policy profile uses cannot be deleted. Its history stays in the earlier versions.',
    requests:()=>[{intent:'admin.policy.delete_review_policy',target:policy.id,params:{based_on:view.versions.policies}}],done:'The review policy was deleted.'});
}
function listOrNull(text,what,upper){
  const value=String(text||'').trim();
  if(value==='')return undefined;
  if(value.toLowerCase()==='any')return null;
  const list=value.split(',').map(part=>part.trim()).filter(Boolean);
  if(!list.length)throw new Error(what+': type names separated by commas, or any.');
  return upper?list.map(part=>part.toUpperCase()):list;
}
function numberOrNull(text,what){
  const value=String(text||'').trim();
  if(value==='')return undefined;
  if(value.toLowerCase()==='any')return null;
  return wholeNumber(value,what,0);
}
function changeReviewRule(policy){
  const view=policiesView();
  const flags=view.flags;
  const rules=policy.rules.map(rule=>rule.rule_id+' (position '+rule.position+')').join(', ')||'none';
  openAction({title:'Add or change a rule of '+policy.id,intro:'Rules are tried in order; the first whose conditions match decides the review. Its rules now: '+rules+'. Type an existing rule id to change it, or a new id to add one (then choose its mode). Leave a box empty to leave it as it is; type "any" to drop a condition. '+REVIEW_REACH+' A weaker rule is listed in the preview.',
    fields:[{key:'rule_id',label:'The rule id (for example example-high-risk)',kind:'text'},
      {key:'position',label:'Position (a whole number from 1; empty to leave or put it last)',kind:'text',optional:true,value:''},
      Object.assign({key:'mode'},optionChoice('The review mode (needed for a new rule)',flags.review_modes,'leave as it is')),
      {key:'risk',label:'Risk levels it covers, comma separated ('+flags.review_risks.join(', ')+'; any for all). These rules never review a HIGH or CRITICAL change automatically: a person decides on it, whatever a rule says.',kind:'text',optional:true,value:''},
      {key:'task_kinds',label:'Kinds of work it covers, comma separated (any for all)',kind:'text',optional:true,value:''},
      {key:'repositories',label:'Repositories it covers, comma separated (any for all)',kind:'text',optional:true,value:''},
      {key:'max_changed_files',label:'At most this many changed files (any for no limit)',kind:'text',optional:true,value:''},
      {key:'max_changed_bytes',label:'At most this many changed bytes (any for no limit)',kind:'text',optional:true,value:''},
      Object.assign({key:'reviewer_role'},optionChoice('The reviewer role',flags.review_roles,'leave as it is')),
      Object.assign({key:'min_tier'},optionChoice('The reviewer\'s minimum tier',flags.review_tiers,'no minimum'))],
    requests:v=>{
      const id=String(v.rule_id||'').trim();if(!id)throw new Error('Type the rule id.');
      const params={based_on:view.versions.policies,rule_id:id};
      if(v.mode!==KEEP&&v.mode&&v.mode!==CLEAR)params.mode=v.mode;
      const position=String(v.position||'').trim();if(position!=='')params.position=wholeNumber(position,'The position',1);
      [['risk',listOrNull(v.risk,'Risk levels',true)],['task_kinds',listOrNull(v.task_kinds,'Kinds of work')],['repositories',listOrNull(v.repositories,'Repositories')],
        ['max_changed_files',numberOrNull(v.max_changed_files,'The file limit')],['max_changed_bytes',numberOrNull(v.max_changed_bytes,'The byte limit')]].forEach(pair=>{if(pair[1]!==undefined)params[pair[0]]=pair[1];});
      if(v.reviewer_role!==KEEP&&v.reviewer_role&&v.reviewer_role!==CLEAR)params.reviewer_role=v.reviewer_role;
      chosen(params,'min_tier',v.min_tier);
      if(Object.keys(params).length===2)throw new Error('Say what to add or change in the rule.');
      return [{intent:'admin.policy.set_review_rule',target:policy.id,params:params}];},done:'The rule was changed. New work and retries use the new version.'});
}
function removeReviewRule(policy){
  const view=policiesView();
  openAction({title:'Remove a rule of '+policy.id,intro:'The rule stops applying; new work it covered falls to the next rule that matches, and a policy with no matching rule uses the controller\'s safe fallback. '+REVIEW_REACH+' The preview says what changes.',
    fields:[{key:'rule_id',label:'Which rule',kind:'select',value:(policy.rules[0]||{}).rule_id||'',options:policy.rules.map(rule=>({value:rule.rule_id,label:rule.rule_id+' (position '+rule.position+')'}))}],
    requests:v=>{if(!v.rule_id)throw new Error('This review policy has no rule to remove.');return [{intent:'admin.policy.set_review_rule',target:policy.id,params:{based_on:view.versions.policies,rule_id:v.rule_id,remove:true}}];},done:'The rule was removed.'});
}
function passwordProofFields(){return [{key:'password',label:'Your password (to confirm that it is you)',kind:'secret',optional:true,proof:true},{key:'code',label:'Your authenticator code (if you use one)',aloneLabel:'Your authenticator code, to confirm that it is you',kind:'secret',optional:true,proof:true}];}
const CHECK_INTRO=f=>'Only the check\'s name is shown here; the program and its arguments are never sent to this page, so type them again. Selecting Review asks the controller what would change; then type your '+factorWords(f,'password or authenticator code','password','authenticator code')+' and confirm. The proof works once, for this change only.';
function checkArgv(v){
  const program=String(v.program||'').trim();if(!program)throw new Error('Type the program to run, for example /usr/bin/example-tool.');
  const args=String(v.args||'').split(/\r?\n/).map(line=>line.trim()).filter(Boolean);
  return [program].concat(args);
}
function checkSheet(title,intro,fields,target,remove,done){
  const view=policiesView();
  openAction({title:title,intro:f=>intro+' '+CHECK_INTRO(f),stepUp:'policy.set_check',again:f=>'Select Review again, then type your '+factorWords(f,'password or code','password','code')+' again.',
    fields:fields.concat(passwordProofFields()),
    requests:v=>{const params={based_on:view.versions.policies};if(remove)params.remove=true;else params.argv=checkArgv(v);const id=typeof target==='function'?target(v):target;return [{intent:'admin.policy.set_check',target:id,params:params}];},done:done});
}
function addCheck(){
  const view=policiesView();
  const repos=(view.repositories||[]).map(entry=>entry.repository_id);
  if(!repos.length){said('Register a repository first: a check belongs to one registered repository.');return;}
  checkSheet('Add a check','A check is a program the controller runs against one repository\'s work. Its name is the repository id, a slash and a short name.',
    [{key:'repository',label:'The repository it runs for',kind:'select',value:repos[0],options:repos.map(name=>({value:name,label:name}))},{key:'name',label:'The check\'s short name (for example lint)',kind:'text'},
      {key:'program',label:'The program (a full path)',kind:'text'},{key:'args',label:'Its arguments, one per line (empty for none)',kind:'textarea',optional:true,rows:3,value:''}],
    v=>{const name=String(v.name||'').trim();if(!name)throw new Error('Type the check\'s short name.');return v.repository+'/'+name;},false,'The check was added. New work and retries use the new version.');
}
function changeCheck(check){
  checkSheet('Change the check '+check.name,'Type the program and its arguments as they should be from now on; the old ones are replaced.',
    [{key:'program',label:'The program (a full path)',kind:'text'},{key:'args',label:'Its arguments, one per line (empty for none)',kind:'textarea',optional:true,rows:3,value:''}],check.name,false,'The check was changed. New work and retries use the new version.');
}
function removeCheck(check){
  checkSheet('Remove the check '+check.name,'The check stops running. A repository whose verification needs it is held until it is added again.',[],check.name,true,'The check was removed. New work and retries use the new version.');
}
function renderChecks(target,view){
  const rows=view.policies.checks||[];
  const unbound=rows.filter(row=>!row.bound).length;
  const item=infoCard('Checks','the checks','The programs the controller runs to verify a repository\'s work. Each belongs to one registered repository. Only names are shown; a program is changed by typing it again, and each change asks you to confirm that it is you again.',plural(rows.length,'check','checks')+(unbound?' · '+unbound+' need a repository name':''),{level:unbound?'amber':''});
  rows.forEach(row=>{
    const line=el('div','buttons');
    line.append(el('p','',row.name+(row.bound?' (for '+row.repository+')':' - needs its repository name')+(row.runs===false?' - will not run':'')));
    if(row.bound)line.append(action('Change',()=>changeCheck(row),true));
    line.append(action('Remove',()=>removeCheck(row),true));
    item.append(line);
    if(row.runs===false)item.append(el('p','warning','This check will not run because its program is not owned by root under /usr. '+(row.bound?'Choose Change and type such a program, or choose Remove.':'Add it again with such a program (the steps below), then Remove this entry.')));
    if(!row.bound)item.append(el('p','warning','This check was approved before checks named their repository, so verification of the matching repository is held. Step 1: choose Add a check and '+(row.suggested_id?'add it again as '+row.suggested_id+' (the repository, a slash, the same short name)':'add it again as <repository>/<name> (the repository, a slash, the same short name)')+'. Step 2: Remove this old entry.'));
  });
  if(!rows.length)item.append(el('p','empty','No checks are set.'));
  const row=buttonRow();row.append(action('Add a check',addCheck,true));item.append(row);
  mount(target,item);
}
function flagWords(map){return Object.keys(map||{}).filter(name=>map[name]===true).join(', ')||'none';}
function renderPolicies(){
  begin('policies');const target=$('policies');target.replaceChildren();
  const view=policiesView();
  if(!view)say('policies','not available','amber');
  else if(!view.readable)say('policies','could not be read: no new work is started under them','amber');
  else{const unusable=view.policies.profiles.filter(profile=>!profile.valid).length;say('policies','policies version '+view.policies.version+' · '+plural(view.policies.profiles.length,'profile','profiles')+(unusable?' · '+unusable+' cannot be used as they are':''),unusable?'amber':'');}
  $('policies-operating').hidden=!view||!view.readable;
  if(!view){target.append(el('p','empty','The policies are not available.'));return;}
  if(!view.readable){target.append(el('p','warning',view.problem||'The policies could not be read, so no new work is started under them.'));return;}
  const summary=infoCard('Enforced','the policy versions','A new version applies to new work, and a retry also takes it. Work that already started keeps the policy it was judged under, with exceptions. The shared retry rules: when work fails, their newest version decides what happens, also for work that already started. Review rules also reach work that is not yet reviewed (see Review policies below). Capacity pools are checked each time work takes a slot, also for work that already started.','version '+view.policies.version);
  const policies=view.policies;
  summary.append(el('p','','Policies: version '+policies.version+', changed '+when(policies.changed_at,true)+' by '+policies.changed_by+' ('+policies.source+'): '+policies.reason));
  summary.append(el('p','quiet','Retry rules: version '+view.retry.version+'. Capacity pools: version '+view.versions.capacity+'.'));
  const only=view.workstation_only||{};
  summary.append(el('p','quiet','Only the workstation can: grant '+(only.authority_flags||[]).join(', ')+'; turn off human approval of high-risk work; or create or assign a profile that does any of these. At the workstation: '+only.set+', '+only.import+'. The commands the controller runs as checks are changed on the Checks card below, after you confirm that it is you.'));
  summary.append(el('p','quiet','To import a policy file (policies, retry rules or capacity), run this at the workstation: forgecommand policy import policies.json'));
  summary.append(el('p','quiet','Checks the controller runs (names only): '+nameList(policies.check_names)+'.'));
  mount(target,summary);
  policies.profiles.forEach(profile=>{
    const item=card('Policy profile '+profile.id,profile.valid?(profile.repositories.length?'used by '+plural(profile.repositories.length,'repository','repositories'):'used by no repository'):'cannot be used as it is: fix it first',{level:profile.valid?'':'amber'});
    item.append(el('p','','Requires: '+flagWords(profile.requirements)+'. Grants: '+flagWords(profile.permissions)+'.'));
    item.append(el('p','quiet',(profile.operating_profile?'Uses the operating profile '+profile.operating_profile+'. ':'No operating profile. ')+'Used by '+(profile.repositories.length?profile.repositories.join(', '):'no repository')+'.'+(profile.valid?'':' It cannot be used as it is: fix it first.')));
    item.append(el('p','quiet','Minimum qualification: '+(profile.min_qualification_kind||'not set')+'. Review policy: '+(profile.review_policy||'the built-in default')+'.'));
    if(profile.gate)item.append(el('p',profile.gate.valid?'':'warning','Assessment gate: '+profile.gate.words+'.'+(profile.gate.note?' '+profile.gate.note:'')));
    const row=buttonRow();
    row.append(action('Change a flag',()=>changeFlag(profile.id,'policy'),true),action('Change the gate',()=>changeGate(profile),true),action('Change options',()=>changeProfileOptions(profile),true),action('Copy as a new profile',()=>copyProfile(profile.id,'policy'),true));
    if(!profile.repositories.length)row.append(action('Delete',()=>deleteProfile(profile.id,'policy'),true));
    item.append(row);mount(target,item);
  });
  policies.operating_profiles.forEach(entry=>{
    const item=card('Operating profile '+entry.id,entry.valid?(entry.used_by.length?'used by '+plural(entry.used_by.length,'policy profile','policy profiles'):'used by no policy profile'):'cannot be used as it is: fix it first',{level:entry.valid?'':'amber'});
    item.append(el('p','','Allowed: '+(Object.keys(entry.allowlists).map(name=>name+' '+nameList(entry.allowlists[name])).join('; ')||'no allowlist')+'. Limits: '+(Object.keys(entry.limits).map(name=>name+' '+entry.limits[name]).join(', ')||'none')+'.'));
    item.append(el('p','quiet','Requires: '+flagWords(entry.requirements)+'. Used by '+(entry.used_by.length?entry.used_by.join(', '):'no policy profile')+'.'));
    item.append(el('p','quiet','Minimum review: '+(entry.review_mode||'not set')+'. Verification depth: '+(entry.verification||'not set')+'. Minimum qualification: '+(entry.min_qualification_kind||'not set')+'. Retry rules: '+(Object.keys(entry.retry||{}).map(name=>name+' '+entry.retry[name].action).join(', ')||'none')+'.'));
    const row=buttonRow();
    row.append(action('Change an allowlist',()=>changeAllowlist(entry),true),action('Change a limit',()=>changeLimit(entry),true),action('Change a flag',()=>changeFlag(entry.id,'operating'),true),action('Change options',()=>changeOperatingOptions(entry),true),action('Retry rules',()=>changeOperatingRetry(entry),true),action('Copy as a new profile',()=>copyProfile(entry.id,'operating'),true));
    if(!entry.used_by.length)row.append(action('Delete',()=>deleteProfile(entry.id,'operating'),true));
    item.append(row);mount(target,item);
  });
  const reviews=policies.review_policies||[];
  const reviewIntro=infoCard('Review policies','the review policies','A review policy says, by risk and kind of work, how a change is reviewed. A policy profile names one, or uses the built-in default. '+REVIEW_REACH,plural(reviews.length,'review policy','review policies'));
  reviewIntro.append((()=>{const row=buttonRow();row.append(action('Create a review policy',createReviewPolicy,true));return row;})());
  mount(target,reviewIntro);
  reviews.forEach(policy=>{
    const item=card('Review policy '+policy.id,policy.valid?(policy.used_by.length?'used by '+plural(policy.used_by.length,'policy profile','policy profiles'):'used by no policy profile'):'cannot be used as it is: fix it first',{level:policy.valid?'':'amber'});
    item.append(el('p','quiet','Version '+(policy.version||'unknown')+(policy.valid?', valid':', not valid')+'. Used by '+(policy.used_by.length?policy.used_by.join(', '):'no policy profile')+'.'));
    policy.rules.forEach(rule=>item.append(el('p','',rule.position+'. '+rule.rule_id+': '+ruleWords(rule)+'.')));
    if(!policy.rules.length)item.append(el('p','empty','No rules can be shown.'));
    const row=buttonRow();
    row.append(action('Add or change a rule',()=>changeReviewRule(policy),true));
    if(policy.rules.length)row.append(action('Remove a rule',()=>removeReviewRule(policy),true));
    if(!policy.used_by.length)row.append(action('Delete',()=>deleteReviewPolicy(policy),true));
    item.append(row);mount(target,item);
  });
  renderChecks(target,view);
  const retry=infoCard('Retry rules','the retry rules','What happens, by kind of failure, when work fails: try again, wait and try again, stop, or ask a person. Retries are counted for the whole task, whatever kind of failure caused them.',plural(view.retry.rules.length,'rule','rules'));
  view.retry.rules.forEach(rule=>{
    const line=el('div','buttons');
    line.append(el('p','',rule.failure_class+': '+rule.action+', up to '+rule.max_retries+' time(s)'+(rule.delays.length?', waiting '+rule.delays.join(', ')+' s':'')));
    line.append(action('Change',()=>changeRetry(rule),true));retry.append(line);
  });
  mount(target,retry);
  const repos=card('Which policy profile each repository uses',plural((view.repositories||[]).length,'repository','repositories'));
  (view.repositories||[]).forEach(entry=>{
    const line=el('div','buttons');
    const through=entry.assignment&&entry.assignment.via_group?' (assigned through the group '+entry.assignment.via_group+')':entry.assignment?' (assigned '+when(entry.assignment.assigned_at,true)+' by '+entry.assignment.assigned_by+')':'';
    line.append(el('p','',entry.repository_id+': '+entry.profile+through));
    line.append(action('Change',()=>assignProfile({repository:entry.repository_id,profile:entry.profile}),true));repos.append(line);
  });
  if(!(view.repositories||[]).length)repos.append(el('p','empty','There are no repositories yet.'));
  mount(target,repos);
  const history=card('History',plural(Math.min(10,(view.history||[]).length),'version','versions'));
  history.append(el('p','quiet','Versions of the policies, the retry rules and the capacity pools, newest first. Giving a repository a profile makes no new version, so it is not listed here.'));
  (view.history||[]).slice(0,10).forEach(entry=>{
    const names={policies:'Policies',retry:'Retry rules',capacity:'Capacity pools'};
    history.append(el('p','',names[entry.document]+' version '+entry.version+', '+when(entry.changed_at,true)+' by '+entry.changed_by+' ('+entry.source+'): '+entry.reason));
    (entry.changes||[]).slice(0,4).forEach(line=>history.append(el('p','quiet','    '+line)));
  });
  mount(target,history);
}

/* ---- limits ---- */
function ON_UNKNOWN_FIELD(value){return {key:'on_unknown',label:'When a claim\'s group is unknown',kind:'select',value:value,options:[{value:'refuse',label:'Refuse the claim (safe)'},{value:'match',label:'Count it in this pool anyway'}]};}
function poolUnit(pool){return pool.limit===1&&pool.unit==='slots'?'slot':pool.unit;}
function setPool(pool){
  const view=limitsView();
  openAction({title:'Change the limit of the pool '+pool.pool_id,intro:'The pool limits '+pool.words+' to '+pool.limit+' '+poolUnit(pool)+' at a time. Raising it is listed as a weaker rule. It applies to the next claim; work that is running keeps running.',
    fields:[{key:'limit',label:'New limit (a whole number)',kind:'text',value:String(pool.limit)},ON_UNKNOWN_FIELD(pool.on_unknown||'refuse')],
    requests:v=>{const params={based_on:view.version,limit:wholeNumber(v.limit,'A limit',0)};if(v.on_unknown!==(pool.on_unknown||'refuse'))params.on_unknown=v.on_unknown;
      return [{intent:'admin.limits.set_pool',target:pool.pool_id,params:params}];},done:'The pool was changed.'});
}
function addPool(){
  const view=limitsView();
  openAction({title:'Add a capacity pool',intro:'A pool limits how many slots the work it matches may use together: all work, one repository\'s work, or the work of a group\'s current members (read fresh at every claim).',
    fields:[{key:'id',label:'A short id (for example example-pool)',kind:'text'},
      {key:'scope',label:'What it limits',kind:'select',value:'all',options:[{value:'all',label:'All work'},{value:'repository',label:'One repository'},{value:'group',label:'A group\'s current members together'}]},
      {key:'repository',label:'The repository (for one repository)',kind:'select',value:'',options:view.repositories.map(name=>({value:name,label:name})),optional:true},
      {key:'group',label:'The group (for a group)',kind:'select',value:'',options:view.groups.map(name=>({value:name,label:name})),optional:true},
      {key:'limit',label:'Slots at a time (a whole number)',kind:'text',value:'1'},ON_UNKNOWN_FIELD('refuse')],
    requests:v=>{
      const params={based_on:view.version,scope:v.scope,on_unknown:v.on_unknown,limit:wholeNumber(v.limit,'A limit',0)};
      if(v.scope==='repository'){if(!v.repository)throw new Error('Choose the repository.');params.value=v.repository;}
      if(v.scope==='group'){if(!v.group)throw new Error('Choose the group.');params.value=v.group;}
      return [{intent:'admin.limits.set_pool',target:String(v.id||''),params:params}];},done:'The pool was added. It applies to the next claim.'});
}
function renderLimits(){
  begin('limits');const target=$('limits');target.replaceChildren();
  const view=limitsView();
  if(!view)say('limits','not available','amber');
  else if(!view.readable)say('limits','could not be read','amber');
  else say('limits',view.pools.length?plural(view.pools.length,'pool','pools'):'no pools: other limits still apply');
  $('limits-add').hidden=!view||!view.readable;
  if(!view){target.append(el('p','empty','The limits are not available.'));return;}
  if(!view.readable){target.append(el('p','warning',view.problem||'The limits could not be read.'));return;}
  const intro=infoCard('Capacity pools','capacity pools',view.words,'version '+view.version);
  intro.append(el('p','',view.pools.length?plural(view.pools.length,'pool','pools')+' (version '+view.version+', changed '+when(view.changed_at,true)+' by '+view.changed_by+').':'There are no pools. The worker limit, each machine\'s concurrency and each model server\'s own slots still limit how much runs at once.'));
  mount(target,intro);
  view.pools.forEach(pool=>{
    const item=card(pool.pool_id,'at most '+pool.limit+' '+poolUnit(pool)+(pool.in_use!==null&&pool.in_use!==undefined?' ('+pool.in_use+' in use)':''));
    item.append(el('p','','At most '+pool.limit+' '+poolUnit(pool)+' for '+pool.words+(pool.in_use!==null&&pool.in_use!==undefined?' ('+pool.in_use+' in use)':'')+'.'));
    const row=buttonRow();
    row.append(action('Change the limit',()=>setPool(pool),true),action('Remove',()=>openAction({title:'Remove the pool '+pool.pool_id,intro:view.pools.length>1?'This pool no longer limits that work together. The remaining pools and the worker limit still apply to it. This is listed as a weaker rule.':'No pool limits that work together any more. The worker limit and each model\'s slots still apply. This is listed as a weaker rule.',
      requests:()=>[{intent:'admin.limits.remove_pool',target:pool.pool_id,params:{based_on:view.version}}],done:'The pool was removed.'}),true));
    item.append(row);mount(target,item);
  });
  const fixed=card('Limits changed elsewhere','no buttons on this card');
  const info=view.read_only||{};
  fixed.append(el('p','','Worker limit: '+(info.worker_limit===undefined?'not known':info.worker_limit)+'. Model server slots: '+(info.inference_slots===undefined?'not known':info.inference_slots)+'.'));
  (info.machines||[]).forEach(machine=>fixed.append(el('p','quiet','Machine '+machine.machine_id+': '+machine.configured_concurrency+' at a time.')));
  [(info.how_to_change||{}).worker_limit,(info.how_to_change||{}).inference_slots,(info.how_to_change||{}).machine_concurrency].forEach(words=>{if(words)fixed.append(el('p','quiet',words));});
  mount(target,fixed);
}

/* ---- sign-in with an identity provider (Stage 17a.5) ---- */
/* Where the client secret is sent (the provider's address, the client id, where the secret is read from, the private CA file) is set only at the workstation command line; this page changes the rest. */
const PROVIDER_FIELDS=[['label','Button label, for example Example ID'],['admin_groups','Groups that become Admin (comma separated, exact names)'],['operator_groups','Groups that become Operator (comma separated, exact names)'],
  ['groups_claim','Claim that holds the groups (default groups)'],['scopes','Scopes (comma separated; default openid, email, profile, groups)'],
  ['extra_hosts','Extra hosts the controller may contact (comma separated, only if the provider uses more than one)']];
function providerConfig(){const view=A.overview&&A.overview.sign_in_provider;return view&&view.config?view.config:null;}
function providerFields(){
  const current=providerConfig()||{};
  return PROVIDER_FIELDS.map(entry=>{const value=current[entry[0]];return {key:entry[0],label:entry[1],kind:'text',value:Array.isArray(value)?value.join(', '):(value||'')};});
}
function providerParams(values){
  const params={};
  PROVIDER_FIELDS.forEach(entry=>{
    const key=entry[0],text=String(values[key]||'').trim();
    if(!text)return;
    params[key]=['admin_groups','operator_groups','scopes','extra_hosts'].indexOf(key)!==-1?text.split(',').map(part=>part.trim()).filter(Boolean):text;
  });
  return params;
}
function renderProvider(){
  begin('provider');const target=$('provider');target.replaceChildren();
  const view=(A.overview&&A.overview.sign_in_provider)||null;
  if(!view)say('provider','not available','amber');
  else if(!view.readable)say('provider','settings could not be read: sign-in with an identity provider is off','amber');
  else say('provider',view.configured?'on: '+view.config.label:'off');
  const cloud=(A.overview&&A.overview.cloud)||null;
  $('provider-set').hidden=!view||!view.configured;$('provider-test').hidden=!view||!view.configured;$('provider-off').hidden=!view||!view.configured;
  if(!view){target.append(el('p','empty','The sign-in settings are not available.'));return;}
  $('provider-set').textContent='Change';
  const summary=card('Identity provider',!view.readable?'settings could not be read':view.configured?'on':'off',{level:view.readable?'':'amber'});
  if(!view.readable)summary.append(el('p','warning','The stored settings could not be read, so sign-in with an identity provider is off.'));
  else if(!view.configured)summary.append(el('p','','Off. People sign in with a password or an access token. Nothing about an identity provider is assumed.'));
  else{
    const config=view.config;
    summary.append(el('p','','On: the sign-in page shows "Sign in with '+config.label+'" · '+plural(view.people||0,'person has','people have')+' signed in through it.'));
    summary.append(el('p','quiet','Provider: '+config.issuer+' · the client secret is never stored or shown'));
    summary.append(el('p','quiet','Admin groups: '+(config.admin_groups.join(', ')||'none')+' · Operator groups: '+(config.operator_groups.join(', ')||'none')+'. People in neither are refused; the role is taken from the groups at every sign-in.'));
  }
  const addresses=(view.redirect_addresses&&view.redirect_addresses.length)?view.redirect_addresses:(view.redirect_address?[view.redirect_address]:[]);
  summary.append(el('p','quiet',addresses.length?'Register '+(addresses.length===1?'this return address':'these return addresses')+' with the provider: '+addresses.join(', '):'The provider needs the address of the pages as a return address (/sign-in). It is known once the listener is started with that address.'));
  summary.append(el('p','quiet','Password and access-token sign-in keep working either way. The provider\'s address, the client id, where the client secret is read from and a private CA file are set only at the workstation ('+(view.command||'forgecommand sign-in oidc configure')+'), because they decide where the secret is sent; this page changes the button, the groups, the scopes and the extra hosts.'));
  if(view.readable&&view.configured)summary.append(techBlock('admin:provider',[['Client id',view.config.client_id],['Client secret read from',view.config.client_secret_source]]));
  mount(target,summary);
}
function setUpProvider(){
  const version=(A.overview&&A.overview.sign_in_provider&&A.overview.sign_in_provider.version)||0;
  openAction({title:'Change sign-in with the identity provider',intro:'The controller tests the result (it reads the client secret, fetches the provider\'s settings over TLS and checks that the provider accepts this client) and saves it only if the test passes. The provider\'s address and the client secret are not changed here.',
    fields:providerFields(),requests:v=>[{intent:'admin.signin.set_oidc',target:'sign_in',params:Object.assign(providerParams(v),{based_on:version})}],done:'Sign-in with the identity provider is saved. The sign-in page now shows its button.'});
}
function testProvider(){
  openAction({title:'Test sign-in with the identity provider',intro:'This changes nothing. It checks the settings below: the client secret can be read, the provider answers over TLS, and it accepts this client.',
    fields:providerFields(),requests:v=>[{intent:'admin.signin.test_oidc',target:'sign_in',params:providerParams(v)}],
    done:outcomes=>{const result=(outcomes[0]&&outcomes[0].result)||{};return (result.ok?'The test passed. ':'The test did not pass. ')+(result.summary||'')+' '+((result.steps||[]).map(step=>(step.ok?'OK: ':'Problem: ')+step.name+' - '+step.message).join(' · '));}});
}
function turnOffProvider(){
  const version=(A.overview&&A.overview.sign_in_provider&&A.overview.sign_in_provider.version)||0;
  openAction({title:'Turn off sign-in with the identity provider',requests:()=>[{intent:'admin.signin.disable_oidc',target:'sign_in',params:{based_on:version}}],done:'Sign-in with the identity provider is off. Everyone who signed in through it is signed out.'});
}
/* F-065: with nothing to choose, say so in words; never open a form with an empty list and a "Choose at least one" error. */
function cloudNothing(title,message){
  closeSheet(false);
  A.sheet={spec:{title:title},key:null,previews:[],busy:false,reviewed:false,fields:[],trigger:document.activeElement||null};
  $('admin-sheet-title').textContent=title;$('admin-sheet-intro').textContent=message;
  $('admin-fields').replaceChildren();$('admin-sheet-body').replaceChildren();clearSheetError();
  $('admin-confirm').textContent='Confirm';$('admin-confirm').disabled=true;$('admin-review').hidden=true;
  $('admin-sheet').hidden=false;
  modalOn($('admin-sheet'),restore=>closeSheet(restore));
  $('admin-sheet-title').focus();
}
function cloudBulk(grant){
  const list=((A.overview&&A.overview.cloud&&A.overview.cloud.repositories)||[]).filter(repo=>repo.granted!==grant);
  if(!list.length){
    cloudNothing(grant?'Grant cloud access to repositories':'Make repositories local-only',grant?'Every registered repository already has cloud access. New projects get it when their request is submitted with cloud planning selected.':'No registered repository has cloud access, so there is nothing to make local-only.');
    return;
  }
  openAction({title:grant?'Grant cloud access to repositories':'Make repositories local-only',intro:grant?'The repositories you choose may use cloud connections while they are on. Nothing else changes.':'The repositories you choose go back to the local route, or a person. A security assessment already running on its service keeps going: this machine still checks on it and collects its result, and a person can still stop it. No request body or project data is sent: the version check and the status or report read carry the run\'s id and the stored key. Nothing new is sent. Turning cloud connections off for everyone, or the air-gapped lock, stops that too.',
    fields:[{key:'repositories',label:'Repositories',kind:'checkboxes',options:list.map(repo=>({value:repo.repository_id,label:repo.repository_id+': '+repo.words}))}],
    requests:v=>{if(!v.repositories.length)throw new Error('Choose at least one repository.');return [{intent:grant?'cloud.grant':'cloud.revoke',target:'cloud',params:{repositories:v.repositories}}];},
    done:grant?'The repositories were granted cloud access.':'The repositories are local-only.'});
}

function renderSignIns(){
  begin('signins');const target=$('signins');target.replaceChildren();
  const rows=(A.overview&&A.overview.sign_in_activity)||[];
  const refused=rows.filter(row=>row.result==='refused').length;
  say('signins',rows.length?plural(rows.length,'recent entry','recent entries')+(refused?' · '+refused+' refused':' · no refusals'):'no sign-in activity yet',refused?'amber':'');
  if(!rows.length)target.append(el('p','empty','No sign-in activity has been recorded yet.'));
  rows.forEach(row=>{
    const item=el('div','item');
    const who=[row.account,row.device?'from '+row.device:null,row.address?'at '+row.address:null].filter(Boolean).join(' ');
    item.append(el('p','',when(row.at)+' · '+row.what+(who?' · '+who:'')+(row.reason?' · '+row.reason:'')));
    if(row.can_block){
      const buttons=buttonRow();
      buttons.append(action('Block',()=>openAction({title:'Block this sign-in',requests:()=>[{intent:'admin.signin.block',target:String(row.audit_id),params:{}}],done:'Blocked.'}),true));
      item.append(buttons);
    }
    if(Array.isArray(row.technical))item.append(techBlock('admin:signin:'+row.audit_id,row.technical));
    mount(target,item);
  });
}

function renderEmergency(){
  begin('emergency-status');const target=$('emergency-status');target.replaceChildren();
  const status=(A.overview&&A.overview.emergency)||{};
  const unacknowledged=!!(status.set_up&&status.waiting_for_acknowledgement);
  say('emergency-status',!status.set_up?'not set up':unacknowledged?'its last use is not acknowledged: needs an administrator':status.spent?'set up, passphrase spent: replace it before the next use':'set up and ready',unacknowledged||(status.set_up&&status.spent)?'amber':'');
  const item=el('div','item');
  let needs=null;
  if(!status.set_up){
    item.append(el('p','','The emergency administrator is not set up.'));
    item.append(el('p','quiet','Set it up on the workstation: forgecommand admin emergency init'));
  }else{
    item.append(el('p','',status.spent?'Set up. Its passphrase is spent: it was used and must be replaced before the next use (forgecommand admin emergency rotate).':'Set up and ready to use.'));
    item.append(el('p','quiet',status.last_used_at?'Last used '+when(status.last_used_at,true)+'.':'Never used.'));
    if(status.waiting_for_acknowledgement){
      needs=el('div','needs-you');
      needs.append(el('p','warning','That use has not been acknowledged yet, so Status shows a red notice to everyone. Acknowledge it only when you know who used it and why. If you do not, replace the passphrase on the workstation first (forgecommand admin emergency rotate): that ends an emergency session at once.'));
      const row=buttonRow();
      if(A.mode==='emergency')needs.append(el('p','quiet','The emergency session cannot acknowledge its own use: an administrator does it from their own account, or at the workstation (forgecommand admin emergency acknowledge).'));
      else row.append(action('Acknowledge',()=>openAction({title:'Acknowledge the emergency administrator\'s last use',requests:()=>[{intent:'admin.emergency.acknowledge',target:'emergency',params:{}}],done:'Acknowledged. The red notice is gone; the use stays in the audit trail.'})));
      needs.append(row);item.append(needs);
    }
  }
  mount(target,item);
  if(needs){const outer=panel('emergency-status');if(outer)outer.attention(needs);}   /* waiting for a person: shown under the collapsed header */
}

/* ---- FC-31.9b (FC-31.9 D2, D3, D10): the cards sit in six tabs.  The token and emergency sign-in panels stay above them (they are how you get in) and the tabs appear only where the cards do.  A tab whose cards
   need the person shows how many (a badge, with the same words for a screen reader), so attention is never hidden by choosing another tab.  The tab shown on open is the one the address names (#accounts,
   #projects, #models, #sign-in, #session, or #card-NAME: that card's tab, the card opened and scrolled into view), else the first tab with something that needs you, else Accounts.  Choosing a tab
   records it in the address without a scroll jump.  The page decides nothing here: every tab holds the same cards, with their own collapse and attention strip. ---- */
const TABS=[
  {id:'accounts',cards:['people','devices']},
  {id:'projects',cards:['sharing','groups','cloud','policies','settings','network','agent-setup']},
  {id:'models',cards:['fleet','models','keys','capabilities','assessments','plan-templates','adapters','limits','machines']},
  {id:'sign-in',cards:['provider','signins','emergency-status','certificates']},
  {id:'maintenance',cards:['maint-runners','maint-links','maint-adds']},
  {id:'session',cards:[]}];
const TAB_OF={};TABS.forEach(tab=>tab.cards.forEach(key=>{TAB_OF[key]=tab.id;}));
const TAB_STATE={queued:false,until:0,touched:false};      /* until: the moment the page stops following what needs you; touched: the person has chosen for themselves */
const SETTLE_MS=5000;
function showTab(id,options){
  const opts=options||{};
  if(!TABS.some(tab=>tab.id===id))return;
  TABS.forEach(tab=>{const on=tab.id===id,button=$('atab-'+tab.id),pane=$('apanel-'+tab.id);button.setAttribute('aria-selected',on?'true':'false');button.setAttribute('tabindex',on?'0':'-1');pane.hidden=!on;});
  if(opts.record){try{if(window.history&&typeof window.history.replaceState==='function')window.history.replaceState(null,'','#'+id);}catch(error){}}   /* the address follows the choice; replaceState never scrolls */
  placeCreate();
  if(opts.focus)$('atab-'+id).focus();      /* keyboard focus stays on the tab */
}
/* what the address names: {tab} or {tab, card}; anything else names nothing */
function addressed(){
  const hash=String((window.location&&window.location.hash)||'').replace(/^#/,'');
  if(TABS.some(tab=>tab.id===hash))return {tab:hash};
  if(hash.indexOf('card-')===0&&TAB_OF[hash.slice(5)])return {tab:TAB_OF[hash.slice(5)],card:hash.slice(5)};
  return null;
}
function goToAddress(found){
  showTab(found.tab);
  let target=$('admin-tabs');
  if(found.card){const ctl=panel(found.card);if(ctl&&!ctl.isOpen())ctl.set(true);target=$('card-'+found.card);}
  if(target&&typeof target.scrollIntoView==='function')target.scrollIntoView({block:'start'});      /* the page's scroll-padding and the target's scroll-margin (dashboard.css) bring it to the bar, ... */
  clearStickyBar(target);
}
/* ... and the bar's own height is measured, because it grows when its text wraps on a narrower desktop window: the target is never left under it */
function clearStickyBar(target){
  if(!target||typeof target.getBoundingClientRect!=='function'||typeof window.scrollBy!=='function'||typeof window.getComputedStyle!=='function'||typeof document.querySelectorAll!=='function')return;
  let bottom=0;
  Array.prototype.forEach.call(document.querySelectorAll('.topbar,.mobilebar'),bar=>{if(window.getComputedStyle(bar).position==='sticky')bottom=Math.max(bottom,bar.getBoundingClientRect().bottom);});
  const short=bottom+8-target.getBoundingClientRect().top;
  if(short>0)window.scrollBy(0,-short);
}
function needCount(tab){return tab.cards.filter(key=>{const ctl=panel(key);return !!(ctl&&ctl.entries&&ctl.entries.length);}).length;}
function recount(){
  TAB_STATE.queued=false;
  TABS.forEach(tab=>{
    const count=needCount(tab),badge=$('atab-'+tab.id+'-badge'),words=$('atab-'+tab.id+'-need');
    badge.hidden=count===0;badge.textContent=count?String(count):'';
    words.textContent=count?' '+count+(count===1?' needs you':' need you'):'';
  });
  /* the Fleet and a few other cards say what needs you a moment after the page opens: until the person has chosen a tab or touched anything, the page follows the first tab that needs them */
  if(!TAB_STATE.touched&&Date.now()<TAB_STATE.until){const needy=TABS.find(tab=>needCount(tab)>0);if(needy&&needy.id!==currentTab())showTab(needy.id);}
}
function currentTab(){const found=TABS.find(tab=>$('atab-'+tab.id).getAttribute('aria-selected')==='true');return found?found.id:'';}
function queueRecount(){if(TAB_STATE.queued)return;TAB_STATE.queued=true;Promise.resolve().then(recount);}      /* a render touches many cards in a row: count once, after it */
function chooseFirst(){
  const found=addressed();
  if(found){TAB_STATE.touched=true;goToAddress(found);return;}
  if(TAB_STATE.touched)return;      /* the person has already pressed, focused or chosen something: the page never moves them again */
  const needy=TABS.find(tab=>needCount(tab)>0);
  showTab(needy?needy.id:'accounts');
  if(!TAB_STATE.until)TAB_STATE.until=Date.now()+SETTLE_MS;      /* armed once, never re-armed */
}
/* the session panel is the Your session tab while the tabs are shown, and above them (where it always was) while they are not: it is how a person starts a session */
function placeSession(inTabs){
  const panelNode=$('session-panel'),home=$(inTabs?'apanel-session':'session-home');
  if(panelNode&&home&&(panelNode.parentNode||panelNode.parent)!==home)home.append(panelNode);
}
function wireTabs(){
  TABS.forEach((tab,index)=>{
    const button=$('atab-'+tab.id);
    button.addEventListener('click',()=>{TAB_STATE.touched=true;showTab(tab.id,{record:true});});
    button.addEventListener('keydown',event=>{
      const last=TABS.length-1;let to=-1;
      if(event.key==='ArrowRight')to=index===last?0:index+1;else if(event.key==='ArrowLeft')to=index===0?last:index-1;else if(event.key==='Home')to=0;else if(event.key==='End')to=last;
      if(to<0)return;
      event.preventDefault();TAB_STATE.touched=true;showTab(TABS[to].id,{record:true,focus:true});
    });
  });
  $('admin-sections').addEventListener('click',()=>{TAB_STATE.touched=true;});      /* opening a card is choosing too */
  $('admin-sections').addEventListener('pointerdown',()=>{TAB_STATE.touched=true;});      /* a press counts before the click lands, so no switch can come between press and click */
  $('admin-sections').addEventListener('focusin',()=>{TAB_STATE.touched=true;});
  if(window.ForgeCards&&typeof window.ForgeCards.onAttention==='function')window.ForgeCards.onAttention(queueRecount);
  if(typeof window.addEventListener==='function')window.addEventListener('hashchange',()=>{const found=addressed();if(found&&!$('admin-sections').hidden)goToAddress(found);});
}

/* FC-31.6f3 (D-128): a redraw rebuilds every card, so keyboard focus (a summary of Technical details, say) is read first and put back after it */
function holdFocus(){const door=shell();return door&&typeof door.holdFocus==='function'?door.holdFocus($('admin-sections')):function(){};}
/* RC-ADMIN-FIX: one card that throws is logged and skipped, so the cards after it are still drawn. */
function drawCards(renders){renders.forEach(render=>{try{render();}catch(error){if(typeof console!=='undefined')console.error('Admin page: '+render.name+' could not draw its card.',error);}});}
function renderAll(){const back=holdFocus();const shown=!$('admin-sections').hidden;drawCards([renderSession,renderPeople,renderDevices,renderSharing,renderCloud,renderGroups,renderPolicies,renderLimits,renderMachines,renderCertificates,renderKeys,renderModels,renderSettings,renderNetwork,renderMaintenance,renderProjectAddNotices,renderAgentSetup,renderCapabilities,renderAssessments,renderPlanTemplates,renderAdapters,renderProvider,renderSignIns,renderEmergency]);placeSession(true);$('admin-sections').hidden=false;recount();if(!shown){chooseFirst();const people=panel('people');if(people&&!people.isOpen())people.set(true);}placeCreate();back();}      /* FC-31.9c: the first thing the Accounts tab shows is the table, so its card opens once, when the sections first appear; the person's own collapse is kept after that */

/* ---- FC-43d2b: Fleet and qualification.  The shared fleet.js draws the Fleet, the requalify progress, the results and its confirmation sheet; this page gives it its cards, makes the two reads and says,
   in plain words and with the exact commands, what to do where this session cannot act or the cause is one a button cannot fix.  Every action goes through ForgeShell.act, gated by ForgeShell.allowed(intent). ---- */
const Fleet=window.ForgeFleet;
const FL={busy:false,cycle:0,fleetOk:false,rqOk:false,data:null};
const FLEET_EVERY=3;
function fleetCardBox(key,title,summary,options){
  const opts=options||{};
  if(!window.ForgeCards){const root=el(opts.element||'div',opts.className||'item');const heading=el(opts.tag||'h3','',title);root.append(heading);return {root:root,body:root,ctl:null,heading:heading};}
  const made=window.ForgeCards.card(key,title,summary,{element:opts.element,className:opts.className,tag:opts.tag,level:opts.level});
  return {root:made.root,body:made.body,ctl:made,heading:made.titleNode};
}
/* FC-49r4c r4c5 (R12): the Fleet's per-model telemetry source and its one button come from this page's admin-only overview (Status passes no telemetry option, so it shows neither) */
function telemetrySource(id){
  const view=A.overview&&A.overview.telemetry;
  if(!view||view.readable!==true||!view.sources||!Object.prototype.hasOwnProperty.call(view.sources,id))return undefined;
  return view.sources[id];
}
function changeTelemetry(id){
  const shown=telemetrySource(id);
  const fields=[{key:'form',label:'Where the model server runs',kind:'select',options:[{value:'local',label:'On this machine (the service is found, not typed)'},{value:'machine',label:'On another enrolled machine'}],value:shown&&shown.form==='machine'?'machine':'local'},
    {key:'machine',label:'The enrolled machine\'s id',kind:'text',value:shown&&shown.form==='machine'?shown.machine:'',showWhen:{key:'form',value:'machine'}},
    {key:'service',label:'The service that machine lists for this model server',kind:'text',value:shown&&shown.form==='machine'?shown.service:'',showWhen:{key:'form',value:'machine'}},
    {key:'reason',label:'Why (optional)',kind:'text',value:''}];
  openAction({title:'Change the telemetry source of '+id,intro:'Qualification and requalification read this model server\'s restarts, memory kills and swap use from the source recorded here. Nothing is contacted and no access is granted; the preview shows what will be recorded.',
    fields:fields,
    requests:v=>{
      const params={form:v.form};
      if(v.form==='machine'){if(!v.machine||!v.service)throw new Error('Enter the machine\'s id and the service name that machine lists for this model server.');params.machine=v.machine;params.service=v.service;}
      if(v.reason)params.reason=v.reason;
      return [{intent:'admin.endpoints.telemetry',target:id,params:params}];},
    done:outcomes=>(outcomes[0]&&outcomes[0].result&&outcomes[0].result.words)||'The telemetry source was recorded.'});
}
/* Picture input for one model server (intent admin.endpoints.pictures), with `setup endpoint pictures`'s plan: preview, then confirm */
function picturesState(id){
  const view=A.overview&&A.overview.pictures;
  if(!view||view.readable!==true||!view.servers||!Object.prototype.hasOwnProperty.call(view.servers,id))return undefined;
  return view.servers[id];
}
function changePictures(id,on){
  const shown=picturesState(id)||{};const limit=Number(A.overview&&A.overview.pictures&&A.overview.pictures.max_pictures_limit)||1;
  const counts=[];for(let n=1;n<=limit;n++)counts.push({value:String(n),label:String(n)});
  const fields=on?[{key:'max_pictures',label:'Most pictures in one request',kind:'select',options:counts,value:String(shown.max_pictures||1)}]:[];
  fields.push({key:'reason',label:'Why (optional)',kind:'text',value:''});
  openAction({title:(on?'Send pictures to ':'Stop sending pictures to ')+id,
    intro:on?'Pictures attached to work go to this model server once its picture check (the vision role) has passed in the active Fleet. The preview says whether a new qualification is needed.'
            :'This model server is sent no more pictures. Its vision role stays, and the active Fleet is not changed.',
    fields:fields,
    requests:v=>{const params={on:on};if(on&&v.max_pictures)params.max_pictures=Number(v.max_pictures);if(v.reason)params.reason=v.reason;return [{intent:'admin.endpoints.pictures',target:id,params:params}];},
    done:outcomes=>(outcomes[0]&&outcomes[0].result&&outcomes[0].result.words)||'The picture setting was changed.'});
}
if(Fleet)Fleet.mount({say:(key,summary,level)=>say(key,summary,level),cardBox:fleetCardBox,panelCard:key=>panel(key),qualifications:()=>[],telemetry:{source:telemetrySource,change:changeTelemetry},
  pictures:{state:picturesState,change:changePictures}});
function canAct(intent){const door=shell();return !!(door&&door.act&&typeof door.allowed==='function'&&door.allowed(intent));}
const FLEET_INTENTS=['fleet.requalify','fleet.requalify_cancel','fleet.activate_requalified','fleet.retry_activation','fleet.change_time_limits'];
function code(text){const node=el('code','',text);return node;}
function commandLine(label,command){const row=el('p','');row.append(el('strong','',label+' '),code(command));return row;}
/* activating by hand, as a sequence that runs: the plan goes into a file with the confirmation ids in it, each id is confirmed against that file, and activate is given the file's digest */
function activationSteps(box,fleetId){
  const fleet=fleetId||'<fleet id>';
  box.append(commandLine('1. Prepare the activation and save the plan:','forgecommand fleet plan-activate --fleet-id '+fleet+' --confirm-id <confirmation id> --json > activation-plan.json'),
    el('p','quiet','Make up a confirmation id you have not used before. The command also prints a note naming the confirmation types the plan needs. If it names more than FLEET_ACTIVATION, run step 1 again with one more --confirm-id, each a new id, for each extra type. If the plan is refused, activation-plan.json holds the reason.'),
    commandLine('2. Confirm the saved plan:','forgecommand fleet confirm-activation --confirmation-id <confirmation id> --confirmation-type <type> --plan activation-plan.json --expires-at <time> --actor <your name> --reason "<why>"'),
    el('p','quiet','Run step 2 once for each confirmation id from step 1, each time with a different type from the note (usually only FLEET_ACTIVATION). <time> is when the confirmation expires: a future time with its time zone, such as 2030-01-31T12:00:00Z.'),
    commandLine('3. Activate the saved plan:','forgecommand fleet activate --event-id <event id> --plan activation-plan.json --confirm <plan digest> --actor <your name> --reason "<why>"'),
    el('p','quiet','<plan digest> is the plan_digest value in activation-plan.json, and <event id> is a new name you choose for this activation. If the controller says the plan is stale, start again at step 1 with new confirmation ids.'));
}
/* a read that fails says what is not shown and that it is tried again; it never leaves an empty "all clear" */
function notShown(what){return 'Not shown: '+what+' could not be read. It is tried again automatically; select Refresh to try now.';}
async function readFleetPath(path){
  try{
    const result=await api(path);
    if(result.status===200)return {ok:true,body:result.body};
    return {ok:false,status:result.status,message:foreign(result)?result.body.message:''};
  }catch(error){return {ok:false,status:0};}
}
function renderFleetNotice(){
  const target=$('fleet-notice');if(!target||!Fleet)return;
  if(FL.notice){const before=panel('fleet');if(before)before.release(FL.notice);FL.notice.remove();FL.notice=null;}      /* the last notice is dropped from the card's strip too, so a redraw never leaves a second copy */
  target.replaceChildren();
  if(!FL.rqOk){const failed=el('p','warning',notShown('the Fleet requalification state'));target.append(failed);return;}
  const eligibility=Fleet.rqEligibility(),job=Fleet.rqJob();
  if(job&&job.active){target.append(el('p','',Fleet.rqActiveWords(job,'below')));return;}
  if((!eligibility||eligibility.code==='NONE')&&lastJobEnded(job)){target.append(lastJobNotice(job));return;}
  if(!eligibility||eligibility.code==='NONE'){target.append(el('p','quiet',job?'No further requalification is needed right now.':'Every model of the active Fleet has a valid qualification; nothing needs requalifying.'));return;}
  const notice=el('article','item');      /* (not a collapsible card: the reason is what the person came for, so it is never hidden) */
  notice.append(el('h3','','Qualification needs attention'));
  Fleet.rqCompact(notice,'fleet:requalify');
  target.append(notice);
  FL.notice=notice;
  const outer=panel('fleet');if(outer)outer.attention(notice);
}
/* FC-31.9f2 (G1): the last requalification failed or was interrupted while every model still holds a valid record.  The controller offers no button then
   (there is nothing to requalify, and it refuses a start), so the page says that the job ended, the controller's own reason (which names its next step when it
   has one), and, for a person who may send fleet.retry_activation (P10-06), "Try the activation again": the controller plans the activation from the recorded results, shows
   it (the Fleet, each model and role with its qualification and expiry, the plan digest) and activates only that plan.  The exact commands stay as the fallback, collapsed under
   "At the workstation". */
function lastJobEnded(job){return !!(job&&!job.active&&(job.state==='FAILED'||job.state==='INTERRUPTED'));}
function lastJobNotice(job){
  const notice=el('article','item');
  const what=job.cause==='ROLES_ADDED'?'The qualification of Fleet '+String(job.fleet_id||''):'The last requalification';
  notice.append(el('h3','',what+(job.state==='INTERRUPTED'?' was interrupted':' failed')));
  const ended=job.finished_at||job.updated_at;
  if(ended)notice.append(el('p','quiet','It ended at '+when(ended,true)+'.'));
  const why=el('p','');const door=shell();const message=String(job.message||'The controller recorded no reason.');
  why.append(el('strong','','Why: '));const words=el('span','');
  if(door&&typeof door.codeInto==='function')door.codeInto(words,message);else words.textContent=message;
  why.append(words);notice.append(why);
  if(job.cause==='ROLES_ADDED'){      /* R22-ADD-ROLES-ADMIN: the new version is still imported; the active Fleet was not touched, so there is no activation to retry */
    const version=String(job.fleet_id||''),where=' under "Add roles to a model server".';      /* (the button is there only for a live admin session, see renderAddRoles) */
    const next=adminNow()?'To try again, fix the cause above, then select Qualify version '+version+where:'To try again, fix the cause above, then start an admin session on the Admin page with an administrator account. Qualify version '+version+' is'+where;
    notice.append(el('p','','Fleet '+version+' is still imported and not active, and the active Fleet did not change. '+next));
    return notice;
  }
  const mayRetry=canAct('fleet.retry_activation');
  notice.append(el('p','','Every model of the active Fleet holds a valid qualification right now, so there is nothing to requalify and no Requalify button: the controller would refuse it. '+(mayRetry?'You can try the activation again from the recorded results, or run the commands at the workstation.':'To try the activation again, run these on the workstation:')));
  const fleetId=String(job.fleet_id||'');
  if(mayRetry){const row=el('div','buttons');const go=action('Try the activation again',button=>openRetryActivation(button,job));go.dataset.action='retry-activation';row.append(go);notice.append(row);}
  const station=el('details','options');station.append(el('summary','','At the workstation'));
  activationSteps(station,fleetId);
  notice.append(station);
  return notice;
}
function openRetryActivation(trigger,job){
  openAction({title:'Try the activation again',intro:'The controller plans the activation of Fleet '+String(job.fleet_id||'')+' now from the recorded results and shows it. Nothing is activated until you confirm, and only the plan you were shown is activated.',
    fields:[{key:'reason',label:'Why (required, recorded with the activation)',kind:'text'}],
    requests:v=>{
      if(!v.reason||v.reason.length>500)throw new Error('Say why in 1 to 500 characters; the reason is recorded with the activation.');
      return [{intent:'fleet.retry_activation',target:String(job.job_id),params:{reason:v.reason}}];},
    done:outcomes=>{FL.cycle=0;loadFleet();const found=outcomes[0]&&outcomes[0].result;return (found&&found.message)||'The Fleet was activated again from its recorded results.';}});
}
function renderFleetHelp(){
  const target=$('fleet-help');if(!target)return;target.replaceChildren();
  const eligibility=Fleet?Fleet.rqEligibility():null;
  const blocking=!!(eligibility&&eligibility.code!=='NONE'&&!eligibility.eligible);
  const cannot=!FLEET_INTENTS.some(canAct);
  const details=el('details','options');details.open=cannot||blocking||!FL.fleetOk||!FL.rqOk||(!!Fleet&&lastJobEnded(Fleet.rqJob())&&(!eligibility||eligibility.code==='NONE'));
  details.append(el('summary','','At the workstation: the commands'));
  if(cannot)details.append(el('p','','This session can look but cannot start, cancel or activate a requalification from this page. A person with that permission does it here, or you run the commands below on the workstation. The controller checks every request again.'));
  else if(blocking)details.append(el('p','','The cause above cannot be fixed with one button. The steps above give the exact commands; these are the ones to look at first.'));
  else details.append(el('p','quiet','Everything on this page can also be done on the workstation with these commands. Replace the names in angle brackets.'));
  details.append(
    commandLine('See the Fleet and which models are available:','forgecommand fleet status'),
    commandLine('Requalify every model of the active Fleet, then decide:','forgecommand qualification requalify-fleet --actor <your name> --reason "<why>"'),
    el('p','','To activate a Fleet by hand from its recorded results, run these three steps in order, in the same folder.'));
  activationSteps(details,'');
  details.append(el('p','quiet','A confirmation for activating over plain HTTP to another machine (type LAN_HTTP_DATA_BOUNDARY) or for a change of deployment profile (type PROFILE_CHANGE) is given with step 2, only at the workstation, never from this page.'));
  target.append(details);
}
/* ---- FC-QT-ADMIN QTA-c (A2.2, A2.3, A2.4, A2.6): the active Fleet's case time limits, and the sheet that RAISES them (intent fleet.change_time_limits).  QTA-d2c: an administrator with a live session may also LOWER; the controller previews it (which models are checked again, the hold) and the yes is bound to that preview.  Anyone else sees the controller's refusal. ---- */
const LIMIT_KEYS=[['completion_seconds','Completion: the short test request'],['answer_case_seconds','Answer case: the question case'],['job_case_seconds','Job case: each planning, review or advice case'],['worker_case_seconds','Worker case: each agent case']];      /* the names the qualification FAIL words use ("set job case to …") */
const LIMIT_MIN=10,LIMIT_MAX=86400;
const HOLD_MIN_MINUTES=1,HOLD_MAX_MINUTES=1440;      /* the controller holds new work at most 24 hours (4 hours when this is left empty) */
function adminNow(){const page=A.mode==="token"&&A.session&&A.session.admin_page;return !!(page&&page.available&&page.session&&page.session.active);}
const RAISE_WORDS=id=>'This creates '+(id?'Fleet version '+id:'a new Fleet version')+' with these limits and makes it active now. Every recorded pass still counts: a pass under a shorter limit also passes a longer one.';
function minutesWords(value){const n=Number(value);if(!Number.isFinite(n)||String(value).trim()==='')return '';const m=n/60;return '= '+(Number.isInteger(m)?m:Math.round(m*10)/10)+' min';}
function activeFleetHead(){const data=FL.data,head=data&&data.activation_head;return head&&head.event_type==='ACTIVATED'?head:null;}
function limitsBox(){let box=$('fleet-limits');if(!box){box=el('div','collection');box.id='fleet-limits';const anchor=$('fleet-inactive');if(anchor&&anchor.parentNode)anchor.parentNode.insertBefore(box,anchor);}return box;}
function renderTimeLimits(){
  const target=limitsBox();target.replaceChildren();
  const head=activeFleetHead();if(!head)return;
  const limits=head.time_limits;
  if(!limits||typeof limits!=='object'){target.append(el('p','warning',notShown('this Fleet\'s case time limits')));return;}
  const made=fleetCardBox('fleet/time-limits','Case time limits',head.time_limits_source==='fleet'?'this Fleet\'s own':'defaults',{element:'article'});
  const body=made.body;
  const table=el('table','');table.append(el('caption','item-label','Longest time one test case may take'));
  const top=el('tr','');['Limit','Seconds','In minutes'].forEach(label=>{const cell=el('th','',label);cell.scope='col';top.append(cell);});const thead=el('thead','');thead.append(top);table.append(thead);
  const rows=el('tbody','');
  LIMIT_KEYS.forEach(entry=>{const row=el('tr','');row.dataset.limit=entry[0];row.append(el('td','',entry[1]),el('td','',limits[entry[0]]),el('td','',minutesWords(limits[entry[0]])));rows.append(row);});
  table.append(rows);const wrap=el('div','table-wrap');wrap.append(table);body.append(wrap);
  body.append(el('p','quiet',head.time_limits_source==='fleet'?'These are this Fleet\'s own limits.':'These are the controller\'s default limits; this Fleet has none of its own yet. Raising them gives it its own.'));
  if(head.assistant_fleet===true)body.append(el('p','quiet','The limits are fixed for an assistant Fleet, so they cannot be changed here.'));
  else if(canAct('fleet.change_time_limits')){const row=el('div','buttons');const go=action('Change time limits',button=>openTimeLimits(button,head));go.dataset.action='change-time-limits';row.append(go);body.append(row);}
  else body.append(el('p','quiet','This session can look but cannot change time limits. A person who may requalify the Fleet does it here (Models and tools, Fleet).'));
  target.append(made.root);
}
function openTimeLimits(trigger,head){
  const current=head.time_limits;
  const fields=LIMIT_KEYS.map(entry=>({key:entry[0],label:entry[1]+' (seconds)',kind:'number',min:LIMIT_MIN,max:LIMIT_MAX,value:String(current[entry[0]]),hint:minutesWords}));
  const admin=adminNow();
  if(admin)fields.push({key:'hold_minutes',label:'Only when lowering: hold new work at most (minutes, optional; empty is 240, up to '+HOLD_MAX_MINUTES+')',kind:'number',min:HOLD_MIN_MINUTES,max:HOLD_MAX_MINUTES,value:'',hint:value=>String(value).trim()===''?'':minutesWords(Number(value)*60)});
  openAction({title:'Change time limits of '+head.fleet_id,direct:true,intent:'fleet.change_time_limits',target:head.fleet_id,fields:fields,
    intro:(admin?'You can raise a limit, or lower it as an administrator: a lower limit may mean some models are checked again first. ':'You can raise a limit here. Lowering one needs an administrator. ')+'Whole seconds from '+LIMIT_MIN+' to '+LIMIT_MAX+'. Nothing is changed until you confirm.',
    tools:sheet=>{const double=action('Double every limit',()=>{sheet.fields.forEach(field=>{const n=Number(field.input.value);if(Number.isFinite(n))field.input.value=String(Math.min(LIMIT_MAX,n*2));field.wrap.querySelectorAll('span.quiet').forEach(node=>{node.textContent=minutesWords(field.input.value);});});directSync(sheet);});double.type='button';return [double];},
    judge:values=>{
      const params={activation_event_id:head.event_id,time_limits:{}};let lowered=false,raised=false;const changes=[];
      for(const entry of LIMIT_KEYS){
        const value=values[entry[0]];
        if(!Number.isInteger(value)||value<LIMIT_MIN||value>LIMIT_MAX)return {blocked:'Each limit is a whole number of seconds from '+LIMIT_MIN+' to '+LIMIT_MAX+'; check "'+entry[1]+'".'};
        params.time_limits[entry[0]]=value;
        if(value<current[entry[0]])lowered=true;
        if(value>current[entry[0]]){raised=true;changes.push(entry[1]+': from '+current[entry[0]]+' s to '+value+' s ('+minutesWords(value).replace('= ','')+')');}
      }
      if(lowered){      /* the controller judges a lower (and, for anyone but an administrator, refuses it in its own words) */
        const hold=values.hold_minutes;
        if(hold!==undefined&&hold!==''){if(!Number.isInteger(hold)||hold<HOLD_MIN_MINUTES||hold>HOLD_MAX_MINUTES)return {blocked:'The hold time is a whole number of minutes from '+HOLD_MIN_MINUTES+' to '+HOLD_MAX_MINUTES+', or empty for 4 hours.'};params.hold_seconds=hold*60;}
        return {remote:true,params:params};
      }
      if(!raised)return {blocked:'No limit is higher than today\'s, so there is nothing to change.'};
      return {params:params,preview:{title:'Raise the time limits',changes:changes,warnings:[],note:RAISE_WORDS(''),confirm_label:'Create the version and activate it'}};
    },
    done:outcomes=>{const found=outcomes[0]&&outcomes[0].result;FL.cycle=0;loadFleet();
      if(found&&found.activated===false&&found.job_id)return 'The new limits are not active yet. '+Object.keys(found.requalify||{}).join(', ')+' '+(Object.keys(found.requalify||{}).length===1?'is':'are')+' being checked again; new work is paused while that runs, until '+when(found.hold_deadline_at,true)+' at the latest. Follow the requalification on the Fleet card or the Status page; when its results are ready, confirm there to make the new version active.';
      return found&&found.fleet_id?'Fleet version '+found.fleet_id+' is now active with the new time limits.':'The time limits were raised and the new Fleet version is active.';}});
}
/* ---- R22-ADD-ROLES-ADMIN: add roles to a model server of the active Fleet (intent admin.endpoints.add_roles), and start the qualification of a version that is already
   imported (admin.fleet.qualify_version).  The preview is the controller's plan; the confirm carries its plan_digest, so a changed plan is refused.  All words are drawn as text.
   The card follows the admin session (adminNow): the session answer's action list names no admin intent, so shell().allowed() cannot decide this.  The controller checks every request. ---- */
const ADD_ROLE_NAMES=['implementation','test','documentation','refactor','bounded_repair','verification','planner','reviewer','approval_recommender','answer','vision'];      /* the controller's known roles, in its order */
function addRolesBox(){let box=$('fleet-add-roles');if(!box){box=el('div','collection');box.id='fleet-add-roles';const anchor=$('fleet-inactive');if(anchor&&anchor.parentNode)anchor.parentNode.insertBefore(box,anchor);}return box;}
function rolesAddedWords(added){return Object.keys(added||{}).sort().map(id=>id+': '+(Array.isArray(added[id])?added[id].join(', '):'')).join('; ');}
function renderAddRoles(){
  const target=addRolesBox();target.replaceChildren();
  const head=activeFleetHead();if(!head||head.assistant_fleet===true||!adminNow())return;
  const made=fleetCardBox('fleet/add-roles','Add roles to a model server','',{element:'article'});
  const body=made.body;
  body.append(el('p','quiet','A model server gets new roles in a new version of the active Fleet. The whole new version is qualified, then the page asks before activating it. The active Fleet stays active until then.'));
  const pending=A.overview&&A.overview.roles_versions;
  if(!pending||pending.readable!==true)body.append(el('p','warning','Not shown: the imported Fleet versions were not read, so none is offered here. It is tried again automatically; select Refresh to try now.'));
  else (pending.versions||[]).forEach(version=>{
    const id=String(version.fleet_id||'');if(!id)return;
    const item=el('div','sub');item.dataset.rolesVersion=id;
    const last=Fleet&&Fleet.rqJob(),stopped=!!last&&last.cause==='ROLES_ADDED'&&String(last.fleet_id||'')===id&&!last.active&&(last.state==='FAILED'||last.state==='INTERRUPTED');      /* the page holds only the latest job; the failure itself is drawn in the Fleet notice above this card */
    item.append(el('p','','Fleet '+id+' is imported and not active. It adds '+rolesAddedWords(version.roles_added)+'. '+(stopped?'Its qualification stopped; see the failure above.':'Its qualification has not finished.')));
    const row=el('div','buttons');const go=action('Qualify version '+id,button=>openQualifyVersion(button,id));go.dataset.action='qualify-version';row.append(go);item.append(row);
    body.append(item);
  });
  const servers=(head.endpoints||[]).map(entry=>String(entry.endpoint_id||'')).filter(Boolean);
  if(servers.length){const row=el('div','buttons');const go=action('Add roles',button=>openAddRoles(button,head));go.dataset.action='add-roles';row.append(go);body.append(row);}
  target.append(made.root);
}
function openAddRoles(trigger,head){
  const servers=(head.endpoints||[]).map(entry=>({value:String(entry.endpoint_id),label:String(entry.endpoint_id)}));
  const rolesNow=id=>{      /* written under the list, where a long role list wraps; an option label would cut it off */
    const found=(head.endpoints||[]).find(entry=>String(entry.endpoint_id)===id),roles=(found&&found.roles)||[];
    return roles.length?'Roles it has now: '+roles.join(', ')+'.':'It has no roles now.';};
  openAction({title:'Add roles to a model server',intro:'The preview shows the new Fleet version and why all of it is qualified. Nothing changes until you confirm. New work is paused while the servers are checked.',
    fields:[{key:'server',label:'Model server',kind:'select',options:servers,value:servers[0]?servers[0].value:'',hint:rolesNow},
      {key:'roles',label:'Roles to add (the roles it has are kept)',kind:'checkboxes',options:ADD_ROLE_NAMES.map(name=>({value:name,label:name}))},
      {key:'reason',label:'Why (optional)',kind:'text',value:''}],
    requests:v=>{
      if(!v.server)throw new Error('Choose a model server.');
      if(!v.roles.length)throw new Error('Choose at least one role to add.');
      const params={roles:v.roles};if(v.reason)params.reason=v.reason;
      return [{intent:'admin.endpoints.add_roles',target:v.server,params:params}];},
    done:outcomes=>(outcomes[0]&&outcomes[0].result&&outcomes[0].result.words)||'The roles were added and the qualification started.'});
}
function openQualifyVersion(trigger,id){
  openAction({title:'Qualify version '+id,intro:'This starts the qualification of Fleet '+id+', which is already imported. Nothing is activated until you confirm the results.',
    fields:[{key:'reason',label:'Why (optional)',kind:'text',value:''}],
    requests:v=>[{intent:'admin.fleet.qualify_version',target:id,params:v.reason?{reason:v.reason}:{}}],
    done:outcomes=>(outcomes[0]&&outcomes[0].result&&outcomes[0].result.words)||'The qualification started.'});
}
async function loadFleet(){
  if(!Fleet||FL.busy)return true;
  if(A.mode==='emergency'&&!A.secret)return true;
  FL.busy=true;let ok=true;
  try{
    FL.cycle+=1;
    const requalify=await readFleetPath('/api/v1/fleet-requalify?agent_tool=1');
    FL.rqOk=requalify.ok;
    if(requalify.ok)Fleet.setRequalify(requalify.body);else ok=false;
    if(FL.cycle===1||FL.cycle%FLEET_EVERY===0||!FL.fleetOk){
      const fleet=await readFleetPath('/api/v1/fleet?limit=50');
      FL.fleetOk=fleet.ok&&!!fleet.body&&!!fleet.body.data;
      if(FL.fleetOk){FL.data=fleet.body.data;Fleet.renderFleet(fleet.body.data);renderTimeLimits();renderAddRoles();}
      else{ok=false;say('fleet','not shown','amber');const target=$('fleet');if(target){target.replaceChildren();target.append(el('p','empty',Fleet.notShownWords(fleet.message||'')));}const inactive=$('fleet-inactive');if(inactive)inactive.replaceChildren();FL.data=null;limitsBox().replaceChildren();addRolesBox().replaceChildren();}
    }
    if(!requalify.ok)say('fleet','not shown','amber');
    renderFleetNotice();renderFleetHelp();
  }finally{FL.busy=false;}
  return ok;
}

/* FC-31.6e2c (D-170): a failed read tells the shell (markFailed), so the header never says "Updated" over it; tick below reads again only while the last read failed */
function overviewFailed(){A.overviewFailed=true;if(shell()&&typeof shell().markFailed==='function')shell().markFailed();}
async function loadOverview(){
  if(A.mode==='emergency'&&!A.secret){return false;}
  A.reading=true;
  const seq=A.overviewSeq=(A.overviewSeq||0)+1;      /* (F16: as loadSession: only the newest read draws) */
  try{
    const result=await api('/api/v1/admin/overview');
    if(seq!==A.overviewSeq)return false;
    if(result.status===200){
      A.overview=result.body;
      if(A.mode==='token'&&A.session&&A.session.admin_page)A.session.admin_page.session=result.body.session;
      renderAll();A.overviewTrouble='';state('');A.overviewFailed=false;if(shell())shell().markUpdated();
      if(FL.data)renderAddRoles();      /* (the imported versions come with the overview, so the card is drawn again with it) */
      const telemetrySeen=JSON.stringify([result.body.telemetry||null,result.body.pictures||null]);if(Fleet&&telemetrySeen!==A.telemetrySeen){A.telemetrySeen=telemetrySeen;Fleet.rerender();}      /* (the Fleet is redrawn every third read: a changed source shows at once) */
      loadFleet();loadAdapters();return true;
    }
    if(foreign(result)){overviewFailed();A.overviewTrouble=result.body.message;state(A.overviewTrouble);return false;}      /* (R22-READ-REFUSALS: a failed read; what was drawn stays) */
    if(result.status===401){
      overviewFailed();A.overviewTrouble='';
      if(A.mode==='emergency'){forgetHeld();A.secret=null;A.overview=null;hideSections();renderSession();state('The emergency session ended. Sign in again if the passphrase is still unspent.');}
      else{$('token-panel').hidden=false;state('Sign in with an access token to use the admin page.');hideSections();}
      return false;
    }
    overviewFailed();A.overview=null;hideSections();
    A.overviewTrouble=messageOf(result,'The controller refused to show the admin page.');state(A.overviewTrouble);
    if(A.mode==='token')await loadSession();
    return false;
  }catch(error){overviewFailed();A.overviewTrouble='The controller did not answer. Select Refresh to try again.';state(A.overviewTrouble);return false;}
  finally{if(seq===A.overviewSeq)A.reading=false;}
}

/* ---- the confirmation sheet: fields, then a preview read from the controller, then the change bound to that preview ---- */
function sheetError(message){const target=$('admin-sheet-error');target.textContent=message;target.hidden=false;}
function clearSheetError(){const target=$('admin-sheet-error');target.textContent='';target.hidden=true;}
function wipeSecrets(sheet){
  /* a key's value and a proof code live only in their fields and in the request that carries them; they are removed from both as soon as the request has been sent or the sheet is closed */
  if(!sheet)return;
  (sheet.fields||[]).forEach(field=>{if(field.spec.kind==='secret')field.input.value='';});
  (sheet.previews||[]).forEach(entry=>{if(entry.request)entry.request.secret=null;});
}
/* FC-37.6a (D-111): the shell's modal helper makes the sheet modal (the page behind is inert, Tab stays inside); without it the sheet works as it always did.  The credential panel (issued-panel) is not a sheet and is untouched. */
function modalOn(box,close){const door=shell()&&shell().modal;if(door)door.open(box,close);}
function modalOff(box){const door=shell()&&shell().modal;if(door)door.close(box);}
function closeSheet(restore){
  const previous=A.sheet;wipeSecrets(previous);A.sheet=null;$('admin-sheet').hidden=true;modalOff($('admin-sheet'));
  $('admin-confirm').hidden=false;$('admin-fields').hidden=false;$('admin-cancel').textContent='Cancel';      /* (the Connect an assistant sheet hides these while its steps run) */
  if(restore&&previous&&previous.trigger&&typeof previous.trigger.focus==='function'&&previous.trigger.isConnected!==false)previous.trigger.focus();
  else if(restore&&previous)['admin-message','main'].some(id=>{const node=$(id);if(!node||typeof node.focus!=='function')return false;node.focus();return typeof node.isConnected!=='boolean'||document.activeElement===node;});      /* (the control was replaced by a redraw: the page's message line, or the page itself when that line is empty) */
}
function buildField(spec,sheet){
  if(spec.kind==='note')return {wrap:el('p','warning',spec.label),input:{value:''},spec:spec};      /* (words only: shown or hidden by showWhen, never read or sent) */
  const wrap=el('div','stack');
  const id='admin-field-'+spec.key;
  const label=el('label','',spec.label);label.htmlFor=id;wrap.append(label);
  let input;
  if(spec.kind==='select'){
    input=el('select');
    spec.options.forEach(option=>{const entry=el('option','',option.label);entry.value=option.value;input.append(entry);});
    input.value=spec.value||(spec.options[0]?spec.options[0].value:'');
    input.addEventListener('change',()=>{sheet.reviewed=false;$('admin-confirm').disabled=true;showFieldsWhen(sheet);});
    input.id=id;wrap.append(input);
    if(spec.hint){const hint=el('span','quiet',spec.hint(input.value));hint.id=id+'-hint';input.setAttribute('aria-describedby',hint.id);input.addEventListener('change',()=>{hint.textContent=spec.hint(input.value);});wrap.append(hint);}
  }else if(spec.kind==='checkboxes'){
    input=el('div','stack');input.id=id;input.boxes=[];input.lines=[];
    let list=input;
    if(spec.filter){      /* PX-8a2: a long list: a filter that only hides rows (a hidden row keeps its tick), a "Mark none" control and a scrolling list */
      const find=el('input');find.type='text';find.id=id+'-filter';find.placeholder='Filter the names';find.autocomplete='off';find.setAttribute('aria-label','Filter the names');
      const none=el('button','secondary','Mark none');none.type='button';
      const count=el('span','quiet','');count.setAttribute('aria-live','polite');
      list=el('div','stack tool-pick');
      const show=()=>{const needle=find.value.trim().toLowerCase();let shown=0;input.boxes.forEach((box,at)=>{const hit=needle===''||box.value.toLowerCase().indexOf(needle)!==-1;input.lines[at].hidden=!hit;if(hit)shown+=1;});count.textContent=needle===''?'':shown+' of '+input.boxes.length+' shown';};
      find.addEventListener('input',show);
      none.addEventListener('click',()=>{input.boxes.forEach(box=>{box.checked=false;});sheet.reviewed=false;$('admin-confirm').disabled=true;});
      input.append(find,none,count,list);
    }
    spec.options.forEach((option,index)=>{
      const line=el('div','check-row');
      const box=el('input');box.type='checkbox';box.value=option.value;box.id=id+'-'+index;box.checked=option.checked===true;
      box.addEventListener('change',()=>{sheet.reviewed=false;$('admin-confirm').disabled=true;});
      const text=el('label','',option.label);text.htmlFor=box.id;
      line.append(box,text);list.append(line);input.boxes.push(box);input.lines.push(line);
    });
    wrap.append(input);
  }else if(spec.kind==='textarea'){
    /* plain multi-line text with a live count against its limit (the agent setup's instructions); nothing is remembered or sent until the person reviews */
    input=el('textarea');input.id=id;input.value=spec.value||'';input.rows=spec.rows||8;input.autocomplete='off';input.spellcheck=true;
    input.addEventListener('input',()=>{sheet.reviewed=false;$('admin-confirm').disabled=true;});
    wrap.append(input);
    if(spec.limit){
      const count=el('span','quiet','');count.id=id+'-count';input.setAttribute('aria-describedby',count.id);
      const show=()=>{const n=input.value.replace(/\r\n/g,'\n').length;count.textContent=n.toLocaleString('en-US')+' / '+spec.limit.toLocaleString('en-US');};
      show();input.addEventListener('input',show);wrap.append(count);
    }
  }else if(spec.kind==='file'){
    /* FC-UPLOAD-INTENT W2: a file the person holds; nothing is read or sent until Review (the file is then staged with POST /api/v1/uploads) */
    input=el('input');input.type='file';input.id=id;if(spec.accept)input.accept=spec.accept;
    input.addEventListener('change',()=>{sheet.reviewed=false;$('admin-confirm').disabled=true;});
    wrap.append(input);
  }else if(spec.kind==='secret'){
    /* write-only: never pre-filled, never echoed, not remembered by the browser, never part of an address */
    input=el('input');input.type='password';input.id=id;input.value='';input.autocomplete='off';input.spellcheck=false;
    input.setAttribute('autocapitalize','off');input.setAttribute('autocorrect','off');input.setAttribute('data-lpignore','true');input.setAttribute('data-1p-ignore','true');
    if(!spec.proof)input.addEventListener('input',()=>{sheet.reviewed=false;$('admin-confirm').disabled=true;});      /* (a step-up proof field is typed after the review, so typing it keeps the review) */
    wrap.append(window.ForgeEye?window.ForgeEye.field(input):input);   /* (FC-31.0: with its show/hide button) */
  }else{
    input=el('input');input.type=spec.kind==='number'?'number':spec.kind==='datetime'?'datetime-local':'text';input.value=spec.value||'';input.id=id;input.autocomplete='off';
    if(spec.kind==='number'){input.min=String(spec.min||1);input.max=String(spec.max||366);}
    input.addEventListener('input',()=>{sheet.reviewed=false;$('admin-confirm').disabled=true;});
    wrap.append(input);
    if(spec.hint){const hint=el('span','quiet',spec.hint(input.value));hint.id=id+'-hint';input.setAttribute('aria-describedby',hint.id);input.addEventListener('input',()=>{hint.textContent=spec.hint(input.value);});wrap.append(hint);}   /* (QTA-c: a live reading beside a number, such as "= 4 min") */
  }
  return {wrap:wrap,input:input,spec:spec};
}
/* a field may carry showWhen:{key,value}: it is shown only while that select field has that value (and is then read; a hidden field reads as empty) */
function showFieldsWhen(sheet){
  sheet.fields.forEach(field=>{
    const rule=field.spec.showWhen;if(!rule)return;
    const driver=sheet.fields.find(other=>other.spec.key===rule.key);
    field.wrap.hidden=!driver||driver.input.value!==rule.value;
  });
}
function readValues(sheet){
  const values={};
  sheet.fields.forEach(field=>{
    const spec=field.spec;
    if(field.wrap.hidden)values[spec.key]='';
    else if(spec.kind==='checkboxes')values[spec.key]=field.input.boxes.filter(box=>box.checked).map(box=>box.value);
    else if(spec.kind==='number'){const text=String(field.input.value).trim();values[spec.key]=/^[0-9]+$/.test(text)?parseInt(text,10):text;}
    else if(spec.kind==='secret')values[spec.key]=String(field.input.value);
    else if(spec.kind==='file')values[spec.key]=(field.input.files&&field.input.files[0])||null;
    else if(spec.kind==='textarea')values[spec.key]=String(field.input.value).trim()===''?'':String(field.input.value);      /* (kept as typed; only an all-blank box reads as empty) */
    else values[spec.key]=String(field.input.value).trim();
  });
  return values;
}
/* a sheet's intro or again line may be a function of the account's factors; it is read when shown and again when the account has been read */
function sheetWords(sheet,words){return typeof words==='function'?words(sheet.factors):words;}
/* a sheet with password and code fields reads the account the way the adapter sheet does; a field the account cannot fill is hidden (an account the page could not read, or one with neither, keeps both) */
async function readSheetFactors(sheet){
  let account=null;try{const read=await api('/api/v1/account');if(read.status===200)account=read.body;}catch(error){account=null;}
  if(A.sheet!==sheet)return;
  const factors={password:!!(account&&account.password&&account.password.set),code:!!(account&&account.authenticator==='active')};
  if(!factors.password&&!factors.code)return;
  sheet.factors=factors;
  sheet.fields.forEach(field=>{if((field.spec.proof||field.spec.factor)&&!factors[field.spec.key]){field.factorHidden=true;field.wrap.hidden=true;}
    else if(field.spec.aloneLabel&&!factors.password&&field.wrap.children[0])field.wrap.children[0].textContent=field.spec.aloneLabel;});      /* (the one code field left reads on its own, without "if you use one" or "Or") */
  $('admin-sheet-intro').textContent=sheetWords(sheet,sheet.spec.intro)||'';
}
function openAction(spec){
  closeSheet(false);
  const sheet={spec:spec,key:null,previews:[],busy:false,reviewed:false,fields:[],factors:{password:false,code:false},trigger:document.activeElement||null};      /* (the account's factors, none until read: a sheet that asks for them shows both fields and the words for both until then) */
  A.sheet=sheet;
  $('admin-sheet-title').textContent=spec.title;
  $('admin-sheet-intro').textContent=sheetWords(sheet,spec.intro)||'';
  const fieldsBox=$('admin-fields');fieldsBox.replaceChildren();
  (spec.fields||[]).concat(spec.extraFields||[]).forEach(fieldSpec=>{const field=buildField(fieldSpec,sheet);sheet.fields.push(field);fieldsBox.append(field.wrap);});
  showFieldsWhen(sheet);
  if(typeof spec.stepUp==='function')sheet.fields.forEach(field=>{if(field.spec.proof)field.wrap.hidden=true;});
  $('admin-sheet-body').replaceChildren();clearSheetError();
  $('admin-confirm').textContent='Confirm';$('admin-confirm').disabled=true;
  const asked=sheet.fields.filter(field=>!(field.spec.proof&&typeof spec.stepUp==='function'));      /* (M6-AUTH: proof fields asked only after the preview do not need a Review of their own) */
  $('admin-review').hidden=asked.length===0;
  sheet.hasReview=asked.length>0;      /* (the dialog has a Review step of its own when it asks something before the preview; otherwise it previews itself on opening) */
  if(sheet.fields.some(field=>field.spec.proof||field.spec.factor))readSheetFactors(sheet);
  $('admin-sheet').hidden=false;
  modalOn($('admin-sheet'),restore=>closeSheet(restore));
  $('admin-sheet-title').focus();
  fieldsBox.oninput=null;
  if(spec.direct){      /* QTA-c: a change the page judges itself and sends bound to the controller's own precondition; there is no separate preview read */
    sheet.direct=true;$('admin-review').hidden=true;
    if(typeof spec.tools==='function')spec.tools(sheet).forEach(node=>fieldsBox.append(node));
    fieldsBox.oninput=()=>directSync(sheet);
    directStart(sheet);return;
  }
  if(asked.length===0&&!spec.hold)review();
}
/* QTA-c: read the precondition once (the yes is bound to it), then judge the fields on every change; a blocked judgement shows its words and keeps the yes off */
async function directStart(sheet){
  const body=$('admin-sheet-body');body.replaceChildren(el('p','quiet','Reading the current state from the controller…'));
  $('admin-confirm').disabled=true;sheet.reviewed=false;sheet.digest=null;
  try{
    const reading=await shell().act.readPrecondition(sheet.spec.intent,sheet.spec.target);
    if(A.sheet!==sheet)return;
    sheet.digest=reading.precondition_digest;
  }catch(error){if(A.sheet===sheet){body.replaceChildren();sheetError(error.message||'The controller could not be reached, so nothing was done.');}return;}
  directSync(sheet);
}
function directSync(sheet){
  if(A.sheet!==sheet||!sheet.direct||!sheet.digest)return;
  const judged=sheet.spec.judge(readValues(sheet));
  sheet.previews=[];sheet.asked=(sheet.asked||0)+1;
  if(judged.remote){directRemote(sheet,judged.params,sheet.asked);return;}
  if(judged.blocked){renderPreviews({previews:[{preview:{title:sheet.spec.title,changes:[],warnings:[],blocked:judged.blocked}}]});$('admin-confirm').disabled=true;sheet.reviewed=false;return;}
  const wanted=JSON.stringify(judged.params);
  if(sheet.wanted!==wanted||!sheet.key){sheet.wanted=wanted;sheet.key=shell().act.randomKey();}
  sheet.previews=[{request:{intent:sheet.spec.intent,target:sheet.spec.target,params:judged.params},preview:judged.preview,digest:sheet.digest,key:sheet.key}];
  renderPreviews(sheet);
}
/* QTA-d2c: a lower is described by the controller (same checks as the change, nothing written); the yes is bound to that answer's digest.  Only the newest question is shown. */
async function directRemote(sheet,params,asked){
  const body=$('admin-sheet-body');$('admin-confirm').disabled=true;sheet.reviewed=false;
  body.replaceChildren(el('p','quiet','Asking the controller what lowering this limit would do…'));
  const blocked=text=>{if(A.sheet===sheet&&sheet.asked===asked){renderPreviews({previews:[{preview:{title:sheet.spec.title,changes:[],warnings:[],blocked:text}}]});$('admin-confirm').disabled=true;sheet.reviewed=false;}};
  try{
    const result=await previewApi(sheet.spec.intent,sheet.spec.target,params);
    if(A.sheet!==sheet||sheet.asked!==asked)return;
    if(result.status!==200){blocked(messageOf(result,'The controller could not describe this change, so nothing was done.'));return;}
    const wanted=JSON.stringify(params);
    if(sheet.wanted!==wanted||!sheet.key){sheet.wanted=wanted;sheet.key=shell().act.randomKey();}
    sheet.previews=[{request:{intent:sheet.spec.intent,target:sheet.spec.target,params:params},preview:result.body.preview,digest:result.body.precondition_digest,key:sheet.key}];
    renderPreviews(sheet);
  }catch(error){blocked('The controller did not answer, so nothing was done.');}
}
/* Enter in a single-line field does what the dialog's next button does: Confirm when it is on, else Review.  It presses the button itself, so the same checks and the same busy guard apply and a second Enter finds the button already off. */
function sheetEnter(event){
  const target=event.target;const name=String((target&&(target.tagName||target.tag))||'').toLowerCase();
  if(name!=='input'||event.isComposing)return;
  if(['checkbox','radio','button','submit'].includes(String(target.type||'text').toLowerCase()))return;
  const sheet=A.sheet;if(!sheet||sheet.direct||typeof sheet.hasReview!=='boolean')return;      /* (only a dialog that declared its kind in openAction; the others keep their own buttons) */
  const confirmButton=$('admin-confirm'),reviewButton=$('admin-review');
  /* a dialog with a Review step: Enter only reviews, and does nothing once Confirm shows, so a change is never confirmed without the person pressing Confirm; a dialog without one reviews itself on opening, so Enter confirms */
  const button=sheet.hasReview?((!reviewButton.hidden&&!reviewButton.disabled)?reviewButton:null):((!confirmButton.hidden&&!confirmButton.disabled)?confirmButton:null);
  if(!button)return;
  event.preventDefault();button.click();
}
async function review(){
  const sheet=A.sheet;if(!sheet||sheet.busy)return;
  if(sheet.draft)return flowReview();      /* (the Connect an assistant sheet reviews its own plan) */
  if(sheet.direct){await directStart(sheet);return;}
  clearSheetError();
  let requests;
  const body=$('admin-sheet-body');body.replaceChildren(el('p','quiet','Reading the current state from the controller…'));
  try{requests=sheet.spec.requests(readValues(sheet));if(requests&&typeof requests.then==='function'){$('admin-confirm').disabled=true;sheet.busy=true;try{requests=await requests;}finally{sheet.busy=false;}if(A.sheet!==sheet)return;}}catch(error){body.replaceChildren();sheetError(error.message||'Check what you entered.');return;}
  $('admin-confirm').disabled=true;sheet.busy=true;sheet.previews=[];
  try{
    const prefix='ui-admin-'+Date.now().toString(36);
    for(let index=0;index<requests.length;index+=1){
      const request=requests[index];
      const result=await previewApi(request.intent,request.target,request.params);
      if(A.sheet!==sheet)return;
      if(result.status!==200){
        body.replaceChildren();
        sheetError(messageOf(result,'The controller could not describe this change, so nothing was done.'));
        if((result.status===401||result.status===403)&&!foreign(result)){await (A.mode==='token'?loadSession():Promise.resolve());}
        return;
      }
      if(result.body.preview&&typeof result.body.preview.plan_digest==='string')request.params=Object.assign({},request.params,{plan_digest:result.body.preview.plan_digest});   /* a plan made from a lookup is bound to what was shown: confirming is refused if the controller finds something else */
      sheet.previews.push({request:request,preview:result.body.preview,digest:result.body.precondition_digest,key:shell()?shell().act.randomKey():prefix+'-'+index});
    }
    renderPreviews(sheet);
  }catch(error){body.replaceChildren();sheetError('The controller did not answer, so nothing was done.');}
  finally{sheet.busy=false;}
}
function workstationCommand(command){
  const box=el('div','workstation-command');
  const code=el('code','',String(command));code.style.cssText='display:block;white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-word;max-width:100%';
  box.append(code);const row=buttonRow();row.append(copyButton('Copy the command',String(command)));box.append(row);
  return box;
}
function renderPreviews(sheet){
  const body=$('admin-sheet-body');body.replaceChildren();
  let blocked=false;
  sheet.previews.forEach(entry=>{
    const preview=entry.preview;
    const item=el('div','item');
    if(preview.title!==$('admin-sheet-title').textContent)item.append(el('h4','',preview.title));      /* (the dialog's own heading already says it; a second heading with the same words is not repeated) */
    const list=el('ul','plain');preview.changes.forEach(line=>list.append(el('li','',line)));item.append(list);
    if(preview.note)item.append(el('p','',preview.note));
    preview.warnings.forEach(line=>item.append(el('p','warning',line)));
    if(preview.ends_your_session)item.append(el('p','warning','This ends your admin session.'));
    if(preview.blocked){blocked=true;const stop=el('p','error','This cannot be done: '+preview.blocked);stop.setAttribute('role','alert');item.append(stop);}
    if(Array.isArray(preview.skipped)&&preview.skipped.length){      /* FC-UPLOAD-INTENT W5: what only the workstation may change is its own list, each with its exact command */
      item.append(el('p','quiet','Not changed here. Change these at the workstation:'));
      const rows=el('ul','plain');
      preview.skipped.forEach(entry=>{const row=el('li','');row.append(el('strong','',String(entry.key)));row.append(workstationCommand(entry.command));rows.append(row);});
      item.append(rows);
    }
    if(preview.blocked&&typeof preview.workstation_command==='string'&&preview.workstation_command)item.append(workstationCommand(preview.workstation_command));
    body.append(item);
  });
  const confirm=$('admin-confirm');
  confirm.textContent=sheet.previews.length>1?'Confirm all '+sheet.previews.length:(sheet.previews[0]?sheet.previews[0].preview.confirm_label||'Confirm':'Confirm');
  confirm.disabled=blocked||!sheet.previews.length;
  if(typeof sheet.spec.stepUp==='function')sheet.fields.forEach(field=>{if(field.spec.proof)field.wrap.hidden=field.factorHidden===true||!sheet.previews.some(entry=>!entry.preview.blocked&&sheet.spec.stepUp(entry));});      /* (PX-6a: the password and code are asked for only when the preview weakens) */
  sheet.reviewed=!blocked;
}
async function confirm(){
  const sheet=A.sheet;
  if(sheet&&(sheet.draft||sheet.flow))return flowConfirm();      /* (the Connect an assistant sheet runs its own steps) */
  if(!sheet||sheet.busy||!sheet.reviewed||!sheet.previews.length)return;
  sheet.busy=true;$('admin-confirm').disabled=true;clearSheetError();
  const outcomes=[];let issued=null;
  /* a change that carries a key's value or a proof code: both are wiped as soon as the request is sent, so after any answer but success the person types them again and reviews again
     (a review makes a new idempotency key; re-confirming the old one would send nothing and use up an attempt) */
  const proofBase=entry=>typeof sheet.spec.stepUp==='function'?sheet.spec.stepUp(entry):(sheet.spec.stepUp?{purpose:sheet.spec.stepUp,check_id:entry.request.target,binding:entry.preview.binding}:null);      /* PX-6a: a step-up spec may be a function of the preview that names the proof's fields, or null when this preview needs none (a tightening) */
  const typed=sheet.previews.some(entry=>entry.request.stepUp)||sheet.previews.some(entry=>proofBase(entry))||sheet.previews.some(entry=>entry.request.secret!==undefined&&entry.request.secret!==null);
  const live=()=>A.sheet===sheet;      /* (FC-37.6a: the sheet may have been closed, by a bar switch, while this was on its way: the result is then said on the page, and nothing in a newer sheet is touched) */
  const report=message=>{if(live())sheetError(message);else said(message);};
  const again=sheetWords(sheet,sheet.spec.again)||'Type the value and the code again, then select Review.';
  const retype=message=>{sheet.busy=false;sheet.reviewed=false;if(live())$('admin-confirm').disabled=true;report(message+' '+again);};
  const halt=message=>{sheet.busy=false;if(live())$('admin-confirm').disabled=false;report(message);};      /* (R22: said as it is, with no request to type anything again) */
  try{
    for(const entry of sheet.previews){
      const door=shell();
      const base=entry.request.stepUp?null:proofBase(entry);
      if(entry.request.stepUp){      /* FC-UPLOAD-INTENT W2: the confirmation of who is asking, earned for exactly this plan and spent by the confirm */
        const earned=await earnProof(sheet,entry);
        if(!earned){sheet.busy=false;if(live())$('admin-confirm').disabled=false;return;}
        entry.request.secret={step_up:earned};
      }else if(base){      /* P8-04 b2a: a fresh password or authenticator proof, earned for exactly this change (its target and the binding the preview gave), spent once at confirm */
        const values=readValues(sheet),payload=Object.assign({},base);
        if(values.password)payload.password=values.password;
        if(values.code)payload.code=values.code;
        if(!values.password&&!values.code){sheet.busy=false;if(live())$('admin-confirm').disabled=false;report(factorWords(sheet.factors,'Type your password or your authenticator code to confirm that it is you. Nothing was changed.','Type your password to confirm that it is you. Nothing was changed.','Type your authenticator code to confirm that it is you. Nothing was changed.'));return;}
        const proved=await send('/api/v1/step-up',payload);
        wipeSecrets(sheet);      /* (the password and the code are gone from the page as soon as they are sent) */
        if(foreign(proved)){halt(messageOf(proved,''));return;}      /* (R22: a proxy in front refused it: the password or code was never checked, so it is not asked for again) */
        if(proved.status===401){retype(refusedProofWords(sheet.factors,'. Nothing was changed, and you are still signed in',{both:CODE_ONCE+'.',password:'.',code:CODE_ONCE+'.'}));return;}
        if(proved.status!==200||!proved.body.step_up||!proved.body.step_up.proof){retype(messageOf(proved,'The confirmation was not accepted, so nothing was changed.'));return;}
        entry.request.secret={step_up:proved.body.step_up.proof};
      }
      const envelope=door.act.buildEnvelope(entry.request.intent,entry.request.target,Object.assign({},entry.request.params,entry.request.secret||{}),entry.digest,entry.key);
      /* the shared door sends an intent within its deadline and, if no answer comes, keeps the key and digest for the same request (FC-37.1); the page's own headers carry an emergency session */
      const result=door.act.sendIntent?await door.act.sendIntent(envelope,headers({'Content-Type':'application/json'})):await send('/api/v1/intents',envelope);
      entry.request.secret=null;
      if(result.body&&result.body.idempotent_replay===true){if(live())closeSheet(true);said(result.body.message);await loadOverview();if(A.mode==='token')await loadSession();sheet.busy=false;return;}      /* (R1) an answer from the record of an earlier request: said as that, and the page read again */
      if(result.status===200&&result.body.outcome==='SUCCEEDED'){outcomes.push(result.body);if(result.body.once)issued={once:result.body.once,result:result.body.result};continue;}
      if(result.status===412){if(typed){retype('This changed since you looked.');return;}sheet.busy=false;if(!live()){said('This changed since you looked, so nothing more was done here. Open it again to see the change as it is now.');return;}await review();sheetError('This changed since you looked; review it again. The change as it is now is shown above.');return;}
      if(foreign(result)){report((outcomes.length?outcomes.length+' of '+sheet.previews.length+' changes were made. ':'')+messageOf(result,''));sheet.busy=false;if(live())$('admin-confirm').disabled=false;return;}      /* (R22: not the controller's refusal: the session is kept and nothing is asked for again) */
      if(result.status===401){
        if(A.mode==='emergency'){forgetHeld();A.secret=null;if(live())closeSheet(false);hideSections();renderSession();state('The emergency session ended.');}
        else{if(live())closeSheet(false);$('token-panel').hidden=false;state('This controller no longer accepts the saved access token. Enter a new one.');}
        return;
      }
      if(typed){retype(messageOf(result,'The request was not accepted (status '+result.status+'). Nothing more was done.'));return;}
      report((outcomes.length?outcomes.length+' of '+sheet.previews.length+' changes were made. ':'')+messageOf(result,'The request was not accepted (status '+result.status+'). Nothing more was done.'));
      if(result.status===403&&A.mode==='token')await loadSession();
      sheet.busy=false;if(live())$('admin-confirm').disabled=false;return;
    }
    if(live())closeSheet(true);
    said(typeof sheet.spec.done==='function'?sheet.spec.done(outcomes):(sheet.spec.done||'Done.'));
    if(issued)showIssued(issued,sheet.spec);
    sheet.busy=false;
    await loadOverview();
    if(A.mode==='token')await loadSession();
  }catch(error){
    if(typed){if(sheet.spec.stepUp){retype(unknown(error,'The controller did not answer, so it is not known whether the change was made. Look at the '+(sheet.spec.lookAt||'Checks card')+' first.'));return;}
    const was=sheet.spec.removal?'removed':'entered',where=sheet.spec.removal?'it is still there':'it is not there';retype(error&&error.outcomeUnknown?'No answer came in time, so it is not known whether the key was '+was+'. Look at the list first; if '+where+',':'The controller did not answer, so it is not known whether the key was '+was+'. Look at the list first; if '+where+',');}
    else{report(unknown(error,'The controller did not answer, so it is not known whether this was done. Look first: Cancel and look at the list, then do it again. From this page, within 15 minutes and until the page is reloaded, the same request is treated as the same request; after a reload, in another tab or later it may run again.'));
      sheet.busy=false;if(live())$('admin-confirm').disabled=false;}
  }finally{wipeSecrets(sheet);}
}

/* ---- a new token is shown once ---- */
function copyButton(label,text){
  const button=action(label,()=>{try{if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(text).then(()=>said('Copied.'),()=>said('Your browser would not copy it; select the text and copy it yourself.'));return;}}catch(error){}said('Your browser would not copy it; select the text and copy it yourself.');});
  return button;
}
function showSetupCode(issued){
  const once=issued.once,result=issued.result||{};
  const body=$('issued-body');body.replaceChildren();
  body.append(el('p','',(result.account||'The person')+' · valid until '+when(result.expires_at,true)+' · works once'+(result.sessions_ended?' · '+plural(result.sessions_ended,'sign-in ended','sign-ins ended'):'')+(result.authenticator_cleared?' · authenticator cleared':'')));
  const codeBox=el('div','item');codeBox.append(el('p','quiet','Setup code'));codeBox.append(el('code','secret',once.setup_code));
  const row=buttonRow();row.append(copyButton('Copy the code',once.setup_code));codeBox.append(row);body.append(codeBox);
  if(once.setup_code_link){
    const linkBox=el('div','item');linkBox.append(el('p','quiet','Sign-in link (opens the sign-in page with the code filled in; the part after # never reaches the server)'));
    linkBox.append(el('code','secret',once.setup_code_link));
    const linkRow=buttonRow();linkRow.append(copyButton('Copy the link',once.setup_code_link));linkBox.append(linkRow);body.append(linkBox);
  }
  if(once.qr_svg){
    const qrBox=el('div','item');qrBox.append(el('p','quiet','Scan this QR code with the person\'s camera. It holds '+once.qr_encodes+'.'));
    const frame=el('div','qr-box');const image=el('img');image.alt='QR code holding '+once.qr_encodes;image.src='data:image/svg+xml;charset=utf-8,'+encodeURIComponent(once.qr_svg);
    frame.append(image);qrBox.append(frame);body.append(qrBox);
  }
  $('issued-warning').textContent='This is the only time the setup code is shown. ForgeCommand keeps only a digest of it, so it cannot show it again; if it is lost, issue a new one (that replaces this one).';
  $('issued-panel').hidden=false;A.issued=true;
  $('issued-title').textContent='Setup code for '+(result.account||'a person');
  if(typeof $('issued-panel').scrollIntoView==='function')$('issued-panel').scrollIntoView({block:'nearest'});
  $('issued-title').focus();
}
function showIssued(issued,spec){
  if(issued&&issued.once&&issued.once.setup_code){showSetupCode(issued);return;}
  if(issued&&issued.once&&issued.once.code){showEnrollmentCode(issued);return;}
  const once=issued.once,result=issued.result||{};
  $('issued-warning').textContent='This is the only time the token is shown. ForgeCommand keeps only a hash, so it cannot show it again; if it is lost, issue a new one.';
  const body=$('issued-body');body.replaceChildren();
  const who=el('p','',(result.device||'The device')+(result.account?' of '+result.account:'')+' · '+(result.access==='full'?'full access':'read only')+' · expires '+when(result.expires_at));
  body.append(who);
  const tokenBox=el('div','item');
  tokenBox.append(el('p','quiet','Token'));
  const code=el('code','secret',once.token);tokenBox.append(code);
  const row=buttonRow();row.append(copyButton('Copy the token',once.token));tokenBox.append(row);
  body.append(tokenBox);
  if(once.sign_in_link){
    const linkBox=el('div','item');linkBox.append(el('p','quiet','Sign-in link (opens the pages on the device and signs it in; the part after # never reaches the server)'));
    linkBox.append(el('code','secret',once.sign_in_link));
    const linkRow=buttonRow();linkRow.append(copyButton('Copy the link',once.sign_in_link));linkBox.append(linkRow);body.append(linkBox);
  }
  const qrBox=el('div','item');
  qrBox.append(el('p','quiet','Scan this QR code with the device\'s camera. It holds '+once.qr_encodes+'.'));
  const frame=el('div','qr-box');
  const image=el('img');image.alt='QR code holding '+once.qr_encodes+' for '+(result.device||'the device');
  image.src='data:image/svg+xml;charset=utf-8,'+encodeURIComponent(once.qr_svg);
  frame.append(image);qrBox.append(frame);body.append(qrBox);
  $('issued-panel').hidden=false;A.issued=true;
  $('issued-title').textContent='New access token for '+(result.device||'a device');
  if(typeof $('issued-panel').scrollIntoView==='function')$('issued-panel').scrollIntoView({block:'nearest'});
  $('issued-title').focus();
}
function closeIssued(){
  $('issued-body').replaceChildren();$('issued-panel').hidden=true;A.issued=false;
  said('The secret is no longer shown. It cannot be shown again; issue a new one if it was lost.');
}

/* ---- starting and ending the session ---- */
function startSession(){
  /* M6-AUTH (ECO-D-188 A): starting the session asks once for the password or authenticator code (a step-up proof, spent by the start); most changes inside the session are not asked again, and the intents in STEP_UP_INTENTS are.
     The preview says when no proof is needed (a fresh sign-in through the identity provider) and, for an account with neither, what to do instead (preview.blocked). */
  openAction({title:'Start an admin session',intro:f=>factorWords(f,'Type your password or your authenticator code','Type your password','Type your authenticator code')+' to start the session. While it is active, each change is shown and confirmed, and most changes do not ask for your '+factorWords(f,'password or code','password','code')+' again. Some sensitive ones do, such as importing a settings file or turning an adapter on. The session is tied to this device.',
    stepUp:entry=>entry.preview.step_up||null,again:f=>'Select Review again, then type your '+factorWords(f,'password or code','password','code')+' again.',lookAt:'admin session status at the top of this page',
    fields:passwordProofFields(),requests:()=>[{intent:'admin.session.start',target:'session',params:{}}],done:'The admin session started.'});
}
function endSession(){
  openAction({title:'End the admin session',requests:()=>[{intent:'admin.session.end',target:'session',params:{}}],done:'The admin session ended.',ending:true});
}

/* ---- the emergency sign-in ---- */
async function emergencySignIn(event){
  event.preventDefault();
  const input=$('emergency-input');const passphrase=input.value;input.value='';
  const error=$('emergency-error');error.hidden=true;error.textContent='';
  if(!passphrase.trim())return;
  $('emergency-submit').disabled=true;
  try{
    const result=await send('/api/v1/admin/emergency/sign-in',{passphrase:passphrase});
    if(result.status===200&&result.body.session){
      A.secret=result.body.session;
      said(result.body.message||'Signed in as the emergency administrator.');
      state('');
      renderSession();
      await loadOverview();
    }else{
      error.textContent=messageOf(result,'The sign-in was not accepted. Nothing was done.');error.hidden=false;
    }
  }catch(failure){error.textContent=unknown(failure,'The controller did not answer. Check that you are on the workstation and try again.');error.hidden=false;}
  finally{$('emergency-submit').disabled=false;}
}

/* ---- machines (Stage 18a, D-037, D-043, D-044) ---- */
/* A machine joins with a one-time code, starts quarantined and gets no work until an administrator or an operator approves it and its test job passes. A new code is shown once. */
function machinesView(){return (A.overview&&A.overview.machines)||null;}
/* R76 (ECO-D-419 B), RC-S6: skill text goes to a managed machine that reports skills; tool connections and shared folders stay on the controller machine.  The words hold for every machine kind, because the page is not sent each machine's trust zone or skills flag.  Each machine block says so, and the Enable and Assign sheets of a skill name the machines that can take work.  The page decides nothing; it reads the lists the controller already sends. */
const SKILLS_STAY_HERE='A machine an administrator marked managed gets skill text once its worker reports skills (a cluster once its image has reported them). A machine not marked managed, an older worker that does not report skills (update the worker to a build that reports skills) and a machine flagged after two skill mismatches in a row get none, so a step with a skill waits for or runs on the controller machine. Tool connections stay on the controller machine, and a step that needs one waits for it. Shared folders reach a managed machine that reports folders as a read-only copy when the folder allows remote use. Otherwise a step that needs one waits for the controller machine, and stops before it starts if the controller machine cannot take it.';
/* RC-S7: with the per-machine facts the controller now sends (reports_skills, reports_folders, skills_flagged, trust_zone) a machine block says only what applies to it; without them the RC-S6 words above stand.  Worker-reported values are read as booleans and shown as text only. */
const SKILL_LINES={
  ok:'Gets skill text for steps with skills.',
  flagged:'Flagged after two skill mismatches in a row, so it gets no skill text until the flag is cleared (run forgecommand machines clear-skills-flag). A step with a skill waits for or runs on the controller machine.',
  unmanaged:'Not marked managed, so a step with a skill waits for or runs on the controller machine.',
  silent:'Its worker does not report skills (update the worker), so a step with a skill waits for or runs on the controller machine.'
};
const TOOLS_STAY_HERE='They stay on the controller machine, and a step that needs one waits for it.';
const FOLDERS_REACH='They reach it as a read-only copy when the folder allows remote use. Otherwise a step that needs one waits for the controller machine, and stops before it starts if the controller machine cannot take it.';
const FOLDERS_NOT_HERE='They do not reach it (it is not managed, or its worker does not report folders). A step that needs one waits for the controller machine, and stops before it starts if the controller machine cannot take it.';
/* RC-F3d: folders_flagged is true once two folder copies in a row did not match their manifest on this machine.  Read as a boolean only; a controller that does not send it shows the words above. */
const FOLDERS_FLAGGED='Flagged after two folder copies in a row did not match their manifest, so no copies go to it until the flag is cleared (use Clear folders flag, or run forgecommand machines clear-folders-flag). A step that needs one waits for the controller machine, and stops before it starts if the controller machine cannot take it.';
function machineReachWords(machine){
  const known=machine&&typeof machine.reports_skills==='boolean'&&typeof machine.reports_folders==='boolean'&&typeof machine.skills_flagged==='boolean';
  if(!known)return SKILLS_STAY_HERE;
  const managed=machine.trust_zone==='managed';
  const skills=!managed?SKILL_LINES.unmanaged:machine.skills_flagged?SKILL_LINES.flagged:!machine.reports_skills?SKILL_LINES.silent:SKILL_LINES.ok;
  const folders=managed&&machine.reports_folders?(machine.folders_flagged===true?FOLDERS_FLAGGED:FOLDERS_REACH):FOLDERS_NOT_HERE;
  return 'Skills: '+skills+' Tool connections: '+TOOLS_STAY_HERE+' Shared folders: '+folders;
}
function skillsReachLine(machine){
  const caps=capsView();
  const on=caps&&caps.readable?(caps.skills||[]).filter(skill=>skill.status==='enabled').map(skill=>skill.name||skill.id):null;
  return el('p','quiet',machineReachWords(machine)+(on===null?'':on.length?' Skills on now: '+on.join(', ')+'.':' No skill is on now.'));
}
/* RC-F3d: the Clear action beside the line of a machine whose folders flag is set.  The controller checks again and refuses when there is no flag to clear. */
function folderFlagLines(machine){
  if(!machine||machine.folders_flagged!==true||!machineTakesWork(machine))return [];
  const row=buttonRow();
  row.append(action('Clear folders flag',()=>clearFoldersFlag(machine),true));
  return [row];
}
function clearFoldersFlag(machine){
  openAction({title:'Clear the folders flag on '+machine.machine_id,
    intro:'Copies of shared folders were kept off '+machine.machine_id+' after two copies in a row did not match their manifest. Clear the flag once the cause is fixed. If two more copies in a row do not match, the flag is set again.',
    fields:[{key:'reason',label:'Why (kept in the audit record with your name)',kind:'text',value:''}],
    requests:v=>[{intent:'admin.machines.clear_folders_flag',target:machine.machine_id,params:{reason:v.reason}}],
    done:'The flag is cleared. Steps that use shared folders may be sent to this machine again.'});
}
function machineTakesWork(machine){return machine.state!=='REFUSED'&&machine.state!=='REVOKED';}
function otherMachinesForWork(){
  const view=machinesView();
  if(!view||!view.readable)return [];
  return (view.machines||[]).filter(machine=>machine.state==='APPROVED').map(machine=>machine.machine_id)
    .concat((view.ssh_machines||[]).filter(machine=>!machine.unreadable&&machine.state==='APPROVED'&&machine.ready).map(machine=>machine.machine_id))
    .concat((view.clusters||[]).filter(cluster=>!cluster.unreadable&&cluster.state==='APPROVED'&&cluster.ready).map(cluster=>cluster.cluster_id));
}
function skillsStopWords(){
  const names=otherMachinesForWork();
  if(!names.length)return '';
  const list=names.length>1?names.slice(0,-1).join(', ')+' or '+names[names.length-1]:names[0];
  return ' A step with this skill can go to '+list+' only if that machine is marked managed and its worker reports skills; otherwise the step waits for or runs on the controller machine.';
}
const CODE_LIFETIMES=[{value:'3600',label:'1 hour'},{value:'14400',label:'4 hours'},{value:'86400',label:'1 day'}];
const HEALTH_WORDS={connected:'Connected',disconnected:'Disconnected',unknown:'Not known',never:'Never connected',refused:'Refused',revoked:'Revoked'};
function checkLine(name,check){return (check&&check.ok?'Passed':'FAILED')+' · '+name+(check&&check.detail?' ('+check.detail+')':'');}
function createCode(){
  const view=machinesView();
  openAction({title:'Create an enrollment code',intro:'The code lets one machine join. It works once, is shown once, and the machine starts quarantined: you can see it, but it gets no work until it is approved.',
    fields:[{key:'machine',label:'The machine\'s ID (for example example-machine: lower-case letters, digits and dashes)',kind:'text',value:''},{key:'lifetime',label:'The code works for',kind:'select',value:'3600',options:CODE_LIFETIMES}],
    requests:v=>[{intent:'admin.machines.create_code',target:String(v.machine||''),params:{ttl_seconds:parseInt(v.lifetime,10)}}],done:'The code was created. It is shown below, once.',issues:true,view:view});
}
function approveMachine(machine){
  const view=machinesView();
  const repositories=(view&&view.repositories)||[];
  /* a cluster whose pods cannot have their own user namespace is approved at the lower trust level only (an administrator only); every other machine chooses between restricted and managed */
  const lower=machine.kind==='KUBERNETES'&&machine.isolation==='pod-only';
  const zones=(lower?['untrusted']:(view.trust_zones||['restricted'])).map(zone=>({value:zone,label:(view.trust_words||{})[zone]||zone}));
  openAction({title:'Approve '+machine.machine_id,intro:(lower?'LOWER TRUST: this cluster cannot give a pod its own user namespace, so its agents run without the worker\'s sandbox and no documents reach it. ':'')+'Approving records your choices. The machine then runs one small test job that the controller checks; it gets real work only when that passes.',
    fields:[{key:'zone',label:'Trust zone',kind:'select',value:lower?'untrusted':'restricted',options:zones},{key:'repositories',label:'Repositories it may work on',kind:'checkboxes',options:repositories.map(name=>({value:name,label:name}))},
      {key:'concurrency',label:'Steps at once (1 to 64)',kind:'number',value:'1'}],
    requests:v=>{
      if(!v.repositories.length)throw new Error('Choose at least one repository.');
      if(typeof v.concurrency!=='number'||v.concurrency<1||v.concurrency>64)throw new Error('Steps at once is a whole number from 1 to 64.');
      return [{intent:'machine.approve',target:machine.machine_id,params:{trust_zone:v.zone,repositories:v.repositories,concurrency:v.concurrency}}];},
    done:'The approval is recorded. The machine\'s test job runs next.'});
}
function refuseMachine(machine){
  openAction({title:'Refuse '+machine.machine_id,intro:'The machine\'s certificate stops working at once. To use that machine, enroll it again with a new code under a new ID.',
    fields:[{key:'reason',label:'Why (kept in the audit record)',kind:'text',value:''}],
    requests:v=>{if(!v.reason)throw new Error('Say why, in a few words.');return [{intent:'machine.refuse',target:machine.machine_id,params:{reason:v.reason}}];},done:'The machine was refused.'});
}
function revokeMachine(machine){
  openAction({title:'Revoke '+machine.machine_id,intro:'Its access ends at once and no new work is offered. This cannot be undone.',
    fields:[{key:'reason',label:'Why (kept in the audit record)',kind:'text',value:''}],
    requests:v=>[{intent:'admin.machines.revoke',target:machine.machine_id,params:v.reason?{reason:v.reason}:{}}],done:'The machine was revoked.'});
}
function abandonMachine(machine){
  openAction({title:'Declare the work of '+machine.machine_id+' lost',intro:'Use this only when the machine is gone or you know its agents have stopped. The steps held on it are released and handed to a person.',
    fields:[{key:'reason',label:'Why (kept in the audit record)',kind:'text',value:''}],
    requests:v=>[{intent:'admin.machines.abandon',target:machine.machine_id,params:v.reason?{reason:v.reason}:{}}],done:'The machine\'s work was declared lost.'});
}
// FC-PX-11 P3 (ECO-D-138): what the machine's last report said of its space guard (ui-reference/admin.png, the Machines card: one line per fact, below the trust line).
function spaceGuardLines(guard){
  if(!guard||typeof guard!=='object')return [];
  const out=[];
  if(guard.state==='degraded')out.push(['warning','Space guard: DEGRADED. A job was stopped for disk space but some of its processes outlived the kill (likely blocked disk I/O); this machine takes no new job until they are gone or its worker restarts. '+((guard.degraded_jobs||[]).length?'Jobs: '+guard.degraded_jobs.join(', ')+'.':'')]);
  else if(guard.state==='pressure')out.push(['warning','Space guard: the jobs folder is low on disk space; this machine takes no new job until free space is back above its floor.']);
  (guard.released||[]).forEach(item=>out.push(['warning','Space guard released the kept folder of job '+item.job_id+(item.released_at?' at '+when(new Date(item.released_at*1000).toISOString(),true):'')+': '+(item.by&&item.by!=='space-guard'?'released by '+item.by+(item.why?' ('+item.why+')':'')+'; only that folder was deleted.':'the disk stayed low for too long, so its partial work was deleted.')]));
  signalBoundLines(guard).forEach(line=>out.push(line));
  return out;
}
/* PX-R8 S5 (ECO-D-145, ECO-D-146; ui-reference/admin.png, the Machines card: one line per fact, a small button row per folder).  A RETAINED folder is one the audited space-guard-reset kept; it is deleted
   only by an audited per-folder release.  The page decides nothing: the controller refuses a release the machine's report does not allow, and the machine checks again before it deletes. */
const RELEASE_STATES={sent:'asked; waiting for the machine to answer',expired:'expired: the machine did not answer within an hour; it is no longer sent and you may ask again',released:'released: the folder was deleted',refused:'refused by the machine',failed:'failed on the machine (admission stays closed)'};
const RELEASE_L1='Limitation: the runtime stop guard is Preview, off by default, and gives no stop guarantee: a job that exceeds its disk estimate can fill the worker disk.';
function releaseStateWords(made){      /* PX-R9 S3: the contract's states; accepted keeps the state sent; a late answer is shown, never a state change */
  return (made.state==='sent'&&made.accepted?'accepted: the machine is deleting it':(RELEASE_STATES[made.state]||made.state))+(made.detail?' ('+made.detail+')':'')+(made.late_result?'; the machine answered later: '+made.late_result+(made.late_detail?' ('+made.late_detail+')':''):'');
}
function releaseRefusedWords(item,guard){
  if(guard.retained_contract!==2||!item.retention_id)return 'This worker needs updating before a RETAINED folder can be released.';
  if(item.group==='live')return 'Cannot be released while its job group has live processes.';
  if(item.group==='unreadable')return 'Cannot be released while its job group cannot be read.';
  if(item.releasable!==true)return 'The machine would refuse a release now (its record cannot be written, or the job is held or has processes that outlived their stop).';
  return '';
}
function retainedFolderLines(machine){
  const guard=machine.space_guard,out=[];
  if(!guard||typeof guard!=='object'||guardOff(guard))return out;      /* ECO-D-157 ruling 3: a guard-off worker is never offered a release (it keeps no RETAINED folder) */
  const kept=guard.retained||[],asked=machine.retained_releases||[];
  if(kept.length||asked.length)out.push(el('p','quiet','RETAINED folders: kept by the audited space-guard-reset and never released by the 300 s pressure rule. A release deletes only that folder; it never reopens admission, never replaces the command-line space-guard-reset and never clears uncertain process identity. '+RELEASE_L1+' '+(guard.retained_count>kept.length?'Showing the oldest '+kept.length+' of '+guard.retained_count+'.':'')));
  const last=item=>asked.find(entry=>entry.job_id===item.job_id&&entry.retention_id===item.retention_id);
  kept.forEach(item=>{
    const box=el('div','');
    box.append(el('p','',item.job_id+' · retained '+(item.retained_at?when(new Date(item.retained_at*1000).toISOString(),true):'at an unknown time')+' · '+item.reason));
    const why=releaseRefusedWords(item,guard),made=last(item);
    if(why)box.append(el('p','warning',why));
    if(made)box.append(el('p',made.state==='refused'||made.state==='failed'||made.state==='expired'?'warning':'quiet','Last release request by '+made.requested_by+' '+when(made.requested_at,true)+': '+releaseStateWords(made)+'.'));
    const row=buttonRow(),button=action('Release',()=>releaseRetained(machine,item),true);
    if(why||(made&&made.state==='sent')){button.disabled=true;button.title=why||'A release of this folder is already waiting for the machine.';}
    row.append(button);box.append(row);out.push(box);
  });
  asked.filter(entry=>!kept.some(item=>item.job_id===entry.job_id&&item.retention_id===entry.retention_id)).slice(0,5).forEach(entry=>out.push(el('p','quiet','Release of '+entry.job_id+' asked by '+entry.requested_by+' '+when(entry.requested_at,true)+': '+releaseStateWords(entry)+'.')));
  return out;
}
function releaseRetained(machine,item){
  openAction({title:'Release the RETAINED folder '+item.job_id+' on '+machine.machine_id,
    intro:'This asks '+machine.machine_id+' to delete the folder '+item.job_id+' (retained: '+item.reason+'). It deletes only that folder. It does not reopen admission, does not replace the command-line space-guard-reset and does not clear uncertain process identity. The machine checks again and refuses while the job group has live processes or cannot be read.',
    fields:[{key:'reason',label:'Why (optional; kept in the audit record)',kind:'text',value:''}],
    requests:v=>[{intent:'admin.machines.release_retained_folder',target:machine.machine_id,params:Object.assign({job_id:item.job_id,retention_id:item.retention_id},v.reason?{reason:v.reason}:{})}],
    done:'The machine was asked to release the folder. Its answer shows on this card.'});
}
/* PX-11 W3 (D9 r1; ui-reference/admin.png, the Machines card: one line per fact, a small button in the button row).  "Forget project copies on this machine" asks the machine to delete the project
   copies it keeps for later jobs; it only removes, so no password or code.  The card shows what the machine last said it still holds and where the latest request stands. */
function projectCopyLines(machine){
  const out=[],copies=machine.project_copies;
  if(!copies||typeof copies!=='object')return out;
  const last=copies.last_report,requests=copies.requests||[];
  if(last)out.push(el('p','quiet','Project copies, last reported '+when(last.answered_at,true)+' after a forget request: '+((last.remaining||[]).join(', ')||'none held')+(last.forgotten&&last.forgotten.length?' (forgot '+last.forgotten.join(', ')+')':'')+'.'));
  else if(copies.reported_now&&copies.reported_now.length)out.push(el('p','quiet','Project copies the machine reports now: '+copies.reported_now.join(', ')+'.'));
  const newest=requests[0];
  if(newest){
    const what=newest.repository_ids?newest.repository_ids.join(', '):'every project';
    const held=(newest.remaining||[]).join(', ');
    const words={sent:newest.delivered===false?'asked, not delivered yet; the machine answers after it is sent':'asked, waiting for the machine to answer',waiting:"waiting: this machine's worker release does not take this request yet; it is sent once the machine runs this release with its project cache on",retrying:'busy on the machine: not advertised or used, and sent again until the copies are deleted'+(held?' (still held: '+held+')':''),forgotten:'forgotten',refused:'refused by the machine',failed:'failed on the machine',expired:'no answer within a day'}[newest.state]||newest.state;
    out.push(el('p',newest.state==='refused'||newest.state==='failed'?'warning':'quiet','Forget project copies ('+what+'): '+words+', asked '+when(newest.requested_at,true)+' by '+newest.requested_by+(newest.detail?' · '+newest.detail:'')+'.'));
  }
  return out;
}
function forgetProjectCopies(machine){
  openAction({title:'Forget project copies on '+machine.machine_id,
    intro:'This asks '+machine.machine_id+' to delete the project copies it keeps for later jobs. The controller stops using them at once; the next job for those projects is sent in full again. Nothing else on the machine is deleted. It only removes, so no password or code is needed.',
    requests:()=>[{intent:'admin.machines.forget_projects',target:machine.machine_id,params:{repository_ids:null}}],
    done:'The machine was asked to forget its project copies. What it still holds shows on this card after its next report.'});
}
/* RC-F2b (contract items 8 and 9; ui-reference/admin.png, the Machines card: one line per fact, a small button in the button row).  The copies of shared folders the controller sent this
   machine and has not seen removed: grant name, files, size, storage and state.  A held copy (no confirmation reached the controller) can be removed by the machine, or written off. */
const COPY_STATE_WORDS={SENT:'in use, or just ended',UNCONFIRMED:'held: nothing confirms the machine removed it'};
function copySizeWords(bytes){const n=Number(bytes)||0;return n<1024?n+' bytes':n<1048576?(n/1024).toFixed(1)+' KB':(n/1048576).toFixed(1)+' MB';}
const SWAP_WORDS={yes:'Swap on this machine is encrypted.',no:'Swap on this machine is not encrypted, so a copy kept in memory can reach the disk.',
  unknown:'This machine has not shown whether its swap is encrypted, so a copy kept in memory may reach the disk.'};
function keptWords(kind){return 'kept '+(String(kind)==='disk'?'on disk':'in '+kind);}
function copyStorageWords(item){
  if(item.storage&&item.storage_expected&&item.storage!==item.storage_expected)return keptWords(item.storage)+' (the controller expected it '+keptWords(item.storage_expected)+')';
  const kind=item.storage||item.storage_expected;
  return kind?keptWords(kind):'storage not reported';
}
function folderCopyLines(machine){
  const out=[],found=machine.folder_copies;
  if(!found||typeof found!=='object')return out;
  const copies=found.copies||[];
  const inMemory=found.snapshot_storage==='memory'||copies.some(item=>item&&(item.storage==='memory'||item.storage_expected==='memory'));
  const swap=inMemory?' '+(found.swap_encrypted==='yes'||found.swap_encrypted==='no'?SWAP_WORDS[found.swap_encrypted]:SWAP_WORDS.unknown):'';      /* RC-F2h: said only where a copy is kept in memory */
  if(found.snapshot_storage)out.push(el('p','quiet','New folder copies on this machine are '+keptWords(found.snapshot_storage)+'.'+swap));
  else if(swap)out.push(el('p','quiet',swap.trim()));
  copies.forEach(item=>{
    const box=el('div',''),files=Number(item.files)||0;
    box.append(el('p',item.held?'warning':'quiet',String(item.grant_name)+' · '+files+(files===1?' file':' files')+', '+copySizeWords(item.bytes)+' · '+copyStorageWords(item)+' · '+(COPY_STATE_WORDS[item.state]||String(item.state))+'.'));
    const made=item.removal;
    if(made)box.append(el('p',made.state==='refused'||made.state==='failed'||made.state==='expired'?'warning':'quiet','Removal asked by '+made.requested_by+' '+when(made.requested_at,true)+': '+made.state+(made.detail?' · '+made.detail:'')+'.'));
    if(item.held&&item.present===true)box.append(el('p','quiet',"The machine has reported holding this copy, so it may still be there. Remove copy is the step to take."));
    if(!item.held&&item.state==='SENT'&&item.reported_state==='removing')box.append(el('p','quiet',"The machine has reported that it is removing this copy."));
    if(item.held){
      const row=buttonRow(),remove=action('Remove copy',()=>removeFolderCopy(machine,item),true),off=action('Write off',()=>writeOffFolderCopy(machine,item),true);
      if(!item.can_remove){remove.disabled=true;remove.title=made&&made.state==='sent'?'A removal of this copy is already waiting for the machine.':'The machine is not connected, so it cannot be asked.';}
      row.append(remove);row.append(off);box.append(row);
    }
    out.push(box);
  });
  return out;
}
function removeFolderCopy(machine,item){
  openAction({title:'Remove the folder copy '+item.grant_name+' on '+machine.machine_id,
    intro:'This asks '+machine.machine_id+' to remove its copy of '+item.grant_name+' (job '+item.job_id+'). The machine checks again and refuses while the job\'s processes may still be running. Its answer shows on this card.',
    fields:[{key:'reason',label:'Why (optional; kept in the audit record)',kind:'text',value:''}],
    requests:v=>[{intent:'admin.machines.remove_folder_copy',target:machine.machine_id,params:Object.assign({job_id:item.job_id,manifest_digest:item.manifest_digest},v.reason?{reason:v.reason}:{})}],
    done:'The machine was asked to remove the copy. Its answer shows on this card.'});
}
function writeOffFolderCopy(machine,item){
  openAction({title:'Write off the folder copy '+item.grant_name+' on '+machine.machine_id,
    intro:'Writing off removes nothing. The copy may still be on the machine. It closes the attention item, and the reason is kept with your name.',
    fields:[{key:'reason',label:'Why',kind:'text',value:''}],
    requests:v=>[{intent:'admin.machines.write_off_folder_copy',target:machine.machine_id,params:{job_id:item.job_id,manifest_digest:item.manifest_digest,reason:v.reason}}],
    done:'The copy was written off.'});
}
/* PX-R6 (ECO-D-143), PX-R9 S7 and ECO-D-157 (ui-reference/admin.png, the Machines card: one line per fact).  The runtime stop guard is Preview, off by default: the card never claims a stop
   time, guard qualification or a retained-folder guarantee, and never shows a worker as guard-qualified.  A guard-off worker's own words are shown (never the limits_unknown reason text).
   A fallback reason's remediation is the worker's reported string, shown unchanged in its own line (the page keeps no copy of it). */
const GUARD_PREVIEW_OFF='Runtime stop guard: Preview, off';
const GUARD_OFF_MARK='guard is OFF';
function guardOff(guard){      /* mirrors retained_release.guard_off */
  if(!guard||typeof guard!=='object')return false;
  if(typeof guard.words==='string'&&guard.words.indexOf(GUARD_OFF_MARK)>=0)return true;
  const bound=guard.signal_bound;
  return !!bound&&typeof bound==='object'&&bound.qualified===false&&bound.reason==='limits_unknown';
}
const SIGNAL_BOUND_REASONS={cpu_below_minimum:'it has fewer CPUs than the minimum',memory_below_minimum:'it has less memory than the minimum'};
const FALLBACK_REASONS=['no_job_cgroup','no_cgroup_namespace'];
function signalBoundLines(guard){
  if(guardOff(guard))return [['quiet',typeof guard.words==='string'&&guard.words.indexOf(GUARD_OFF_MARK)>=0?guard.words:GUARD_PREVIEW_OFF+'.']];
  const bound=guard.signal_bound;
  if(!bound||typeof bound!=='object')return [];
  if(bound.qualified!==false)return [['quiet','Runtime stop guard: Preview, off by default. It gives no stop guarantee and no qualification evidence.']];
  if(FALLBACK_REASONS.indexOf(bound.reason)>=0){
    const out=[['warning','Runtime stop guard (Preview, off by default): this worker has no job cgroup for its jobs.']];
    if(typeof bound.remediation==='string'&&bound.remediation)out.push(['quiet',bound.remediation]);
    return out;
  }
  const cpus=typeof bound.cpus==='number'?bound.cpus+(bound.cpus===1?' vCPU':' vCPUs'):'not known';
  const memory=typeof bound.memory_bytes==='number'?(Math.round(bound.memory_bytes/1073741824*10)/10)+' GiB':'not known';
  return [['warning','Runtime stop guard (Preview, off by default): not within its measured envelope on this machine because '+(SIGNAL_BOUND_REASONS[bound.reason]||'its limits could not be judged')+
    '. Measured: CPUs '+cpus+', memory '+memory+'.']];
}
/* PX-R9 S1 (ECO-D-148; ui-reference/admin.png, the Machines card: a fact line and a small button row).  The process-group opt-in is per worker identity, audited and revocable; the worker
   stays UNQUALIFIED and it is never qualification evidence.  With the stop guard off it has no effect, so the switch is shown disabled with the Preview words (ECO-D-157 ruling 2);
   a revoke is always offered while one is recorded. */
function optinLines(machine){
  const optin=machine.process_group_optin,out=[];
  if(!optin||typeof optin!=='object')return out;
  if(!machine.space_guard&&optin.controller_state==='none')return out;
  if(optin.unqualified)out.push(el('p','warning',optin.unqualified));
  out.push(el('p','quiet',optin.words));
  if(optin.control_words)out.push(el('p','quiet',optin.control_words));
  const row=buttonRow();
  if(optin.controller_state!=='granted'){
    const allow=action('Allow process-group identity',()=>openAction({title:'Allow '+machine.machine_id+' to run on process-group identity',
      intro:'This allows only this worker identity to run untrusted agent jobs without a job cgroup. It stays unqualified, it is not evidence for the runtime-stop proof, and it can be revoked here.',
      fields:[{key:'reason',label:'Why (optional; kept in the audit record)',kind:'text',value:''}],
      requests:v=>[{intent:'admin.machines.set_process_group_optin',target:machine.machine_id,params:v.reason?{reason:v.reason}:{}}],done:'The opt-in was recorded. The worker is told in its next answer.'}),true);
    if(!optin.control){allow.disabled=true;allow.title=optin.control_words||'';}
    row.append(allow);
  }
  if(['granted','ambiguous','mismatch'].indexOf(optin.controller_state)>=0)row.append(action('Revoke the opt-in',()=>openAction({title:'Revoke the process-group opt-in of '+machine.machine_id,
    fields:[{key:'reason',label:'Why (optional; kept in the audit record)',kind:'text',value:''}],
    requests:v=>[{intent:'admin.machines.revoke_process_group_optin',target:machine.machine_id,params:v.reason?{reason:v.reason}:{}}],done:'The opt-in was revoked. The worker is told in its next answer.'}),true));
  out.push(row);
  return out;
}
const LOWER_TRUST='LOWER TRUST: no user namespace. The agent runs without the worker\'s sandbox; only the cluster\'s network policy restricts its network, and no documents reach it.';
function checkWords(check,done){return check?(check.outcome==='PASSED'?'passed ':'did not pass ')+when(check.checked_at):done;}
/* ---- Kubernetes clusters (Stage 18b, D-037, D-045): configuration version, last check, isolation, pods against the limit, and the lower-trust marking. They are added at the workstation
   (forgecommand cluster add); approving, refusing and revoking one are the machine actions below. ---- */
function renderClusters(target,view){
  const clusters=view.clusters||[];
  if(!clusters.length)return;
  const unready=clusters.filter(cluster=>cluster.unreadable||!cluster.ready).length;
  const box=infoCard('Kubernetes clusters','Kubernetes clusters','Each cluster runs agents as pods. It is added at the workstation (forgecommand cluster add), must pass its check and a small test job, and is approved like any machine.',plural(clusters.length,'cluster','clusters')+(unready?' · '+unready+' not ready':' · all ready'),{level:unready?'amber':''});
  clusters.forEach(cluster=>{
    const item=cluster.unreadable?card(cluster.cluster_id,'configuration unreadable',{key:'cluster/'+cluster.cluster_id,level:'amber'}):card(cluster.cluster_id,String(cluster.state||'').toLowerCase()+' · '+cluster.isolation+' isolation'+(cluster.lower_trust?' · LOWER TRUST':'')+(cluster.ready?' · ready for work':' · not ready'),{key:'cluster/'+cluster.cluster_id,level:cluster.ready&&!cluster.lower_trust?'':'amber'});
    if(cluster.unreadable){item.append(el('strong','',cluster.cluster_id));item.append(el('p','warning','Configuration unreadable: '+cluster.problem+' Nothing is run on this cluster until it has a readable configuration (forgecommand cluster change).'));mount(box,item);return;}
    item.append(el('strong','',cluster.cluster_id+' · '+String(cluster.state||'').toLowerCase()+' · '+cluster.isolation+' isolation'+(cluster.lower_trust?' · LOWER TRUST':'')));
    item.append(el('p','quiet','Configuration version '+cluster.configuration_version+' · namespace '+cluster.namespace+' · last check: '+checkWords(cluster.last_check,'none yet')+' · test job: '+checkWords(cluster.last_test,'none yet for this version')));
    item.append(el('p','quiet','Pods: '+cluster.pods_running+' running'+(cluster.pods_limit?' of at most '+cluster.pods_limit:'')+' · '+cluster.pods_waiting+' waiting to start'));
    if(machineTakesWork(cluster))item.append(skillsReachLine(cluster));
    if(cluster.lower_trust)item.append(el('p','warning',LOWER_TRUST));
    if(cluster.ready)item.append(el('p','quiet','Ready for work.'));
    else (cluster.not_ready_because||[]).forEach(why=>item.append(el('p','warning','Not ready: '+why)));
    mount(box,item);
  });
  mount(target,box);
}
/* ---- machines reached over SSH, and the model services a person may ask to have restarted (Stage 18c, D-037, D-046). SSH machines are added at the workstation (forgecommand ssh-machine add);
   approving, refusing and revoking one are the machine actions. Restarting needs the workstation's switch, an administrator's declaration and the machine's own list; nothing restarts by itself. ---- */
function sessionWords(machine){
  const session=machine.session;
  if(!session)return 'no session has been opened yet';
  return String(session.state||'').toLowerCase()+' since '+when(session.started_at)+(session.last_contact_at?' · last contact '+when(session.last_contact_at):'')+(session.state!=='CONNECTED'&&session.words?' · '+session.words:'');
}
function renderSshMachines(target,view){
  const machines=view.ssh_machines||[];
  if(!machines.length)return;
  /* a refused or revoked machine cannot be changed or removed, so it asks nothing of a person unless steps still count as running on it */
  const closed=machine=>(machine.state==='REFUSED'||machine.state==='REVOKED')&&!machine.steps_running;
  const done=machines.filter(machine=>!machine.unreadable&&closed(machine)).length;
  const unready=machines.filter(machine=>machine.unreadable||(!machine.ready&&!closed(machine))).length;
  const box=infoCard('SSH machines','SSH machines','A machine that cannot connect out to this controller is reached over SSH. It is added at the workstation (forgecommand ssh-machine add) with its host key pinned before the first connection, must pass its check and a small test job, and is approved like any machine.',plural(machines.length,'machine','machines')+(unready?' · '+unready+' not ready':'')+(done?' · '+done+' refused or revoked':'')+(unready||done?'':' · all ready'),{level:unready?'amber':''});
  machines.forEach(machine=>{
    if(machine.unreadable){
      const broken=card(machine.machine_id,'configuration unreadable',{key:'ssh/'+machine.machine_id,level:'amber'});
      broken.append(el('p','warning','Configuration unreadable: '+machine.problem));mount(box,broken);needsYou(broken);return;
    }
    const item=card(machine.machine_id,String(machine.state||'').toLowerCase()+' · '+machine.user+'@'+machine.host+':'+machine.port+(machine.ready?' · ready for work':' · not ready'),{key:'ssh/'+machine.machine_id,level:machine.ready||closed(machine)?'':'amber'});
    item.append(el('strong','',machine.machine_id+' · '+String(machine.state||'').toLowerCase()+' · '+machine.user+'@'+machine.host+':'+machine.port));
    item.append(el('p','quiet','Session: '+sessionWords(machine)));
    item.append(el('p','quiet','Configuration version '+machine.configuration_version+' · last check: '+checkWords(machine.last_check,'none yet')+' · test job: '+checkWords(machine.last_test,'none yet for this version')));
    item.append(el('p','quiet','Steps: '+machine.steps_running+' running'+(machine.limit?' of at most '+machine.limit:'')+' · '+machine.steps_waiting+' waiting to start'));
    if(machineTakesWork(machine))item.append(skillsReachLine(machine));
    if(machine.approval_note&&!closed(machine))item.append(el('p','quiet',machine.approval_note));
    const details=techBlock('admin:ssh:'+machine.machine_id,[['Pinned host key',machine.host_key_type+' '+machine.host_key_fingerprint],['Sign-in key',machine.key]]);
    if(machine.ready)item.append(el('p','quiet','Ready for work.'),details);
    else if(closed(machine)){(machine.not_ready_because||[]).forEach(reason=>item.append(el('p','quiet','Not ready: '+reason)));item.append(details);}
    else{
      const why=el('div','');(machine.not_ready_because||[]).forEach(reason=>why.append(el('p','warning','Not ready: '+reason)));
      if(machine.state==='REVOKED')why.append(el('p','warning','Steps still count as running. Once you know the machine has stopped them, or is gone, use Declare its work lost on its entry among the other machines below.'));
      item.append(why,details);
      mount(box,item);needsYouIn(item,why);needsYou(item);return;
    }
    mount(box,item);
  });
  mount(target,box);
}
function restartService(service,now){
  openAction({title:(now?'Restart now: ':'Restart ')+service.service+' on '+service.machine_id,
    intro:now?'As an administrator you chose to restart now: the steps running on this service are interrupted and started again. The preview lists everything that will happen.':'No new work goes to the service from now on and the restart waits for the steps running on it to finish. The preview lists everything that will happen.',
    fields:[{key:'reason',label:'Why (kept in the audit record)',kind:'text',value:''}],
    requests:v=>[{intent:'machine.service.restart',target:service.machine_id,params:Object.assign({service:service.service,now:!!now},v.reason?{reason:v.reason}:{})}],
    done:'The restart is under way. The endpoint gets no work until the service is back, the same model answers and its test job passes.'});
}
function renderServices(target,view){
  const overview=view.services||{};
  const services=overview.services||[];
  if(!services.length)return;
  const stuck=services.filter(service=>service.restart&&service.restart.state==='KEPT_HELD'&&service.held).length;
  const box=infoCard('Model services','Model services','Services an administrator declared restartable on a remote machine. A restart is always a person\'s request: the service must also be listed in the machine\'s own file, and the controller holds its endpoint, restarts only that unit, checks the same model comes back and runs a small test job before it gets work again.',plural(services.length,'service','services')+(overview.enabled?'':' · restarts are off')+(stuck?' · '+stuck+' held after a failed restart':''),{level:stuck||!overview.enabled?'amber':''});
  if(!overview.enabled)box.append(el('p','warning',overview.switch_words||'Restarting model services is off.'));
  services.forEach(service=>{
    const held=service.held;
    const item=card(service.machine_id+' · '+service.service,'serves '+service.endpoint+(held?' · endpoint held':'')+(service.restart?' · restart '+String(service.restart.state).toLowerCase().replace(/_/g,' '):''),{key:'service/'+service.machine_id+'/'+service.service,level:service.restart&&service.restart.state==='KEPT_HELD'?'amber':''});
    item.append(el('strong','',service.machine_id+' · '+service.service+' · serves '+service.endpoint));
    const state=service.unit_state;
    item.append(el('p','quiet',(service.machine_lists_it?'The machine\'s own list allows it ('+service.unit+', '+service.scope+' unit)':'The machine\'s own list does not name it yet')+(state?' · unit '+state.active+(state.since?' since '+state.since:''):'')));
    if(held)item.append(el('p','warning','The model endpoint is held: it gets no new work.'));
    if(service.restart){
      const line=el('p',service.restart.state==='KEPT_HELD'?'warning':'quiet','Restart '+String(service.restart.state).toLowerCase().replace(/_/g,' ')+' · asked by '+service.restart.requested_by+' '+when(service.restart.requested_at,true)+(service.restart.words?' · '+service.restart.words:''));
      item.append(line);
      if(service.restart.state==='KEPT_HELD'&&held){mount(box,item);needsYouIn(item,line);needsYou(item);if(service.can_restart){const row=buttonRow();row.append(action('Restart',()=>restartService(service,false),false),action('Restart now',()=>restartService(service,true),true));item.append(row);}return;}
    }
    if(service.can_restart){const row=buttonRow();row.append(action('Restart',()=>restartService(service,false),false),action('Restart now',()=>restartService(service,true),true));item.append(row);}
    mount(box,item);
  });
  mount(target,box);
}
function renderMachines(){
  begin('machines');const target=$('machines');target.replaceChildren();
  const view=machinesView();
  $('machines-create').hidden=!view||!view.readable;
  if(!view){say('machines','not available','amber');target.append(el('p','empty','The machines are not available.'));return;}
  if(!view.readable){say('machines','could not be read','amber');target.append(el('p','warning',view.problem||'The machines could not be read.'));return;}
  const needsApproval=machine=>machine.state==='QUARANTINED'&&(machine.qualification==='NONE'||machine.qualification==='FAILED');
  const waitingForYou=view.machines.filter(needsApproval).length;
  const activeCodes=(view.codes||[]).filter(code=>code.state==='ACTIVE').length;
  say('machines',view.machines.length||activeCodes?plural(view.machines.length,'machine','machines')+(waitingForYou?' · '+plural(waitingForYou,'machine','machines')+' waiting for approval':' · none waiting for approval')+(activeCodes?' · '+plural(activeCodes,'enrollment code','enrollment codes')+' waiting for a machine':''):'no machines yet',waitingForYou?'amber':'');
  const intro=aboutCard('What are these?',view.words);
  const listener=view.worker_listener||{};
  if(listener.state==='off')intro.append(el('p','warning',listener.words));
  else{intro.append(el('p','quiet','On the machine, the person runs: '+view.worker_command));if(listener.words)intro.append(el('p','quiet',listener.words));}
  mount(target,intro);
  const waiting=(view.codes||[]).filter(code=>code.state==='ACTIVE');
  if(view.codes&&view.codes.length){
    const list=card('Enrollment codes',plural(waiting.length,'code','codes')+' waiting for a machine');
    view.codes.forEach(code=>{
      const line=el('p','',code.machine_id+' · token '+code.token_id+' · '+code.state.toLowerCase()+' · made '+when(code.created_at,true)+' by '+code.created_by+' · '+(code.state==='ACTIVE'?'valid until ':'was valid until ')+when(code.expires_at,true));
      list.append(line);
      if(code.state==='ACTIVE'){const row=buttonRow();row.append(action('Revoke the code',()=>openAction({title:'Revoke the code for '+code.machine_id,requests:()=>[{intent:'admin.machines.revoke_code',target:code.token_id,params:{}}],done:'The code was revoked.'}),'danger'));list.append(row);}
    });
    mount(target,list);
  }else if(!view.machines.length){target.append(el('p','empty','No machine has enrolled and there is no enrollment code yet. Create a code to add a machine.'));}
  renderClusters(target,view);
  renderSshMachines(target,view);
  renderServices(target,view);
  view.machines.forEach(machine=>{
    const cluster=machine.kind==='KUBERNETES';
    const failedCheck=['sandbox','network','read_only_root'].some(name=>machine.self_test&&machine.self_test[name]&&!machine.self_test[name].ok);
    const item=card(machine.machine_id+' · '+machine.status,needsApproval(machine)?(machine.qualification==='FAILED'?'test job failed: waiting for your decision':'waiting for approval'):(HEALTH_WORDS[machine.health]||machine.health)+(failedCheck?' · a check failed':''),{key:'machine/'+machine.machine_id,level:needsApproval(machine)||failedCheck||machine.lower_trust?'amber':''});
    item.append(el('p','',(HEALTH_WORDS[machine.health]||machine.health)+' · last heard from '+when(machine.last_contact,true)+(cluster?' · Kubernetes cluster':' · certificate '+(machine.certificate_expires_at?'expires '+when(machine.certificate_expires_at):'none'))+' · '+plural(machine.running_jobs,'job running','jobs running')));
    if(machine.lower_trust)item.append(el('p','warning',LOWER_TRUST));
    spaceGuardLines(machine.space_guard).forEach(line=>item.append(el('p',line[0],line[1])));
    retainedFolderLines(machine).forEach(node=>item.append(node));
    optinLines(machine).forEach(node=>item.append(node));
    projectCopyLines(machine).forEach(node=>item.append(node));
    folderCopyLines(machine).forEach(node=>item.append(node));
    if(machineTakesWork(machine))item.append(skillsReachLine(machine));
    folderFlagLines(machine).forEach(node=>item.append(node));
    if(machine.state==='APPROVED'||machine.approval){
      const approval=machine.approval||{};
      item.append(el('p','quiet','Trust zone '+(machine.trust_zone||approval.trust_zone||'unknown')+' · up to '+(machine.concurrency||approval.concurrency||'?')+' steps at once · repositories: '+((machine.repositories||[]).join(', ')||'none')));
    }
    const facts=machine.facts||{};
    if(facts.os)item.append(el('p','quiet',[facts.os,facts.arch,facts.cpu_cores?facts.cpu_cores+' cores':null,facts.memory_mib?Math.round(facts.memory_mib/1024)+' GiB memory':null,facts.gpu_count?facts.gpu_count+' GPU':null].filter(Boolean).join(' · ')+(facts.worker_version?' · worker '+facts.worker_version:'')));
    const test=machine.self_test||{};
    const lines=['sandbox','network','read_only_root'].filter(name=>test[name]).map(name=>checkLine(name.replace(/_/g,' '),test[name]));
    if(lines.length){const box=el('ul','plain');lines.forEach(line=>box.append(el('li',line.indexOf('FAILED')===0?'warning':'',line)));item.append(box);}
    (machine.endpoints||[]).forEach(endpoint=>item.append(el('p','quiet','Model '+endpoint.name+': '+endpoint.model_identity+(endpoint.healthy?' (answering)':' (not answering)'))));
    if(machine.qualification_evidence)item.append(el('p',machine.qualification==='FAILED'?'warning':'quiet','Test job: '+(machine.qualification_evidence.summary||machine.qualification.toLowerCase())));
    (machine.running||[]).forEach(job=>item.append(el('p','quiet','Running: '+job.job_id+(job.task_id?' (for a task)':''))));
    const row=buttonRow();
    if(machine.state==='QUARANTINED'&&(machine.qualification==='NONE'||machine.qualification==='FAILED'))row.append(action(machine.qualification==='FAILED'?'Approve again':'Approve',()=>approveMachine(machine),false),action('Refuse',()=>refuseMachine(machine),true));
    if(machine.state==='QUARANTINED'||machine.state==='APPROVED')row.append(action('Revoke',()=>revokeMachine(machine),true));
    if(machine.state==='APPROVED'&&!cluster)row.append(action('Forget project copies on this machine',()=>forgetProjectCopies(machine),true));
    if(machine.state==='APPROVED'||machine.state==='REVOKED')row.append(action('Declare its work lost',()=>abandonMachine(machine),true));
    item.append(row);mount(target,item);
    if(needsApproval(machine)){needsYouIn(item,row);needsYou(item);}   /* waiting for a person: the machine and its Approve / Refuse buttons are shown under the collapsed headers */
  });
  if(waiting.length&&!view.machines.length)target.append(el('p','quiet','A code is waiting for its machine to enroll.'));
}
/* SOL-MAX H-05 h05g1/h05g2c: the certificates table.  The rows and states are the controller's (the same as `forgecommand certificates list`); this page decides nothing.  A row may carry one button, shown only to a person
   who has the right: Renew (the listener and the controller's client certificates) or Replace (a pin), each through the same preview-and-confirm sheet as the machine buttons; the controller refuses what is not allowed.
   A person reads by name and state; ids are behind Technical details.  A certificate that is expired or unreadable is also shown under the collapsed header, with the command that deals with it. */
const CERT_TONE={'OK':'ok','RENEW SOON':'warn','EXPIRED':'err','UNREADABLE':'err'};
function certificateCommand(row){
  const id=String(row.id||'');
  if(id.indexOf('pin:')===0)return 'forgecommand certificates replace '+id+' --plan';
  if(id==='listener'||id.indexOf('inference-client:')===0)return 'forgecommand certificates renew '+id+' --plan';
  return 'forgecommand certificates list';
}
function renewCertificate(row){
  openAction({title:'Renew '+(row.what||'a certificate'),intro:'The controller issues a new certificate in place of this one. The old one stops being used once the new one is in place.',
    fields:[],requests:()=>[{intent:'admin.certificates.renew',target:row.id,params:{}}],done:'The certificate was renewed.'});
}
function replaceCertificate(row){
  openAction({title:'Replace '+(row.what||'a certificate'),intro:'This page takes only a fingerprint. To replace a certificate from a PEM file, a CA PEM or by discovery, run forgecommand certificates replace at the workstation.',
    fields:[{key:'fingerprint',label:'SHA-256 fingerprint the server now presents',kind:'text',value:''}],
    requests:v=>{if(!v.fingerprint)throw new Error('Enter the SHA-256 fingerprint the server now presents.');return [{intent:'admin.certificates.replace',target:row.id,params:{fingerprint:v.fingerprint}}];},done:'The certificate was replaced.'});
}
/* the session's action list never names admin.* intents (it lists the dashboard's), so it cannot gate these buttons: this card is drawn only from an admin overview, i.e. an active admin session, as for every other button on this page; the controller still refuses what is not allowed */
function certificateButtonsOffered(){return !!(A.overview&&A.session&&A.session.admin_page&&A.session.admin_page.available);}
function certificateRow(body,row){
  const line=el('tr',''),word=row.state||'';
  const name=el('td','',row.what||'a certificate');name.setAttribute('data-label','Certificate');
  const ends=el('td','',row.not_after?String(row.not_after).slice(0,10):'—');ends.setAttribute('data-label','Expires');
  const left=el('td','',row.days_left===null||row.days_left===undefined?'—':row.days_left);left.setAttribute('data-label','Days left');
  const mark=el('td','');mark.setAttribute('data-label','State');mark.append(window.ForgeShell.pill(CERT_TONE[word]||'',word));
  line.append(name,ends,left,mark);body.append(line);
  const more=el('tr',''),cell=el('td','');cell.colSpan=4;
  if(row.note)cell.append(el('p',word==='UNREADABLE'?'warning':'quiet',row.note));
  const id=String(row.id||''),buttons=buttonRow();
  if((id==='listener'||id.indexOf('inference-client:')===0)&&certificateButtonsOffered())buttons.append(action('Renew',()=>renewCertificate(row),true));
  if(id.indexOf('pin:')===0&&certificateButtonsOffered())buttons.append(action('Replace',()=>replaceCertificate(row),true));
  if(buttons.children.length)cell.append(buttons);
  cell.append(techBlock('admin:cert:'+row.id,[['Id',row.id],['Subject',row.subject],['Fingerprint (SHA-256)',row.sha256],['File',row.path],['Used by',(row.used_by||[]).join(', ')||'nothing']]));
  more.append(cell);body.append(more);
}
function renderCertificates(){
  begin('certificates');const target=$('certificates');target.replaceChildren();
  const view=(A.overview&&A.overview.certificates)||null;
  if(!view){say('certificates','not available','amber');target.append(el('p','empty','The certificates are not available.'));return;}
  if(!view.readable){say('certificates','could not be read','amber');target.append(el('p','warning',view.problem||'The certificates could not be read. Run forgecommand certificates list at the workstation.'));return;}
  const rows=view.certificates||[],attention=(view.needs_attention||[]).length;
  const severe=rows.some(row=>row.state==='EXPIRED'||row.state==='UNREADABLE');
  say('certificates',plural(rows.length,'certificate','certificates')+(attention?' · '+attention+' need attention':' · none need attention'),severe?'red':(attention?'amber':''));
  if(!rows.length){target.append(el('p','empty','This controller has no certificates yet.'));return;}
  const table=el('table','');table.append(el('caption','item-label','Certificates'));
  const head=el('thead',''),top=el('tr','');['Certificate','Expires','Days left','State'].forEach(label=>{const cell=el('th','',label);cell.scope='col';top.append(cell);});head.append(top);table.append(head);
  const body=el('tbody','');rows.forEach(row=>certificateRow(body,row));table.append(body);
  const wrap=el('div','table-wrap');wrap.append(table);target.append(wrap);
  (view.next||[]).forEach(command=>target.append(el('p','quiet',command)));
  rows.filter(row=>row.state==='EXPIRED'||row.state==='UNREADABLE').forEach(row=>{
    const item=card((row.what||'A certificate')+' · '+(row.state==='EXPIRED'?'expired':'cannot be read'),'needs attention',{key:'cert/'+row.id,level:'red'});
    item.append(el('p','warning',(row.what||'A certificate')+(row.state==='EXPIRED'?' has expired.':' cannot be read.')+' Run: '+certificateCommand(row)));
    mount(target,item);needsYou(item);
  });
}
function showEnrollmentCode(issued){
  const once=issued.once,result=issued.result||{};
  const body=$('issued-body');body.replaceChildren();
  body.append(el('p','',(result.machine_id||'The machine')+' · valid until '+when(result.expires_at,true)+' · works once'));
  const codeBox=el('div','item');codeBox.append(el('p','quiet','Enrollment code'));codeBox.append(el('code','secret',once.code));
  const row=buttonRow();row.append(copyButton('Copy the code',once.code));codeBox.append(row);body.append(codeBox);
  /* P10-03: the command is filled from this controller's running worker listener; with several addresses each gets its own command to choose from. */
  const commands=(once.commands&&once.commands.length)?once.commands:[{address:null,command:once.command}];
  commands.forEach(entry=>{
    const commandBox=el('div','item');
    commandBox.append(el('p','quiet',entry.address?'On the machine, run this. It reaches this controller at '+entry.address+'.':'On the machine, run this. '+(once.command_words||'')));
    commandBox.append(el('code','secret',entry.command));
    const commandRow=buttonRow();commandRow.append(copyButton(commands.length>1?'Copy the command for '+entry.address:'Copy the command',entry.command));commandBox.append(commandRow);body.append(commandBox);
  });
  if(commands.length>1)body.append(el('p','quiet',once.command_words||''));
  $('issued-warning').textContent='This is the only time the code is shown. ForgeCommand keeps only a digest of its secret, so it cannot show it again; if it is lost, revoke it and create a new one.';
  $('issued-panel').hidden=false;A.issued=true;
  $('issued-title').textContent='Enrollment code for '+(result.machine_id||'a machine');
  if(typeof $('issued-panel').scrollIntoView==='function')$('issued-panel').scrollIntoView({block:'nearest'});
  $('issued-title').focus();
}

/* ---- wiring ---- */
async function tick(){
  if(A.mode==='token'){await loadSession();}
  if(A.overviewFailed&&!A.reading)return loadOverview();      /* retrying is true: the overview is read again only while its last read failed */
  if(A.overview&&!A.reading)return loadFleet();      /* FC-43d2b: the requalification state each tick (its progress moves), the Fleet every third */
  return true;
}
function wire(){
  $('people-create').addEventListener('click',createAccount);
  $('devices-issue').addEventListener('click',()=>issueToken(''));
  $('sharing-grant').addEventListener('click',shareProjects);
  $('provider-set').addEventListener('click',setUpProvider);$('provider-test').addEventListener('click',testProvider);$('provider-off').addEventListener('click',turnOffProvider);
  $('cloud-grant').addEventListener('click',()=>cloudBulk(true));
  $('cloud-revoke').addEventListener('click',()=>cloudBulk(false));
  $('models-connect').addEventListener('click',connectAssistant);$('models-add-local').addEventListener('click',()=>addModel(true));$('models-add-tool').addEventListener('click',()=>addModel(false));$('models-add-hosted').addEventListener('click',addHostedModel);
  $('keys-add').addEventListener('click',addKey);$('capabilities-add-connection').addEventListener('click',addConnection);$('assessments-add').addEventListener('click',addAssessment);$('plan-templates-add').addEventListener('click',addPlanTemplate);$('adapter-confirm').addEventListener('click',adapterConfirm);$('adapter-cancel').addEventListener('click',()=>closeAdapterSheet(true));$('adapter-reason').addEventListener('input',adapterCount);$('machines-create').addEventListener('click',createCode);
  $('groups-create').addEventListener('click',createGroup);$('policies-operating').addEventListener('click',createOperating);$('limits-add').addEventListener('click',addPool);
  wireTabs();
  $('session-start').addEventListener('click',startSession);
  $('session-end').addEventListener('click',endSession);
  $('admin-review').addEventListener('click',review);
  $('admin-confirm').addEventListener('click',confirm);
  $('admin-cancel').addEventListener('click',()=>closeSheet(true));
  $('admin-sheet').addEventListener('keydown',event=>{if(event.key==='Escape'){event.preventDefault();closeSheet(true);}else if(event.key==='Enter')sheetEnter(event);});
  $('issued-done').addEventListener('click',closeIssued);
  $('emergency-form').addEventListener('submit',emergencySignIn);
  $('token-form').addEventListener('submit',event=>{
    event.preventDefault();const input=$('token-input');const entered=input.value.trim();input.value='';if(!entered)return;
    try{window.sessionStorage.setItem('forgecommand.token',entered);}catch(error){}
    $('token-panel').hidden=true;loadSession().then(()=>{if(shell())shell().refreshNow();});
  });
  $('refresh').addEventListener('click',()=>{loadOverview();});
  if(shell())shell().onTick(tick);
}
async function start(){
  wire();
  hideSections();
  await detectMode();
  if(A.mode==='emergency'){
    if(A.secret){      /* FC-EMERGENCY-EXEC: a session opened with a one-time link is already signed in: no passphrase prompt, and the page reads like the passphrase sign-in does */
      renderSession();await loadOverview();return;
    }
    $('boundary').hidden=false;$('boundary').textContent='You are on the workstation itself. Only the emergency administrator can sign in here.';
    state('Sign in with the emergency passphrase.');
    renderSession();
    return;
  }
  await loadSession();
  if(A.session&&A.session.admin_page&&A.session.admin_page.available&&A.session.admin_page.session&&A.session.admin_page.session.active)await loadOverview();
}
start();
})();
