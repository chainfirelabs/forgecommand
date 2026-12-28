'use strict';
/* Stage 16c (D-024): the safety bar and the refresh clock every page shares.
   The bar shows the controller's state in words (Running, Paused, Draining, Emergency stop), the one-line health summary, and, only when the
   access token carries the control:switch scope, the switches. A switch is never sent from here without the confirmation sheet, which reads
   the current state from the controller first and binds the decision to it. The token stays in this tab (sessionStorage) and travels only in
   the Authorization header. Nothing here decides anything: the controller re-checks every intent. */
(function(){
const $=id=>document.getElementById(id);
/* Stage 17a.2 (D-028): a QR code on a new device holds a sign-in link, <dashboard address>/#token=<token>. The part after the # never reaches the server.
   A page never signs the tab in from its own address: a link someone else sent would otherwise make this tab act as their device without a word. The link is
   handed, in place of this entry in the history, to the sign-in page, which fills its token form and asks the person to press "Use this token". Anything that is
   not a token is removed from the address and the history at once and stored nowhere. */
(function takeSignInLink(){
  try{
    const hash=(window.location&&typeof window.location.hash==='string')?window.location.hash:'';
    if(hash.indexOf('#token=')!==0)return;
    const match=new RegExp('^#token=(fct'+'1\\.[0-9a-f]{16}\\.[0-9a-f]{64})$').exec(hash);   /* (the prefix is written in two pieces so that no page asset holds a token-shaped string) */
    if(match&&typeof window.location.replace==='function'){window.location.replace('/sign-in#token='+match[1]);return;}
    if(window.history&&typeof window.history.replaceState==='function')window.history.replaceState(null,'',window.location.pathname+(window.location.search||''));
  }catch(error){}
})();
const BASE_DELAY=8000,MAX_DELAY=60000;
const S={session:null,health:null,sheet:null,timer:null,noteTimer:null,running:false,again:false,failures:0,updatedAt:null,pageOwned:false,lastFailed:false,pageFailed:false,pageAt:null,listeners:[],tickers:[],cycles:0,signedIn:null,notAllowed:false,signInFree:false,mode:null,modeAt:null,healthFailed:false,failListeners:[],person:null,readWith:null};
const DONE_WORDS={
  'controller.pause':'Dispatch is paused. Running work continues; nothing new starts.',
  'controller.resume':'Dispatch is resumed.',
  'controller.drain':'Workers are draining: they finish what they are doing and take no new work.',
  'controller.undrain':'Workers accept new work again.',
  'controller.emergency_stop':'Emergency stop is on. No new work is dispatched until a person clears it.',
  'controller.clear_emergency_stop':'Emergency stop cleared. The controller may dispatch new work again.'
};
const SWITCHES=[
  {flag:'paused',
    on:{intent:'controller.resume',button:'bar-resume',label:'Resume dispatch',effect:'The controller may start new tasks again.'},
    off:{intent:'controller.pause',button:'bar-pause',label:'Pause dispatch',effect:'The controller stops starting new tasks. Work already running continues. You can resume at any time.'}},
  {flag:'workers_drain',
    on:{intent:'controller.undrain',button:'bar-undrain',label:'Resume workers',effect:'Workers accept new work again.'},
    off:{intent:'controller.drain',button:'bar-drain',label:'Drain workers',effect:'Workers finish what they are doing and are given no new work.'}},
  {flag:'emergency_stop',
    on:{intent:'controller.clear_emergency_stop',button:'bar-clear-stop',label:'Clear the emergency stop',effect:'Lets the controller dispatch new work again. It does not restart anything that was stopped.',needsReason:true,defaultReason:'Emergency stop cleared after checking the cause'},
    off:{intent:'controller.emergency_stop',button:'bar-stop',label:'Emergency stop',effect:'Stops all new dispatch at once. Running work is not deleted. Clearing the stop later is a human decision that needs a reason.'}}
];
const LEVEL_WORDS={ok:'Healthy',amber:'Attention',red:'Problem'};
function later(callback,delay){const timer=setTimeout(callback,delay);if(timer&&typeof timer.unref==='function')timer.unref();return timer;}
function hidden(){return typeof document!=='undefined'&&document.visibilityState==='hidden';}
function savedToken(){try{const value=window.sessionStorage.getItem('forgecommand.token');if(value)return value;}catch(error){}try{return window.localStorage.getItem('forgecommand.token')||'';}catch(error){return '';}}   /* this tab first; a remembered sign-in (Stage 17a.4) lives in this browser */
function authHeaders(extra){const headers=Object.assign({},extra||{});const token=savedToken();if(token)headers.Authorization='Bearer '+token;return headers;}
/* Stage 17a.4 (D-035): a visit with no credential, or with a password sign-in that has ended, leads to the sign-in page. A device token the controller no longer accepts
   keeps the token form that is already on the page. Only the path is passed on (never a query), and the sign-in page accepts only a plain path of this site. */
let leaving=false;
/* FC-37.6c2 (D-113): the first person a session read named on this load, and the credential it was read with.  A different person reloads the page once, so nothing of the first stays on screen; a refused read
   changes neither.  `data-refused` on the page root veils the personal lists (dashboard.css) while the credential is refused; the controller refused the reads, this only keeps old words off the screen. */
function reloadForPerson(){try{if(leaving)return;leaving=true;window.location.reload();}catch(error){}}
const VEIL_LISTENERS=[];      /* FC-37.6c2 repair 2: a page whose head names the person's content (the Work project view) is told the veil changed, so it can draw its plain head and put the real one back */
function veil(on){try{const root=document.documentElement;if(!root)return;if(on&&S.person)root.setAttribute('data-refused','');else root.removeAttribute('data-refused');VEIL_LISTENERS.forEach(callback=>{try{callback();}catch(failure){}});}catch(error){}}
/* FC-EMERGENCY-HEADER: this tab holds an emergency administrator session opened with a one-time link (the Admin page keeps it in sessionStorage and sends it in its own header).
   The controller refuses that session on the session and health reads by design, so while it is held the bar does not poll them and says who is signed in instead of a false failure. */
const EMERGENCY_WORDS={state:'Controller: Emergency administrator (one-time link)',health:'Health: not read by the emergency administrator',mode:'Mode not read by the emergency administrator'};
function emergencyHeld(){try{return !!window.sessionStorage.getItem('forgecommand.emergency');}catch(error){return false;}}
function goToSignIn(){
  try{
    if(leaving)return;
    const here=(window.location&&typeof window.location.pathname==='string')?window.location.pathname:'';
    if(!here||here==='/sign-in')return;
    if(emergencyHeld())return;      /* FC-EMERGENCY-EXEC: an emergency session (opened with a one-time link) uses the Admin page only; the other pages' reads are refused and must not send it away */
    const token=savedToken();
    if(token&&token.indexOf('fcs1.')!==0)return;
    if(token){try{window.sessionStorage.removeItem('forgecommand.token');}catch(error){}try{window.localStorage.removeItem('forgecommand.token');}catch(error){}}
    /* R24-TASK-POLISH: the Agent Map's #task=<id> never reaches the server, so it is carried here, as a fragment of the sign-in address, for that one page and only when the id is a task id as written (the sign-in page checks it again) */
    let fragment='';
    if(here==='/agent-map'){try{const found=/^#task=(.+)$/.exec(String(window.location.hash||''));const id=found?decodeURIComponent(found[1]):'';if(/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(id))fragment='#task='+encodeURIComponent(id);}catch(failure){fragment='';}}
    if(window.location&&typeof window.location.replace==='function'){leaving=true;window.location.replace('/sign-in?next='+encodeURIComponent(here)+fragment);}
  }catch(error){}
}
let serverOffset=0;
function noteServerTime(response){const stamp=Date.parse(response.headers.get('Date')||'');if(!Number.isNaN(stamp))serverOffset=stamp-Date.now();}
/* FC-37.1 (U9): every read and every write the pages make has a deadline, so a stalled answer takes the failure path instead of freezing the page.  These are the only numbers: the pages read them from
   here (window.ForgeShell.net).  The deadline covers the whole answer, the body as well as the headers, because a server can send headers and then stall.  A download is the one that counts it differently (see below).
     read       20 s   reads of state and lists, and the precondition reads that come before a decision: on expiry the read fails, the data is shown as out of date and the refresh guard is released;
     download   20 s   a document saved as a file (/api/v1/documents/<id> and no other address).  The limit applies to each silence: the headers must come within it, and after them no gap between two parts of the
                       file may reach it, so a large file on a slow connection can take as long as it keeps arriving.  Where the browser gives no body to read part by part, the limit covers the whole answer, as for
                       a read.  On expiry the fetch is aborted, no file is saved, and the page says the download did not finish and can be tried again;
     gitread    60 s   the named slow reads: a request's review, and a diff (of a request's task and of a task).  The controller runs Git for these, up to 10 s for each Git call and more than one call (the line counts,
                       then the diff itself, for every task that waits for a decision), so a large change can legitimately take longer than 20 s.  The general read limit is NOT raised for them.  The Status snapshot
                       is not in this class: the controller bounds it itself (a 3 s deadline, then it answers "unavailable"), so 20 s is enough and a slower answer is a stalled one.  Same failure path as a read;
     intent     60 s   an intent sent to the controller: on expiry the outcome is UNKNOWN (never "failed"), the idempotency key is kept (see PENDING below) and nothing is sent again by itself;
     credential 60 s   a sign-in, a password or a sign-out: on expiry the page says it could not confirm, and nothing is sent again by itself.
   Left without a deadline on purpose, by name: the document upload on the Work page (a large file legitimately takes minutes; it has its own progress and failure words), and nothing else. */
const DEADLINES={read:20000,download:20000,gitread:60000,intent:60000,credential:60000};
const GIT_READS=/^\/api\/v1\/(?:requests\/[^/?]+\/(?:diff|review)|tasks\/[^/?]+\/diff)(?:\?|$)/;      /* the named slow reads (see above), by address: nothing else is given the longer limit */
const DOWNLOADS=/^\/api\/v1\/documents\/doc-[0-9a-f]{16}$/;      /* one document's own address, which the controller answers with the file */
function readKind(path){const where=String(path);return DOWNLOADS.test(where)?'download':GIT_READS.test(where)?'gitread':'read';}
const DEADLINE_WORDS={
  read:'The controller did not answer in time. Nothing was changed.',
  download:'The download did not finish in time, so the file was not saved. You can try again.',
  intent:'No answer came in time, so the outcome is unknown: it may or may not have been done. Look first (select Refresh and check the page). If you send the same request again from this page, within 15 minutes and before the page is reloaded, the controller treats it as the same request; after a reload, in another tab or later it may be done again, so look first.',
  intentNotKept:'No answer came in time, so the outcome is unknown: it may or may not have been done. Look first (select Refresh and check the page), and send it again only if it was not done.',
  credential:'No answer came in time, so it could not be confirmed. Nothing was sent again. Check, then try again if you need to.'
};
function deadlineError(kind){const failure=new Error(DEADLINE_WORDS[kind]||DEADLINE_WORDS.read);failure.timedOut=true;failure.kind=kind;if(kind==='intent')failure.outcomeUnknown=true;return failure;}
/* The answer is read completely inside the deadline and handed on as a plain object, so a caller that reads the body later cannot wait forever either. */
async function bufferAnswer(response){
  const answer={status:response.status,ok:response.ok,headers:response.headers};
  if(typeof response.text==='function'){const text=await response.text();answer.text=async()=>text;answer.json=async()=>JSON.parse(text);return answer;}
  if(typeof response.json==='function'){let value,failure=null;try{value=await response.json();}catch(error){failure=error;}answer.json=async()=>{if(failure)throw failure;return value;};}
  return answer;
}
function request(kind,path,init){
  const controller=typeof AbortController==='function'?new AbortController():null;
  let over=false,timer=null;
  let stop;const gate=new Promise((resolve,reject)=>{stop=()=>{over=true;reject(deadlineError(kind));if(controller){try{controller.abort();}catch(error){}}};});
  gate.catch(()=>{});
  const start=()=>{timer=later(stop,DEADLINES[kind]||DEADLINES.read);};
  const arriving=kind==='download'?()=>{if(over)return;clearTimeout(timer);start();}:undefined;      /* (a download's limit starts again with its headers and with every part of the file) */
  const end=()=>{over=true;clearTimeout(timer);};
  start();
  const options=Object.assign({},init||{});if(controller)options.signal=controller.signal;
  let started;
  const reader=window.ForgeAnswer&&window.ForgeAnswer.read;      /* (R22: every answer is read through theme.js, so a refusal from a proxy in front reads as that on every page) */
  try{started=fetch(path,options).then(response=>reader?reader(path,options,response,arriving):bufferAnswer(response));}catch(error){end();return Promise.reject(error);}      /* (a fetch that fails at once leaves no timer behind) */
  return Promise.race([started,gate]).finally(end);
}
async function apiGet(path){const response=await request(readKind(path),path,{credentials:'omit',cache:'no-store',headers:authHeaders({})});noteServerTime(response);return response;}
function randomKey(){const bytes=new Uint8Array(16);window.crypto.getRandomValues(bytes);return 'ui-'+Array.from(bytes,byte=>byte.toString(16).padStart(2,'0')).join('');}
function stamp(seconds){return new Date(seconds*1000).toISOString().replace('.000Z','Z');}
/* FC-37.1 (S5): after an intent whose outcome is unknown (no answer, or a connection that dropped) the idempotency key AND the precondition digest it carried are kept for this request, however the
   confirmation is closed and opened again.  Sending the same request again therefore reaches the controller as the same request: if the first one was done, the stored answer comes back and nothing
   runs twice; if it never arrived, it runs once.  The entry is dropped as soon as any answer arrives, and after RETAIN_MS.  Only a short fingerprint of the request is kept (never its parameters), and a
   request that carries a password, a code or a key value is never kept at all.
   FC-37.1 repair R1: the held key and digest are only for the SAME request.  They are kept in this page's memory only (a reload, another tab or another browser forgets them), and EVERY held entry is dropped as
   soon as any intent is answered on this page: a held key must never meet a later, different request (pause, resume, pause) and bring back the old answer.  A replay that does come back (the controller
   says idempotent_replay) is never shown as a result: see REPLAY_WORDS. */
const RETAIN_MS=15*60*1000;
const PENDING=new Map();
let ANSWERED=0;      /* how many intents have been answered on this page; a page that keeps its own held key (the Work page's message box) drops it when this has moved */
const REPLAY_WORDS='The controller already had this exact request on record, so it answered from that record and did nothing new. It was done earlier, and this answer says nothing about the state now. The page was refreshed: look at the current state before you decide anything.';
function isReplay(result){return !!(result&&result.body&&typeof result.body==='object'&&result.body.idempotent_replay===true);}
function canonical(value){if(value===null||typeof value!=='object')return JSON.stringify(value===undefined?null:value);if(Array.isArray(value))return '['+value.map(canonical).join(',')+']';return '{'+Object.keys(value).sort().map(name=>JSON.stringify(name)+':'+canonical(value[name])).join(',')+'}';}
function fingerprint(text){let a=0xdeadbeef^text.length,b=0x41c6ce57^text.length;for(let i=0;i<text.length;i++){const code=text.charCodeAt(i);a=Math.imul(a^code,2654435761);b=Math.imul(b^code,1597334677);}a=Math.imul(a^(a>>>16),2246822507)^Math.imul(b^(b>>>13),3266489909);b=Math.imul(b^(b>>>16),2246822507)^Math.imul(a^(a>>>13),3266489909);return (4294967296*(2097151&b)+(a>>>0)).toString(16);}
function secretKeys(value){if(value===null||typeof value!=='object')return false;if(Array.isArray(value))return value.some(secretKeys);return Object.keys(value).some(name=>/^(current_password|new_password|password|passphrase|code|value|secret|token)$/i.test(name)||secretKeys(value[name]));}
function keepable(intent,params){return !(/^(account|admin\.keys)\./.test(String(intent))||secretKeys(params));}
function withoutProof(params){if(!params||typeof params!=='object'||Array.isArray(params)||!('step_up' in params))return params;const rest=Object.assign({},params);delete rest.step_up;return rest;}   /* (a single-use confirmation proof is new on every try and, as at the controller, is not part of what makes a request the same request) */
function signatureOf(intent,target,params){return fingerprint(String(intent)+'\u0000'+String(target)+'\u0000'+canonical(withoutProof(params)));}
function forgetPending(){const now=Date.now();PENDING.forEach((held,name)=>{if(now-held.at>RETAIN_MS)PENDING.delete(name);});}
function buildEnvelope(intent,target,params,digest,key){
  forgetPending();
  const held=keepable(intent,params)?PENDING.get(signatureOf(intent,target,params)):undefined;
  if(held){key=held.key;if(held.digest)digest=held.digest;}
  const issued=Math.floor((Date.now()+serverOffset)/1000)-2;const envelope={schema_version:'1.0',intent_type:intent,target:target,params:params,idempotency_key:key,issued_at:stamp(issued),expires_at:stamp(issued+300)};if(digest)envelope.precondition_digest=digest;return envelope;
}
async function sendIntent(envelope,withHeaders){      /* withHeaders: the page's own request headers, when it does not sign in the usual way (the Admin page's emergency session) */
  const payload=JSON.stringify(envelope);const name=keepable(envelope.intent_type,envelope.params)?signatureOf(envelope.intent_type,envelope.target,envelope.params):null;
  let response;
  try{response=await request('intent','/api/v1/intents',{method:'POST',credentials:'omit',cache:'no-store',headers:withHeaders||authHeaders({'Content-Type':'application/json'}),body:payload});}
  catch(error){
    if(name)PENDING.set(name,{key:envelope.idempotency_key,digest:envelope.precondition_digest||null,at:Date.now()});   /* the outcome is unknown: the same request goes out again under the same key */
    if(error&&error.timedOut&&!name)error.message=DEADLINE_WORDS.intentNotKept;      /* (a request that carries a password or a code is not kept, so it is not promised that sending it again is the same request) */
    throw error;      /* (a dropped connection reaches the page as it is: the pages already say "not known whether this was done" for it) */
  }
  noteServerTime(response);
  if(response.notController&&!(response.status>=400&&response.status<500)){if(name)PENDING.set(name,{key:envelope.idempotency_key,digest:envelope.precondition_digest||null,at:Date.now()});}      /* (R22: a 5xx from a proxy in front may come after the request reached the controller: the outcome is unknown, so the key is kept as for no answer) */
  else{PENDING.clear();ANSWERED+=1;}   /* an answer arrived, whatever it says: this outcome is known, and no held key may be used for anything that comes next */
  let body={};try{body=await response.json();}catch(error){body={};}
  if(response.status===200&&body&&body.idempotent_replay===true){      /* an answer from the record of an earlier request: never presented as the current state, whatever page is reading it */
    body={outcome:'ALREADY_DONE',idempotent_replay:true,earlier_outcome:typeof body.outcome==='string'?body.outcome:null,message:REPLAY_WORDS};
    refreshSoon();
  }
  return {status:response.status,body:body};
}
/* What to tell the person when a send ended without an answer: the plain sentence of a timeout, or the page's own words for a dropped connection. */
function refreshSoon(){try{refreshNow();}catch(error){}}
function unknownWords(error,fallback){return error&&(error.outcomeUnknown||(error.timedOut&&error.kind==='credential'))&&error.message?error.message:fallback;}
/* FC-22.3: `extra` is an optional object of further query parameters (today only attempt_id, the attempt a command is aimed at). A refusal carries its HTTP status in `error.status`, so a page can tell a sign-in that ended (401) from a missing right (403). */
async function readPrecondition(intent,target,extra){
  let query='/api/v1/intents/precondition?type='+encodeURIComponent(intent)+'&target='+encodeURIComponent(target);
  if(extra&&typeof extra==='object')Object.keys(extra).sort().forEach(key=>{const value=extra[key];if(value!==undefined&&value!==null&&value!=='')query+='&'+encodeURIComponent(key)+'='+encodeURIComponent(String(value));});
  let response;
  try{response=await apiGet(query);}
  catch(error){if(error&&error.timedOut){const stalled=new Error('The controller did not answer in time, so the current state could not be checked. Nothing was sent. Try again in a moment.');stalled.timedOut=true;throw stalled;}throw error;}
  if(response.notController){const front=new Error((await response.json()).message);front.notController=true;throw front;}      /* (R22-READ-REFUSALS: no status is set, so no caller takes a proxy's refusal for an ended sign-in) */
  if(response.status===401||response.status===403){const refused=new Error(response.status===401?'Your sign-in ended or is not accepted. Sign in again; nothing was done.':'Your sign-in is not allowed to do that. Ask an administrator to change what it may do.');refused.status=response.status;throw refused;}
  if(!response.ok){let said='';if(response.status===400||response.status===409){try{const body=await response.json();if(body&&typeof body.message==='string')said=body.message.trim().slice(0,400);}catch(error){}}      /* (RC-ADD-SETUP-READ: the controller's own refusal, text only and bounded; no message keeps the fixed sentence) */
    const failed=new Error(said||'The controller could not read the current state, so nothing was done.');failed.status=response.status;throw failed;}
  return response.json();
}
function el(tag,className,value){const result=document.createElement(tag);if(className)result.className=className;if(value!==undefined&&value!==null)result.textContent=String(value);return result;}
/* FC-31.9g2 (r1, r2): a controller sentence marks each command `like this`; the page draws each marked command as <code>.  Text only, never HTML.
   A sentence with an unmatched backtick is shown as it is, so nothing is lost. */
function codeInto(node,value){const words=value===undefined||value===null?'':String(value);const parts=words.split('`');node.replaceChildren();if(parts.length<3||parts.length%2===0){node.textContent=words;return node;}parts.forEach((part,index)=>{if(part)node.append(index%2?el('code','',part):document.createTextNode(part));});return node;}
function codeText(tag,className,value){return codeInto(el(tag,className),value);}
/* R24-TASK-LINKS (ECO-D-244): the answer to a refused request carries `task_refusal` {task_id, what_to_do} for an administrator only.  Every page that shows a refusal calls this with the node that holds
   the refusal message and the answer body: it adds the fix line and a link to the task details (/status#task=<id>) after the message.  Nothing is drawn for any other reader, for an id the Status page
   would not open (its own pattern) or for a line that is not text.  Built from nodes and text, never markup. */
const REFUSED_TASK_ID=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
function drawRefusal(target,body){
  const found=body&&typeof body==='object'?body.task_refusal:null;
  if(!target||!found||typeof found!=='object'||typeof found.task_id!=='string'||!REFUSED_TASK_ID.test(found.task_id))return;
  const line=typeof found.what_to_do==='string'?found.what_to_do.trim():'';if(!line)return;
  const note=el('span','refusal-task');note.append(' ',el('span','refusal-fix',line),' ');
  const link=el('a','','Open this task\'s details');link.setAttribute('href','/status#task='+encodeURIComponent(found.task_id));link.setAttribute('aria-label','Open the details of task '+found.task_id);note.append(link);
  target.append(note);
}
/* R24-TASK-LINKS (ECO-D-247): a stopped-work timeline line carries `task`, the id its sentence names in "(id)".  This puts the sentence into `target` as text; for a reader the controller says may use
   Admin, and only when the id passes the same pattern, the first "(id)" becomes a link to /status#task=<id>, as on the Status page.  Everyone else reads plain text.  Nodes and text only. */
function drawTaskSentence(target,sentence,id){
  const words=sentence===undefined||sentence===null?'':String(sentence);
  const admin=!!(S.session&&S.session.admin_page&&S.session.admin_page.available===true);
  const at=typeof id==='string'&&REFUSED_TASK_ID.test(id)?words.indexOf('('+id+')'):-1;
  if(at<0){target.textContent=words;return target;}
  /* the id never breaks at its hyphen: the class carries white-space:nowrap (dashboard.css), on the link for an administrator and on a plain span for everyone else */
  let mark;
  if(admin){mark=el('a','work-link task-id',id);mark.setAttribute('href','/status#task='+encodeURIComponent(id));mark.setAttribute('aria-label','Open the details of task '+id);}
  else mark=el('span','task-id',id);
  target.replaceChildren(document.createTextNode(words.slice(0,at+1)),mark,document.createTextNode(words.slice(at+1+id.length)));return target;
}
/* end R24-TASK-LINKS */
function allowed(intent){return !!(S.session&&Array.isArray(S.session.actions)&&S.session.actions.includes(intent));}
function yesNo(value){return value===true?'Yes':value===false?'No':'Unknown';}
function said(message){const target=$('bar-message');if(target)target.textContent=message;}

/* ---- the bar ---- */
function stateWords(switches){
  if(switches.emergency_stop)return 'Emergency stop';
  if(switches.paused&&switches.workers_drain)return 'Paused, workers draining';
  if(switches.paused)return 'Paused';
  if(switches.workers_drain)return 'Draining';
  return 'Running';
}
/* FC-37.1 (U2): the mode the controller reports (rollout_mode, in the controller row of its own health summary) is shown in every page's bar, in words.  Nothing here knows the mode: a missing,
   unrecognised, failed or stale answer reads "Mode unknown", never a safe-sounding word.  The mode counts as fresh for two refresh intervals after the answer that carried it. */
const MODE_WORDS={
  SHADOW:'Shadow: nothing is pushed, published or deployed.',
  BRANCH_PUSH:'Mode: branch push.',
  CHANGE_REQUEST:'Mode: change request.',
  LOW_RISK_AUTO:'Mode: low-risk automatic.',
  POLICY_AUTONOMY:'Mode: policy autonomy.'
};
const MODE_FRESH_MS=2*BASE_DELAY;
function modeOf(health){
  const rows=health&&Array.isArray(health.rows)?health.rows:[];
  const row=rows.find(item=>item&&item.area==='controller');
  const mode=row&&row.facts&&typeof row.facts.rollout_mode==='string'?row.facts.rollout_mode:'';
  return Object.prototype.hasOwnProperty.call(MODE_WORDS,mode)?mode:null;
}
function renderMode(){
  const node=$('bar-mode');if(!node)return;
  const fresh=S.mode!==null&&S.modeAt!==null&&Date.now()-S.modeAt<=MODE_FRESH_MS;
  const checking=!fresh&&S.modeChecking===true&&S.mode!==null&&!emergencyHeld();      /* UI-16: a tab just shown again says it is checking until the first read answers, not "unknown" */
  const words=fresh?MODE_WORDS[S.mode]:checking?'Checking mode…':emergencyHeld()?EMERGENCY_WORDS.mode:'Mode unknown';      /* (never a safe-sounding word: data-mode stays unknown) */
  if(node.textContent!==words)node.textContent=words;      /* (written only when it changes, so a screen reader is not told the same thing every second) */
  node.dataset.mode=fresh?(S.mode==='SHADOW'?'shadow':'other'):'unknown';
}
function renderBar(){
  const bar=$('safety-bar');if(!bar)return;
  /* FC-31.0: the links that are not for everyone sit in the sidebar of every page, hidden until the controller says this reader may use the page (the controller refuses everyone else anyway).
     The link of the page you are on is never hidden. */
  const adminOk=!!(S.session&&S.session.admin_page&&S.session.admin_page.available===true);   /* Admin: the controller says this reader may use the page */
  const skillsOk=!!(S.session&&S.session.skills_page&&S.session.skills_page.available===true);   /* FC-25.2: Skills is offered to operators and administrators; the page and its data are judged by the controller again */
  const mapOk=!!(S.session&&Array.isArray(S.session.scopes)&&S.session.scopes.includes('read'));   /* FC-22.2: the Agent Map link is offered to a signed-in reader (the read scope); the page and its data are judged by the controller again */
  const adminNo=!!(S.session&&S.session.admin_page&&S.session.admin_page.available===false);   /* FC-31.9 D5: the controller says this reader may not use Admin, so its link is hidden even on /admin */
  [['tab-admin',adminOk],['tab-environments',adminOk],['tab-skills',skillsOk],['tab-agent-map',mapOk]].forEach(([id,offered])=>{const link=$(id);if(link)link.hidden=((id==='tab-admin'||id==='tab-environments')&&adminNo)?true:(link.getAttribute('aria-current')?false:!offered);});
  const health=S.health;const state=$('bar-state');const link=$('bar-health');
  SWITCHES.forEach(spec=>[spec.on,spec.off].forEach(choice=>{const control=$(choice.button);if(control)control.hidden=true;}));
  if(!health){
    bar.dataset.level='unknown';
    /* FC-37.6c1 (D-113): a 403 is a sign-in the controller knows and does not allow to read this; it is not "sign in" (S.notAllowed, cleared by the next good answer) */
    if(emergencyHeld()){bar.dataset.level='unknown';state.textContent=EMERGENCY_WORDS.state;link.textContent=EMERGENCY_WORDS.health;link.removeAttribute('href');renderMode();return;}
    state.textContent=S.notAllowed?'Controller: this sign-in is not allowed to read its state':S.signedIn===false?'Controller: sign in to see its state':'Controller: state not available yet';
    link.textContent=S.notAllowed?'Health: not shown to this sign-in':S.signedIn===false?'Health: unknown until you sign in':'Health: not available yet';
    link.removeAttribute('href');
    renderMode();
    return;
  }
  const switches=health.switches||{};
  bar.dataset.level=health.level||'unknown';
  state.textContent='Controller: '+stateWords(switches);
  state.dataset.state=stateWords(switches).toLowerCase().replaceAll(' ','-').replaceAll(',','');
  SWITCHES.forEach(spec=>{
    const current=switches[spec.flag];
    if(current!==true&&current!==false)return;
    const choice=current?spec.on:spec.off;
    const control=$(choice.button);
    if(control&&allowed(choice.intent))control.hidden=false;
  });
  const word=LEVEL_WORDS[health.level]||'Unknown';
  link.textContent='Health: '+word+', '+(health.headline||'no summary');
  if(health.level==='ok')link.removeAttribute('href');else link.setAttribute('href','/status');
  renderMode();
}
async function refreshBar(){
  let ok=true,front='';
  if(emergencyHeld()){S.session=null;S.health=null;S.mode=null;S.modeChecking=false;S.notAllowed=false;renderBar();return true;}      /* FC-EMERGENCY-HEADER: no session or health poll for an emergency session (both refused for it); the page's own reads still run as tickers */
  if((!S.session&&!S.signInFree)||S.cycles%10===0||savedToken()!==S.readWith){      /* (a listener that has said it has no sign-in is asked again only now and then, not every refresh; FC-37.6c2: a replaced credential is read at once) */
    try{
      const before=S.readWith;S.readWith=savedToken();
      const response=await apiGet('/api/v1/session');
      if(response.notController){S.readWith=before;S.sessionFront=(await response.json()).message;}      /* (R22-READ-REFUSALS: a proxy's refusal says nothing about the sign-in, so what is known stays and the read is tried again) */
      else{
        S.sessionFront='';S.session=response.ok?await response.json():null;
        const who=S.session&&typeof S.session.principal_id==='string'?S.session.principal_id:null;
        if(who){if(S.person===null)S.person=who;else if(who!==S.person){reloadForPerson();return true;}}      /* FC-37.6c2: another person is on this page: it is loaded again, once, and draws nothing meanwhile */
        if(response.status===401||response.status===403)S.signedIn=false;if(response.status===401)goToSignIn();
        S.signInFree=response.status===404;   /* FC-37.1 (U1): the read-only listener has no session route at all; a 404 here is the controller saying "no sign-in at this address" (a signed-in listener answers 200, 401 or 403) */
      }
    }
    catch(error){S.session=null;ok=false;}
  }
  S.cycles+=1;
  try{
    const response=await apiGet('/api/v1/health-summary');
    if(response.notController){front=(await response.json()).message;throw new Error('refused in front');}      /* (R22-READ-REFUSALS: a failed read, with no veil, no "not allowed" and no trip to sign-in) */
    if(response.status===401||response.status===403){
      let gone='';if(response.status===403){try{const refusal=await response.json();gone=refusal&&refusal.error==='account_disabled'?'x':'';}catch(error){}}
      S.signedIn=false;S.health=null;S.mode=null;S.modeChecking=false;S.notAllowed=response.status===403;
      if(response.status===401)S.session=null;      /* FC-37.6c2: a refused credential has no person: the name goes and the next cycle reads the session again (a 403 keeps a narrower credential's session) */
      veil(response.status===401||!!gone);      /* FC-37.6c2: the personal lists are veiled, not removed, while the credential is refused (a disabled account is refused with a 403) */
      renderBar();if(response.status===401)goToSignIn();return true;}
    if(!response.ok)throw new Error('health unavailable');
    const body=await response.json();
    if(!body||!body.data||!Array.isArray(body.data.rows))throw new Error('health unusable');
    S.signedIn=true;S.notAllowed=false;veil(false);S.health=body.data;S.mode=modeOf(body.data);S.modeAt=Date.now();S.modeChecking=false;S.healthFailed=false;
  }catch(error){
    ok=false;S.healthFailed=true;S.failListeners.forEach(callback=>{try{callback();}catch(failure){}});   /* FC-33.3: a page that draws the controller's state is told this read failed (the last answer stays in health(), as the bar shows it) */
    S.mode=null;S.modeChecking=false;renderMode();   /* (S1) the answer that carries the mode failed or never came: the last mode may be out of date, so it is not shown */
    $('bar-state').textContent=S.health?'Controller: '+stateWords(S.health.switches||{})+(front?' (last known; the latest read was refused on the way)':' (last known; the controller did not answer just now)'):front?'Controller: its state was not read':'Controller: the controller did not answer';
    sayInFront(front||S.sessionFront);
    return false;
  }
  renderBar();
  sayInFront(S.sessionFront);
  S.listeners.forEach(callback=>{try{callback(S.health);}catch(error){}});
  return ok;
}
/* R22-READ-REFUSALS: the reader's message for a refused session or health read goes in the bar's message line, written once, and is taken away when the read works again */
function sayInFront(message){
  const target=$('bar-message');if(!target)return;
  if(message){if(message!==S.frontSaid)target.textContent=message;}else if(S.frontSaid&&target.textContent===S.frontSaid)target.textContent='';
  S.frontSaid=message||'';
}

/* ---- FC-37.6a (D-111): confirmation sheets are modal.  One helper for every sheet on every page (the pages call it as ForgeShell.modal).  Opening a sheet makes the page behind it inert (every sibling
   on the way from the sheet up to the body, so it works wherever the sheet sits and the sheet itself stays usable), marks the sheet aria-modal, lets the stylesheet draw the dimmed backdrop and the centred panel
   (the body gets data-sheet="open"), and keeps Tab and Shift+Tab inside the sheet.  The safety bar is the one exception: it is never inert and the stylesheet puts it above the backdrop, so the emergency
   controls stay one click away.  Closing puts back exactly what opening changed (an element that was already inert stays inert), before the sheet returns focus.  Each sheet keeps its own first focus, Escape rule
   and focus return.  A sheet that disappears without closing is noticed within a second and the page is released. ---- */
const MODAL={box:null,close:null,marked:[],aria:null,watch:null};
const MODAL_CONTROLS='button,input,select,textarea,a[href],[tabindex]';
const MODAL_SKIP={script:1,style:1,link:1,meta:1,template:1,noscript:1};
function tagOf(node){return String((node&&(node.tagName||node.tag))||'').toLowerCase();}
function modalPath(node,into){for(let current=node;current;current=current.parentElement||null){into.add(current);if(current===document.body)break;}}
function modalConnected(box){return !!(document.body&&box&&(box===document.body||(typeof document.body.contains==='function'&&document.body.contains(box))));}
function modalMark(box){
  const marked=[];if(!modalConnected(box))return marked;
  const path=new Set();modalPath(box,path);
  const live=[$('safety-bar'),$('bar-message')].filter(node=>node&&node!==box&&modalConnected(node));      /* (the safety bar, and the line that says its results aloud, stay live) */
  live.forEach(node=>modalPath(node,path));
  path.forEach(node=>{
    if(node===box||live.includes(node))return;
    Array.from(node.children||[]).forEach(child=>{
      if(path.has(child)||MODAL_SKIP[tagOf(child)])return;
      if(typeof child.hasAttribute!=='function'||typeof child.setAttribute!=='function'||child.hasAttribute('inert'))return;
      child.setAttribute('inert','');marked.push(child);
    });
  });
  return marked;
}
function modalControls(box){
  if(typeof box.querySelectorAll!=='function')return [];
  return Array.from(box.querySelectorAll(MODAL_CONTROLS)).filter(node=>{
    if(node.disabled||node.type==='hidden'||node.getAttribute('tabindex')==='-1')return false;
    for(let current=node;current&&current!==box;current=current.parentElement||null){if(current.hidden)return false;}
    if(typeof node.getClientRects==='function'&&node.getClientRects().length===0)return false;      /* (hidden by the stylesheet, or inside a closed details: it cannot take focus, so it is not first or last) */
    return true;
  });
}
function modalKey(event){
  const box=MODAL.box;if(!box||!event||event.key!=='Tab')return;
  const items=modalControls(box);
  if(!items.length){event.preventDefault();return;}
  const first=items[0],last=items[items.length-1],active=document.activeElement;
  const inside=!!(active&&typeof box.contains==='function'&&box.contains(active));
  if(event.shiftKey){if(!inside||active===first||!items.includes(active)){event.preventDefault();last.focus();}}
  else if(!inside||active===last){event.preventDefault();first.focus();}
}
/* Pressing Confirm disables the very button that has focus, and the browser then drops focus to the page.  While a sheet is open, when a control inside it becomes disabled (or hidden) and focus has gone,
   or sits on that control, it moves at once to the sheet's own heading (the first focus every sheet uses; the sheet itself when it has none).  Focus that is legitimately elsewhere, such as the safety bar, is left. */
function modalKeepFocus(){
  const box=MODAL.box;if(!box)return;
  const active=document.activeElement;
  const inside=!!(active&&typeof box.contains==='function'&&box.contains(active));
  const lost=!active||active===document.body||active===document.documentElement||(inside&&(active.disabled===true||active.hidden===true));
  if(!lost)return;
  const heading=typeof box.querySelectorAll==='function'?Array.from(box.querySelectorAll('[tabindex="-1"]')).find(node=>/^h[1-6]$/.test(tagOf(node))):null;
  let target=heading||box;
  if(target===box&&typeof box.hasAttribute==='function'&&!box.hasAttribute('tabindex'))box.setAttribute('tabindex','-1');
  if(typeof target.focus==='function')target.focus();
}
function modalRelease(){
  const box=MODAL.box;if(!box)return;
  if(MODAL.watch){try{MODAL.watch.disconnect();}catch(error){}MODAL.watch=null;}
  MODAL.box=null;MODAL.close=null;
  MODAL.marked.forEach(node=>{if(typeof node.removeAttribute==='function')node.removeAttribute('inert');});MODAL.marked=[];       /* (first: the page is live again before anything takes focus) */
  if(MODAL.aria===null){if(typeof box.removeAttribute==='function')box.removeAttribute('aria-modal');}else box.setAttribute('aria-modal',MODAL.aria);
  MODAL.aria=null;
  if(document.body&&typeof document.body.removeAttribute==='function')document.body.removeAttribute('data-sheet');
  if(typeof window.removeEventListener==='function')window.removeEventListener('resize',modalFitBar);
  try{document.documentElement.style.removeProperty('--sheet-top');}catch(error){}
  if(typeof box.removeEventListener==='function')box.removeEventListener('keydown',modalKey);
}
/* From 900 px the bar is sticky and wraps to more than the sheet's fixed top, so an open sheet starts 1 rem below the bar's real bottom (dashboard.css reads --sheet-top; under 900 px it is unused). */
function modalFitBar(){
  try{
    const bar=document.querySelector('.topbar');if(!bar||typeof bar.getBoundingClientRect!=='function')return;
    const bottom=bar.getBoundingClientRect().bottom;if(!(bottom>0))return;
    document.documentElement.style.setProperty('--sheet-top',Math.ceil(bottom+16)+'px');
  }catch(error){}
}
function modalOpen(box,close){
  if(!box)return;
  if(MODAL.box)modalRelease();
  MODAL.box=box;MODAL.close=typeof close==='function'?close:null;
  const prior=box.getAttribute('aria-modal');MODAL.aria=prior===undefined?null:prior;box.setAttribute('aria-modal','true');
  MODAL.marked=modalMark(box);
  if(document.body&&typeof document.body.setAttribute==='function')document.body.setAttribute('data-sheet','open');
  modalFitBar();if(typeof window.addEventListener==='function')window.addEventListener('resize',modalFitBar);
  if(typeof box.addEventListener==='function')box.addEventListener('keydown',modalKey);
  if(typeof MutationObserver==='function'){MODAL.watch=new MutationObserver(modalKeepFocus);MODAL.watch.observe(box,{subtree:true,attributes:true,attributeFilter:['disabled','hidden']});}
}
function modalClose(box){
  if(!MODAL.box||(box&&MODAL.box!==box))return false;      /* (a sheet that is not the open one has nothing to put back) */
  modalRelease();return true;
}
function modalAudit(){const box=MODAL.box;if(box&&(box.hidden||!modalConnected(box)))modalRelease();}
/* A bar switch used with another sheet open: that sheet closes first, by its own close rule (as its Cancel does, without taking focus), and then the bar's sheet opens. */
function modalYield(own){
  const box=MODAL.box;if(!box||box===own)return true;
  const close=MODAL.close;if(close){try{close(false);}catch(error){}}
  if(MODAL.box===box){said('Close the open window first, then use the safety control again.');return false;}
  return true;
}
/* Focus that has strayed outside the sheet (a click on the dimmed page, which is inert) is kept in place by not letting that click take focus, and brought back by Tab; an Escape pressed out there is passed on to the sheet, so its own rule decides. */
function modalStray(event){
  const box=MODAL.box;if(!box||!event||typeof box.contains!=='function')return false;
  const target=event.target,bar=$('safety-bar');
  return !!target&&!box.contains(target)&&!(bar&&typeof bar.contains==='function'&&bar.contains(target));
}
if(typeof document!=='undefined'&&typeof document.addEventListener==='function'){
  document.addEventListener('mousedown',event=>{if(modalStray(event)&&typeof event.preventDefault==='function')event.preventDefault();});
  document.addEventListener('keydown',event=>{
    const box=MODAL.box;if(!box||!event||!event.target||typeof box.contains!=='function'||box.contains(event.target))return;
    if(event.key==='Tab')modalKey(event);
    else if(event.key==='Escape'&&typeof KeyboardEvent==='function'&&typeof box.dispatchEvent==='function'){event.preventDefault();if(typeof event.stopImmediatePropagation==='function')event.stopImmediatePropagation();box.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true,cancelable:true}));}
  });
}

/* ---- the confirmation sheet for the switches ---- */
function sheetError(message){const target=$('bar-sheet-error');target.textContent=message;target.hidden=false;}
function closeSheet(restore){
  const previous=S.sheet;S.sheet=null;$('bar-sheet').hidden=true;modalClose($('bar-sheet'));
  if(restore&&previous&&previous.trigger&&typeof previous.trigger.focus==='function')previous.trigger.focus();
}
async function openSheet(choice,trigger){
  if(!modalYield($('bar-sheet')))return;
  closeSheet(false);
  S.sheet={choice:choice,key:randomKey(),digest:null,busy:false,trigger:trigger};
  $('bar-sheet-title').textContent=choice.label;$('bar-sheet-intro').textContent=choice.effect;
  const body=$('bar-sheet-body');body.replaceChildren();
  $('bar-sheet-error').hidden=true;$('bar-sheet-error').textContent='';
  $('bar-reason-wrap').hidden=!choice.needsReason;$('bar-reason').value=choice.defaultReason||'';
  $('bar-confirm').textContent=choice.label;$('bar-confirm').className=choice.intent==='controller.emergency_stop'?'danger':'';$('bar-confirm').disabled=true;
  body.append(el('p','quiet','Reading the current state from the controller…'));
  $('bar-sheet').hidden=false;modalOpen($('bar-sheet'),restore=>closeSheet(restore));$('bar-sheet-title').focus();
  try{
    const reading=await readPrecondition(choice.intent,'controller');
    if(!S.sheet||S.sheet.choice!==choice)return;
    S.sheet.digest=reading.precondition_digest;const facts=reading.facts||{};
    body.replaceChildren();
    [['Dispatch paused',yesNo(facts.paused)],['Workers draining',yesNo(facts.workers_drain)],['Emergency stop',yesNo(facts.emergency_stop)]].forEach(([label,value])=>{
      const row=el('div','item');row.append(el('span','item-label',label),el('strong','',value));body.append(row);});
    $('bar-confirm').disabled=false;
  }catch(error){body.replaceChildren();sheetError(error.message||'The controller could not be reached, so nothing was done.');}
}
async function confirmSheet(){
  const state=S.sheet;if(!state||state.busy)return;const choice=state.choice;
  const params={};
  if(choice.needsReason){const reason=$('bar-reason').value.trim();if(!reason){sheetError('Please give a short reason. It is kept in the audit record.');$('bar-reason').focus();return;}params.reason=reason;}
  state.busy=true;$('bar-confirm').disabled=true;$('bar-sheet-error').hidden=true;
  const live=()=>S.sheet===state;      /* (FC-37.6a: the sheet may have been closed, by a bar switch or a new sheet, while this was on its way: the result is then said on the bar, and nothing in a newer sheet is touched) */
  const fail=message=>{if(live()){sheetError(message);$('bar-confirm').disabled=false;}else said(message);};
  try{
    const result=await sendIntent(buildEnvelope(choice.intent,'controller',params,state.digest,state.key));
    if(isReplay(result)){if(live())closeSheet(true);said(result.body.message);return;}      /* (the answer came from the record of an earlier request: said as that, and the bar was refreshed) */
    if(result.status===200&&result.body.outcome==='SUCCEEDED'){if(live())closeSheet(true);said(DONE_WORDS[choice.intent]||'Done.');refreshNow();return;}
    if(result.status===412){if(live())closeSheet(true);said('This changed while you were looking. The bar was refreshed; look at it again before you decide.');refreshNow();return;}
    if(result.status===401&&!(window.ForgeAnswer&&window.ForgeAnswer.notController(result))){if(live())closeSheet(false);said('This controller no longer accepts the saved access token. Enter a new one on the page.');S.signedIn=false;return;}      /* (R22: a 401 from a proxy in front says nothing about the token: its words are shown below) */
    if(result.status===422&&result.body.error&&result.body.error.message){fail('The controller refused: '+result.body.error.message);return;}
    fail(result.body.message||('The request was not accepted (status '+result.status+'). Nothing was done.'));
  }catch(error){
    fail(unknownWords(error,'The controller did not answer, so it is not known whether this was done. Look first: Cancel and check the bar, then do it again. From this page, within 15 minutes and until the page is reloaded, the same request is treated as the same request; after a reload, in another tab or later it may run again.'));
  }finally{state.busy=false;}
}

/* ---- the refresh clock: one request at a time, paused while the tab is hidden, backing off after errors ---- */
function delay(){return Math.min(MAX_DELAY,BASE_DELAY*Math.pow(2,Math.min(S.failures,3)));}
function schedule(){
  if(S.timer){clearTimeout(S.timer);S.timer=null;}
  if(hidden())return;
  S.timer=later(cycle,delay());
}
async function cycle(){
  S.timer=null;
  if(hidden())return;
  if(S.running){S.again=true;return;}
  S.running=true;let ok=true;
  try{
    ok=await refreshBar();
    for(const callback of S.tickers){try{if((await callback())===false)ok=false;}catch(error){ok=false;}}
  }catch(error){ok=false;}
  finally{S.running=false;}
  S.failures=ok?0:S.failures+1;S.lastFailed=!ok;
  /* FC-31.6e2c (D-170): a page whose own read failed (markFailed) is not stamped updated by the bar's success; only the page's own markUpdated clears that */
  /* UI-01: once a page has read its own content (markUpdated or markFailed), only that read stamps the note: the bar's cycle re-reads the bar, not a list that never re-reads */
  if(ok&&!S.pageFailed&&!S.pageOwned){S.updatedAt=Date.now();renderNote();}else renderNote();
  if(S.again){S.again=false;cycle();return;}
  schedule();
}
function refreshNow(){if(S.timer){clearTimeout(S.timer);S.timer=null;}return cycle();}
function markUpdated(){S.pageOwned=true;S.updatedAt=Date.now();S.pageFailed=false;S.pageAt=S.updatedAt;renderNote();}
/* FC-31.6e2c (D-170): the page's own read failed, whole or in part; the time of the last success (if any) is kept, never a new one */
function markFailed(){S.pageOwned=true;S.pageFailed=true;S.updatedAt=S.pageAt;renderNote();}       /* back to the time of the page's own last success (none: not updated yet); a time only the bar earned is not the page's */
function ago(seconds){if(seconds<60)return seconds+' s';const minutes=Math.floor(seconds/60);if(minutes<60)return minutes+' min';return Math.floor(minutes/60)+' h';}
function renderNote(){
  const note=$('updated-note');if(!note)return;
  const when=S.updatedAt===null?'Not updated yet':'Updated '+ago(Math.max(0,Math.floor((Date.now()-S.updatedAt)/1000)))+' ago';
  /* a refresh that failed, even in part, is said so: it is retried automatically, and the page says which part is missing */
  note.textContent=(S.lastFailed||S.pageFailed)?when+' (the last refresh failed; retrying)':when;
}
function tickNote(){S.noteTimer=null;if(hidden())return;modalAudit();renderNote();renderMode();S.noteTimer=later(tickNote,1000);}
if(typeof document!=='undefined'&&typeof document.addEventListener==='function')document.addEventListener('visibilitychange',()=>{
  if(hidden()){if(S.timer){clearTimeout(S.timer);S.timer=null;}if(S.noteTimer){clearTimeout(S.noteTimer);S.noteTimer=null;}}
  else{S.modeChecking=S.mode!==null;renderNote();renderMode();if(!S.noteTimer)S.noteTimer=later(tickNote,1000);cycle();}
});

SWITCHES.forEach(spec=>[spec.on,spec.off].forEach(choice=>{const control=$(choice.button);if(control)control.addEventListener('click',()=>openSheet(choice,control));}));
$('bar-confirm').addEventListener('click',confirmSheet);
$('bar-cancel').addEventListener('click',()=>closeSheet(true));
$('bar-sheet').addEventListener('keydown',event=>{if(event.key==='Escape'){event.preventDefault();closeSheet(true);}});
$('refresh').addEventListener('click',()=>{refreshNow();});

/* ---- FC-31.0: the menu on a narrow screen (under 900 px).  The sidebar is part of every page; on a narrow screen it is folded away and this button opens it over the page.  Escape and a
   click outside close it, focus moves into it when it opens and back to the button when it closes, and the button says whether it is open (aria-expanded) and what it controls (aria-controls).
   It is here, and not with the rest of the sidebar's script, so a phone can still move between pages whatever else fails to load. ---- */
(function menu(){
  const button=$('menu-button');if(!button)return;
  let open=false;
  function inside(container,node){return !!(container&&node&&typeof container.contains==='function'&&container.contains(node));}
  function setOpen(next,restore){
    open=next;
    try{if(document.body)document.body.setAttribute('data-nav',next?'open':'closed');}catch(error){}
    button.setAttribute('aria-expanded',next?'true':'false');
    button.setAttribute('aria-label',next?'Close the menu':'Open the menu');
    if(next){const first=$('tab-work')||$('sidebar');if(first&&typeof first.focus==='function')first.focus();}
    else if(restore&&typeof button.focus==='function')button.focus();
  }
  button.addEventListener('click',()=>setOpen(!open,true));
  if(typeof document.addEventListener==='function'){
    /* FC-37.6a: an Escape that a sheet has already used (it closes the sheet and says so with preventDefault), and a click on or inside a sheet, are not for the menu */
    document.addEventListener('keydown',event=>{if(open&&event&&event.key==='Escape'&&!event.defaultPrevented&&!MODAL.box){if(typeof event.preventDefault==='function')event.preventDefault();setOpen(false,true);}});
    /* A click is judged by its path (composedPath), which is fixed when the click is made, so a control that its own handler has since redrawn or removed is still on it.  A hand-made test event has no path. */
    document.addEventListener('click',event=>{
      if(!open||MODAL.box)return;
      const target=event&&event.target,path=event&&typeof event.composedPath==='function'?event.composedPath():[];
      const mine=path.length?path.indexOf($('sidebar'))>=0||path.indexOf(button)>=0:inside($('sidebar'),target)||inside(button,target);
      const sheet=path.length?path.some(node=>!!node&&typeof node.matches==='function'&&node.matches('.sheet')):!!(target&&typeof target.closest==='function'&&target.closest('.sheet'));
      if(!mine&&!sheet)setOpen(false,true);
    });
  }
})();

/* ---- FC-37.6b: place(box,nodes,fallbacks) makes the children of box exactly nodes with the fewest moves.  A node already in its place is not touched (so it is not announced again and keeps focus); what is gone is
   removed; the rest is inserted in order.  If focus was inside something that is now gone, it goes to the node in box with the same data-focus-key, else to the first fallback (a node or an id) that takes it. ---- */
function holdFocus(box){      /* FC-37.6c4: reads where focus is now (before anything is rebuilt) and returns back(fallbacks,options), which puts it back: the same data-focus-key, else the same node if still in box, else the first fallback that takes it */
  const active=document.activeElement,inside=!!(box&&active&&active!==box&&typeof box.contains==='function'&&box.contains(active));
  let key=null;
  if(inside)for(let n=active;n&&n!==box;n=n.parentNode)if(typeof n.getAttribute==='function'&&n.getAttribute('data-focus-key')){key=n.getAttribute('data-focus-key');break;}
  return function back(fallbacks,options){
    if(!inside||document.activeElement===active)return;      /* FC-37.6b: a kept node that was only moved is still in box but a browser blurred it, so test focus itself */
    const found=key===null||typeof box.querySelectorAll!=='function'?null:Array.from(box.querySelectorAll('[data-focus-key]')).find(n=>n.getAttribute('data-focus-key')===key);
    (found?[found]:box.contains(active)?[active]:[]).concat(Array.isArray(fallbacks)?fallbacks:[]).some(item=>{const node=typeof item==='string'?$(item):item;if(!node||typeof node.focus!=='function')return false;if(options&&options.preventScroll)node.focus({preventScroll:true});else node.focus();return document.activeElement===node;});
  };
}
function place(box,nodes,fallbacks){
  if(!box||!Array.isArray(nodes))return;
  if(typeof box.insertBefore!=='function'||!box.children||typeof box.querySelectorAll!=='function'){box.replaceChildren(...nodes);return;}      /* (a hand-made test node has no tree to compare) */
  const back=holdFocus(box);
  const wanted=new Set(nodes);
  Array.from(box.children).forEach(child=>{if(!wanted.has(child))child.remove();});
  nodes.forEach((node,at)=>{const have=box.children[at];if(have!==node)box.insertBefore(node,have||null);});
  back(fallbacks);
}

/* FC-31.6e3a (D-124): the one status pill.  ForgeShell.pill(tone, word, node) draws the pill into node (a new span without one) and returns it.  Tones ok, warn and err carry a glyph (never colour alone);
   info and neutral carry none; an unknown tone is neutral.  An empty word reads "Not recorded".  Class, icon and label are written only when they changed, through textContent. */
const PILL_GLYPH={ok:'\u2713',warn:'\u26A0',err:'\u26A0'};
function pill(tone,word,node){
  const kind=tone==='ok'||tone==='warn'||tone==='err'||tone==='info'?tone:'';
  const target=node||document.createElement('span');
  const cls=kind?'pill '+kind:'pill';
  if(target.className!==cls)target.className=cls;
  let icon=target.children[0],label=target.children[1];
  if(!icon||!label||icon.className!=='pill-icon'){icon=document.createElement('span');icon.className='pill-icon';icon.setAttribute('aria-hidden','true');label=document.createElement('span');target.replaceChildren(icon,label);}
  if(icon.dataset.kind!==kind){icon.dataset.kind=kind;icon.textContent=PILL_GLYPH[kind]||'';}
  const words=typeof word==='string'&&word.trim()!==''?word:'Not recorded';
  if(label.textContent!==words)label.textContent=words;
  return target;
}

/* FC-31.6f1 (D-126): the one "Technical details" disclosure.  ForgeShell.techDetails(key, rows) returns a details.tech whose lines are the [label, value] pairs; a null, undefined or empty value reads "Not recorded" and the
   line is never dropped.  The shell keeps one node per key, so a later call with the same key updates that node in place (it stays open across a redraw).  Text goes through textContent, written only when it changed.
   No live region is added.  A boolean is the caller's to word. */
const TECH_NODES=new Map();
function techDetails(key,rows){
  let node=TECH_NODES.get(key);
  if(!node){
    node=document.createElement('details');node.className='tech';
    const head=document.createElement('summary');head.textContent='Technical details';
    node.append(head);TECH_NODES.set(key,node);
  }
  const lines=Array.isArray(rows)?rows:[];
  while(node.children.length>lines.length+1)node.children[node.children.length-1].remove();
  lines.forEach((pair,at)=>{
    const label=pair&&pair[0]!==null&&pair[0]!==undefined?String(pair[0]):'',value=pair?pair[1]:null;
    const words=value===null||value===undefined||String(value).trim()===''?'Not recorded':String(value);
    let line=node.children[at+1];
    if(!line){line=document.createElement('div');line.className='item';const name=document.createElement('span');name.className='item-label';const strong=document.createElement('strong');line.append(name,strong);node.append(line);}
    const name=line.children[0],strong=line.children[1];
    if(name.textContent!==label)name.textContent=label;
    if(strong.textContent!==words)strong.textContent=words;
  });
  return node;
}

/* FC-31.6g1 (D-129): the one display clock.  ForgeShell.when(value,{exact}) writes a stored time in the viewer's own time zone, 12-hour with AM or PM and the zone's abbreviation (issue row 79);
   the clock text is built from local getters, and Intl gives only the zone's name:
     default  "Today 9:12 AM EST", "Yesterday 5:48 PM EST", "Tomorrow 8:00 AM EST", otherwise "2026-11-02 5:48 PM EST": for a table cell or a labelled value;
     exact    always "2026-11-04 9:12 AM EST": for inside a sentence.
   "Today" is decided from the shell's server-corrected now (Date.now()+serverOffset) and compared as local calendar days, never by subtracting 24 hours, so the days around a clock change read right.
   A date-time with no zone is read as UTC (the guide of the agent map says so); a date alone keeps Date.parse's reading.  A missing or unreadable value gives null: the caller keeps its own words.
   Sentences the controller writes with a UTC time carry a field that sentenceTime puts in the zone (FC-31.6g3).  stamp() below is a wire format, not a display, and is not part of this. */
const NO_ZONE=/^\d{4}-\d\d-\d\d[T ]\d\d:\d\d(:\d\d(\.\d+)?)?$/;
function readTime(value){
  if(typeof value!=='string'||value.trim()==='')return null;
  const raw=value.trim();
  const ms=Date.parse(NO_ZONE.test(raw)?raw.replace(' ','T')+'Z':raw);
  return Number.isNaN(ms)?null:ms;
}
function two(number){return (number<10?'0':'')+number;}
function localDay(date){return Date.UTC(date.getFullYear(),date.getMonth(),date.getDate())/86400000;}
const ZONE_NAMES=new Intl.DateTimeFormat('en-US',{timeZoneName:'short'});
function zoneName(at){const part=ZONE_NAMES.formatToParts(at).find(item=>item.type==='timeZoneName');return part?' '+part.value:'';}
function clockText(at){const hour=at.getHours();return (hour%12||12)+':'+two(at.getMinutes())+' '+(hour<12?'AM':'PM')+zoneName(at);}
function when(value,options){
  const ms=readTime(value);
  if(ms===null)return null;
  const at=new Date(ms),day=at.getFullYear()+'-'+two(at.getMonth()+1)+'-'+two(at.getDate()),clock=clockText(at);
  if(options&&options.exact)return day+' '+clock;
  const gap=localDay(at)-localDay(new Date(Date.now()+serverOffset));
  return (gap===0?'Today':gap===-1?'Yesterday':gap===1?'Tomorrow':day)+' '+clock;
}
/* FC-31.6g3 (D-129): ForgeShell.sentenceTime(words,field) shows the UTC time inside a sentence the controller wrote in the viewer's zone.  field is the route's additive sentence_time,
   {at: an instant, text: the exact time text inside words}; the first occurrence of text, matched as a literal (no pattern, no replacement string), becomes when(at,{exact:true}).
   A missing or malformed field, an unreadable at, or a text not found gives words unchanged, which still says UTC and so stays true.  A person's reason that merely looks like a time is untouched. */
function sentenceTime(words,field){
  if(typeof words!=='string'||!field||typeof field!=='object'||typeof field.at!=='string'||typeof field.text!=='string'||field.text==='')return words;
  const found=words.indexOf(field.text),shown=found<0?null:when(field.at,{exact:true});
  return shown===null?words:words.slice(0,found)+shown+words.slice(found+field.text.length);
}
/* end FC-31.6g1 */

window.ForgeShell={
  when:when,       /* FC-31.6g1 (D-129): the one display clock (see above) */
  sentenceTime:sentenceTime,       /* FC-31.6g3 (D-129): the UTC time inside a controller sentence, shown in the viewer's zone (see above) */
  holdFocus:holdFocus,       /* FC-37.6c4: read focus before a rebuild, put it back after (see above) */
  techDetails:techDetails,       /* FC-31.6f1 (D-126): the one Technical details disclosure (see above) */
  pill:pill,       /* FC-31.6e3a (D-124): the one status pill (see above) */
  place:place,       /* FC-37.6b: the one way a live region is redrawn without destroying what the person is using (see above) */
  modal:{open:modalOpen,close:modalClose},       /* FC-37.6a (D-111): the one helper that makes a confirmation sheet modal (see above); each page's sheets call it */
  markUpdated:markUpdated,
  markFailed:markFailed,       /* FC-31.6e2c (D-170): the page's own read failed; the note says so (see above) */
  refreshNow:refreshNow,
  onHealth:callback=>{S.listeners.push(callback);if(S.health){try{callback(S.health);}catch(error){}}},
  onTick:callback=>{S.tickers.push(callback);},
  session:()=>S.session,
  health:()=>S.health,
  onVeil:callback=>{VEIL_LISTENERS.push(callback);},      /* FC-37.6c2 repair 2: called, with nothing, each time the veil is set or lifted */
  onHealthFailure:callback=>{S.failListeners.push(callback);},      /* FC-33.3: called, with nothing, when a read of the health answer fails; onHealth callbacks are called as before, only on a good answer */
  healthFailed:()=>S.healthFailed,                                  /* true from a failed read until the next good one */
  signInFree:()=>S.signInFree,                  /* FC-37.1 (U1): true once the controller has said it has no sign-in at this address (the read-only listener); the sidebar then says "Sign in to see your projects." and does not retry */
  notAllowed:()=>S.notAllowed,                  /* FC-37.6c2: true while the health read is answered 403: the sidebar then says "Not allowed here" and not "Not signed in" */
  signedIn:()=>S.signedIn,                      /* FC-31.0: true or false once the controller has answered, null before; the sidebar (sidebar.js) reads it, and reads with the same saved credential through get() */
  get:apiGet,
  net:{request:request,DEADLINES:DEADLINES,unknownWords:unknownWords},   /* FC-37.1 (U9): the one set of deadlines, and the way every page makes a read or a write within them */
  headers:authHeaders,                          /* (the Authorization header of the saved credential, for the sidebar's sign-out) */
  allowed:allowed,
  codeText:codeText,       /* FC-31.9g2: a sentence whose `marked` commands are drawn as code (see above) */
  codeInto:codeInto,
  drawTaskSentence:drawTaskSentence,   /* R24-TASK-LINKS (ECO-D-247): a timeline sentence with its task id linked for an administrator (see above) */
  drawRefusal:drawRefusal,       /* R24-TASK-LINKS (ECO-D-244): the fix line and the task link under a refusal message (see above) */
  /* Stage 16f (D-029): the same bound, one-door way to send an intent, for the Status page's Fleet requalification controls. Nothing here decides
     anything: the controller re-checks scope, human principal and the precondition digest on every request. */
  act:{readPrecondition:readPrecondition,sendIntent:sendIntent,buildEnvelope:buildEnvelope,randomKey:randomKey,noteServerTime:noteServerTime,unknownWords:unknownWords,isReplay:isReplay,replayWords:REPLAY_WORDS,answered:()=>ANSWERED}
};
renderBar();renderNote();
if(!hidden()){S.noteTimer=later(tickNote,1000);}
cycle();
})();
