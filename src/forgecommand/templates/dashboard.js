'use strict';
const $=id=>document.getElementById(id);
/* FC-31.1 (D-088): the Work page has two views. /work is the start view (FC-31.5, D-108: the "New project" chat screen: a headline, three ideas, the project's own message box docked at the bottom, and Your requests and User attention required as two collapsed lines); /work/pj-<16 hex> is one project (its header, the thread,
   the Queued box and the composer). The project is named by the address path, never by a fragment (the address is only read, never written). A path that is not a project id gets the not-found view. */
const PV=(function(){
  let path='';try{path=String((window.location&&window.location.pathname)||'');}catch(error){path='';}
  const linked=/^\/work\/(pj-[0-9a-f]{16})\/(m-[0-9a-f]{16})\/?$/.exec(path);      /* FC-31.2: a link to one message of a project; the path names both, and the thread opens around that message */
  if(linked)return {mode:'project',id:linked[1],message:linked[2]};
  const found=/^\/work\/([^/]+)\/?$/.exec(path);
  if(found)return /^pj-[0-9a-f]{16}$/.test(found[1])?{mode:'project',id:found[1]}:{mode:'missing',id:'',invalid:true};      /* any other segment: the plain not-found view, no part of it shown, no read made */
  if(path.indexOf('/work/')===0)return {mode:'missing',id:'',invalid:true};
  return {mode:'start',id:''};
})();
const labels={QUEUED:'Waiting to start',READY:'Ready to start',LEASED:'Reserved for a worker',STARTING:'Worker starting',RUNNING:'Being worked on',RESULT_PENDING:'Worker result pending',VERIFYING:'Being checked',VERIFYING_CODE:'Checking code',CODE_VALID:'Code checks passed',DOC_IMPACT_CHECK:'Checking documentation impact',DOCUMENTING:'Preparing documentation',VERIFYING_DOCS:'Checking documentation',READY_FOR_INTEGRATION:'Ready for local integration',AUTOMATED_REVIEW:'Independent review underway',INTEGRATING:'Integrating locally',REVIEW:'Waiting for review',ACCEPTED:'Accepted by controller',HUMAN_APPROVAL_REQUIRED:'Waiting for your decision',PUBLICATION_REVIEW_REQUIRED:'Publication review required',READY_FOR_MANUAL_PUBLICATION:'Ready for manual publication, not published',FAILED:'Failed checks',STALLED:'Blocked: needs a person\'s help',BLOCKED:'Blocked by another item',RECONCILE_PENDING:'Reconnecting to the machine',BLOCKED_REMOTE_CONNECTIVITY:'Blocked by remote connectivity',POLICY_BLOCKED:'Blocked by policy',REWORK:'Needs a fix',REMOTE_DIVERGENCE:'Remote state differs',CANCELED:'Canceled',CANCEL_REQUESTED:'Cancellation requested',RESULT_REJECTED:'Result rejected',MALFORMED_RESULT:'Result was malformed',NODE_VERIFIED_NO_CHANGE:'No change recorded',NODE_RELEASED:'Released after dependencies',REPAIR_EXHAUSTED:'Repair attempts exhausted',RECORDED:'Publication recorded locally',VERIFIED:'Publication evidence verified',DIVERGED:'Publication target diverged',SIMULATED:'Local simulation',SUCCESS:'Worker reported success, not accepted',HEALTHY:'Healthy',AVAILABLE:'Available',UNAVAILABLE:'Unavailable',STALE:'Stale',UNKNOWN:'Unknown'};
const rawState=value=>typeof value==='string'&&/^[A-Z0-9_]{1,64}$/.test(value)?`${value} (state not recognized by this page)`:'Unknown';
const stateLabel=value=>labels[value]||rawState(value);
const text=value=>value===null||value===undefined||value===''?'Unknown':String(value);
function clear(target){target.replaceChildren();}
/* F-098: an explanation sits behind an information button (the shared theme script draws it); without that script the explanation is simply shown. */
function infoToggle(label,words){return window.ForgeInfo?window.ForgeInfo.toggle(label,words):{button:null,text:el('p','quiet',words),id:''};}
function infoAfter(node,label,words){return window.ForgeInfo?window.ForgeInfo.attach(node,label,words):[node,el('p','quiet',words)];}
function empty(target,message){clear(target);target.append(el('p','empty',message));}
function savedToken(){try{const value=window.sessionStorage.getItem('forgecommand.token');if(value)return value;}catch(error){}try{return window.localStorage.getItem('forgecommand.token')||'';}catch(error){return '';}}   /* this tab first; a remembered sign-in (Stage 17a.4) lives in this browser */
function askForToken(reason){try{window.localStorage.removeItem(DRAFT_KEY);}catch(error){}      /* ECO-D-617: a refused or ended session takes the unsent words with it (a not-yet-set DRAFT_KEY is caught) */
  const panel=$('token-panel');panel.hidden=false;$('token-help').textContent=reason;$('token-input').focus();return reason;}
function setUnavailable(message,own){const panel=$('unavailable');panel.hidden=!message;panel.dataset.from='';if(message){panel.querySelector('h2').textContent=own?own.title:'Work page unavailable';panel.querySelector('p').textContent=own?own.words:message;$('state').textContent=message;}}      /* own: this address has no request list; the card already says so, so the panel names what to do instead and does not say it twice */
/* from 'requests': the request list raised the panel, so reading that list takes it away (requestsBack). Without it only a full load() does. */
function showProblem(problem,from){
  const kind=problem&&problem.kind||'failed';
  const reasons={denied:'The controller refused this access token (it may be expired, revoked, or missing the read scope).',unreachable:'The controller did not answer. It may be stopped or the network may be down.',failed:'The controller answered but the page could not use its data.'};
  if(kind==='absent')setUnavailable(problem.detail,{title:'Open the signed-in address of the pages',words:'Selecting Refresh here will not bring the requests back.'});
  else setUnavailable((problem&&problem.detail||reasons[kind]||reasons.failed)+' Select Refresh to try again.');      /* a 404: this address has no request list, which Refresh does not change */
  $('unavailable').dataset.reason=kind;$('unavailable').dataset.from=from||'';
}
function pageLoadedWords(){return PV.mode==='project'?projectLoadedWords():PV.mode==='missing'?'This project was not found.':'Work page loaded.';}
function requestsBack(){
  if($('unavailable').dataset.from!=='requests')return;
  setUnavailable('');$('state').textContent=PV.mode==='project'&&(!P.project||P.gone)?'':pageLoadedWords();      /* a project that is not read yet is not called loaded */
}
async function load(){
  if(PV.invalid)return;      /* an address that is not a project id asks the controller for nothing */
  const status=$('state');const stillChecking=setTimeout(()=>{status.textContent='Still loading your work…';},700);
  if(window.ForgeShell&&typeof window.ForgeShell.refreshNow==='function')window.ForgeShell.refreshNow();
  try{status.textContent='Loading your work…';await refreshAct();await projectSync(true);
    if(ACT.requestsReady){setUnavailable('');status.textContent=pageLoadedWords();}
    else showProblem(ACT.problem,'requests');}
  catch(error){showProblem({kind:'unreachable',detail:''});}
  finally{clearTimeout(stillChecking);arriveAtHash();}
}
/* F-108: the Status page links to #needs-heading ("User attention required"; the page never reads the address itself, :target names the section the address points at).
   The browser scrolls before the page above it has filled in, so once the page has loaded
   (once, and again whenever the address changes) the section is opened (FC-31.5: it is one of the two collapsed lines now), scrolled to and focused. */
function arriveAtHash(again){try{if(arriveAtHash.done&&again!==true)return;const target=document.querySelector(':target');if(!target||target.id!=='needs-heading'||typeof target.scrollIntoView!=='function')return;arriveAtHash.done=true;try{if(typeof openNeedsCard==='function')openNeedsCard();}catch(error){}target.setAttribute('tabindex','-1');target.scrollIntoView({block:'start'});const toggle=typeof target.closest==='function'?target.closest('button'):null;(toggle||target).focus({preventScroll:true});}catch(error){}}
if(typeof window.addEventListener==='function')window.addEventListener('hashchange',()=>arriveAtHash(true));
$('token-form').addEventListener('submit',event=>{event.preventDefault();const input=$('token-input');const entered=input.value.trim();input.value='';if(!entered)return;try{window.sessionStorage.setItem('forgecommand.token',entered);}catch(error){}load();});
$('refresh').addEventListener('click',load);load();
/* ---- Stage 16b (D-023): asking, requesting and following a request --------------------------------------------------
   The token stays in this tab (sessionStorage) and travels only in the Authorization header. A request is shown as a card
   that follows it from question to result. Every action fetches the state it depends on, shows it in words, asks for
   confirmation, and sends one intent with an idempotency key. The controller re-checks everything; nothing here decides. */
const ACT={cleared:null,expanded:{},fullText:{},direction:null,session:null,problem:null,items:[],sheet:null,requests:[],cards:{},lastState:{},drafts:{},repositories:[],repositoriesLoaded:false,pollTimer:null,tickTimer:null,polling:false,failures:0,pollCount:0,signature:'',requestsReady:false,showCleared:false,consentTarget:null};
const RISK_WORDS={LOW:'low',MEDIUM:'medium',HIGH:'high',CRITICAL:'critical'};
const FINISHED=new Set(['ANSWERED','APPROVED','PUBLISHED','CANCELLED','FAILED','EXPIRED']);
const DONE_WORDS={
  'project.add':'The project was added. It is private to you until you share it, and the controller uses it from the next dispatch cycle.',
  'task.finalize_candidate':'Finalized. The changed files are recorded as one commit. Verifying: the controller is now checking the result, and it will then show in review. This is not approval: review still decides.',
  'task.approve':'Approved. Your decision is recorded. ForgeCommand never pushes or publishes; publishing stays a manual step.',
  'task.reject':'Rejected. The task goes back for rework: a new attempt is queued with your direction, or it waits for you when its attempts are spent. The candidate and its evidence are kept.',
  'assessments.stop':'The assessment service was asked to stop the run. The step is unchanged until the controller next reads the run; with the gate on, the change stays held.',
  'repository.pause':'Paused. Nothing new in this repository starts; work that is running finishes, and nothing was canceled. Select Resume when you are ready.',
  'repository.resume':'Resumed. Work in this repository starts again as it would have.',
  'assessments.retry':'The step was queued to run again at the assessment service. Nothing already recorded was deleted.',
  'assessments.waive':'The step is set aside, with your reason on record. The task is no longer held for it.',
  'task.retry':'A new attempt is queued for the task. Nothing already produced was deleted.',
  'task.cancel':'Cancel requested. The worktree and any result already produced are kept.',
  'task.retry_with_directions':'Your directions are recorded and the work is being retried.',
  'runtime.declare_ended':'The run is recorded as ended and its capacity is released. The task has moved on.',
  'runtime.acknowledge_failure':'Acknowledged. The failed worker and its preserved result were not changed.',
  'work.discard':'Plan discarded. Nothing was started.',
  'request.cancel':'Canceled. Nothing was created, changed or started.',
  'request.direction':'Your direction is recorded. Every step that starts from now on is given it.',
  'work_project.pause':'Paused. Nothing new in this project starts; steps that are running finish, and nothing was canceled. Select Resume when you are ready.',
  'work_project.resume':'Resumed. The steps of this project start again as they would have. A step you held yourself stays held until you release it.',
  'work_project.end':'Ended. Unfinished work was canceled, queued messages were withdrawn, and everything already produced is kept. Select Continue to work in this project again.',
  'work_project.continue':'Continued. The project is active again. Work that was canceled does not restart by itself; send a message to ask again.',
  'work_project.unarchive':'Unarchived. The project is back in the state it had, and you can work in it again.',
  'decision.answer':'Answered. The controller applied your answer; the conversation shows what happened.',
  'work_project.directory_request':'Asked. Nothing is shared until the project\'s owner allows it. Steps that start after that can read it, read-only.',
  'work_project.directory_revoke':'Stopped. Steps already running keep reading it until they finish; the next step will not have it.',
  'work_project.directory_copy_write_off':'Written off. Nothing was removed from the machine; the reason is in the audit record.',
  'project.instruction.withdraw':'Withdrawn. That message will not run, and nothing was started for it. You can send it again as a new message.',
  'request.switch_kind':'Switched. The request is being handled the way you chose.',
  'request.clear':'Cleared. It is hidden from Your requests, and nothing was deleted. Select Show cleared to bring it back.',
  'request.clear_finished':'Cleared. The finished requests are hidden from Your requests, and nothing was deleted. Select Show cleared to bring them back.',
  'request.restore':'Restored. The request is back in Your requests.',
  'request.allow_cloud':'Cloud access is allowed for this project and the request is being planned again. Nothing starts until you confirm the plan.',
  'request.plan_again':'Asking again. The request is being planned again. Nothing starts until you confirm the plan.',
  'request.revoke_cloud':'Cloud use is stopped for this request. Calls already made stay on record; later planning and review use the local route, or a person.',
  'changeset.approve':'Approved: every repository\'s change was approved together. In SHADOW mode nothing was merged; each repository\'s branch waits for you to take it.',
  'changeset.reject':'Rejected: every step that changed files goes back for another attempt with your directions, and the set is decided again when they have all finished.',
  'cloud.grant':'Done. This project may use cloud planning and review while cloud connections are on.',
  'cloud.revoke':'Done. Cloud access is off for this project. Nothing was canceled: later cloud calls stop, and unfinished requests use the local route or a person. Turning it back on does not revive them; each needs its own new permission. A security assessment already running on its service keeps going: this machine still checks on it and collects its result, and a person can still stop it. No request body or project data is sent: the version check and the status or report read carry the run\'s id and the stored key. Nothing new is sent. Turning cloud connections off for everyone, or the air-gapped lock, stops that too.',
  'skills.change':'Done. The change to the skill is recorded. Nothing is loaded into a step until the skill is enabled, assigned to it and passes its checks.',
  'skills.validate':'The skill was checked. Its verdicts are shown with it.',
  'skills.remove':'The skill was removed from the registry.',
  'skills.assign':'The assignment is recorded. Nothing was loaded or started.',
  'skills.unassign':'The assignment was taken away.',
  'mcp.change':'Done. The change to the tool connection is recorded. Nothing was started or contacted.',
  'mcp.probe':'The probe finished. Its result is shown with the connection.',
  'mcp.remove':'The tool connection was removed from the registry.',
  'mcp.assign':'The assignment is recorded. Nothing was started or reached.',
  'mcp.unassign':'The assignment was taken away.',
  'fleet.requalify':'Requalification started. New work is paused while running work finishes (it is never stopped), then each model is requalified one at a time. Watch each model on the Status page.',
  'fleet.activate_requalified':'Activated. The Fleet has its new qualification, and new work was allowed again as before.',
  'fleet.requalify_cancel':'Done. The previous Fleet stays active, running work was not touched, and new work is allowed again as before.'
};
function el(tag,className,value){const result=document.createElement(tag);if(className)result.className=className;if(value!==undefined&&value!==null)result.textContent=String(value);return result;}
function authHeaders(extra){const headers=Object.assign({},extra||{});const token=savedToken();if(token)headers.Authorization='Bearer '+token;return headers;}
let serverOffset=0;
function noteServerTime(response){const stamp=Date.parse(response.headers.get('Date')||'');if(!Number.isNaN(stamp))serverOffset=stamp-Date.now();}
/* FC-37.1 (U9, S5): when the shared shell script is there (it always is in a browser: every page loads it first), reads, the envelope clock and intents go through it, so each has the shared deadline and an unknown outcome
   keeps its idempotency key.  The copies below are the same calls without it, used only where this script runs alone (a test). */
/* FC-37.6a (D-111): the shell's modal helper makes a confirmation sheet modal (the page behind is inert, Tab stays inside); without it a sheet works as it always did */
function modalOn(box,close){const door=window.ForgeShell&&window.ForgeShell.modal;if(door)door.open(box,close);}
function modalOff(box){const door=window.ForgeShell&&window.ForgeShell.modal;if(door)door.close(box);}
function shellDoor(){const door=window.ForgeShell;return door&&door.act&&door.net&&typeof door.get==='function'?door:null;}
/* R22: a post made without the shell is read through the same reader (theme.js), so a refusal from a proxy in front reads as that; notController says it was one, and then no password or code is asked for again */
function answerOf(path,init,response){const reader=window.ForgeAnswer&&window.ForgeAnswer.read;return reader?reader(path,init,response):response;}
function notController(result){return !!(window.ForgeAnswer&&window.ForgeAnswer.notController(result));}
const REPLAY_WORDS='The controller already had this exact request on record, so it answered from that record and did nothing new. It was done earlier, and this answer says nothing about the state now. The page was refreshed: look at the current state before you decide anything.';      /* the same words as shell.js: an answer that came from the record of an earlier request is never shown as the result of this one */
function answeredNow(){const door=shellDoor();return door&&typeof door.act.answered==='function'?door.act.answered():0;}      /* how many intents have been answered on this page (0 where this script runs alone) */
function unknown(error,fallback){return error&&error.outcomeUnknown&&error.message?error.message:fallback;}      /* a send that ended without an answer: the outcome is unknown, in the shell's words */
async function apiGet(path){const door=shellDoor();if(door)return door.get(path);const response=await fetch(path,{credentials:'omit',cache:'no-store',headers:authHeaders({})});noteServerTime(response);return response.ok?response:answerOf(path,{},response);}      /* (R22-READ-REFUSALS: only a refused read goes to the reader, so a download keeps its blob) */
function randomKey(){const bytes=new Uint8Array(16);window.crypto.getRandomValues(bytes);return 'ui-'+Array.from(bytes,byte=>byte.toString(16).padStart(2,'0')).join('');}
function stamp(seconds){return new Date(seconds*1000).toISOString().replace('.000Z','Z');}
function buildEnvelope(intent,target,params,digest,key){const door=shellDoor();if(door)return door.act.buildEnvelope(intent,target,params,digest,key);const issued=Math.floor((Date.now()+serverOffset)/1000)-2;const envelope={schema_version:'1.0',intent_type:intent,target:target,params:params,idempotency_key:key,issued_at:stamp(issued),expires_at:stamp(issued+300)};if(digest)envelope.precondition_digest=digest;return envelope;}
const LARGE_INTENTS=new Set(['work.submit','request.direction','project.instruction.queue','decision.answer']);
async function sendIntent(envelope){const payload=JSON.stringify(envelope);const limit=LARGE_INTENTS.has(envelope.intent_type)?520000:16000;if(new TextEncoder().encode(payload).length>limit)return {status:413,body:{message:'This is too long to send in one request. Shorten the text (or put the detail in an attached document) and try again.'}};const door=shellDoor();if(door)return door.act.sendIntent(envelope);const init={method:'POST',credentials:'omit',cache:'no-store',headers:authHeaders({'Content-Type':'application/json'}),body:payload};const response=await answerOf('/api/v1/intents',init,await fetch('/api/v1/intents',init));noteServerTime(response);let body={};try{body=await response.json();}catch(error){body={};}if(response.status===200&&body&&body.idempotent_replay===true)body={outcome:'ALREADY_DONE',idempotent_replay:true,message:REPLAY_WORDS};return {status:response.status,body:body};}
async function readPrecondition(intent,target,extra){let query='/api/v1/intents/precondition?type='+encodeURIComponent(intent)+'&target='+encodeURIComponent(target);if(extra&&typeof extra==='object')Object.keys(extra).sort().forEach(key=>{query+='&'+encodeURIComponent(key)+'='+encodeURIComponent(String(extra[key]));});const response=await apiGet(query);if(response.notController)throw new Error((await response.json()).message);if(response.status===401||response.status===403)throw new Error('Your sign-in is not allowed to do that. Ask an administrator to change what it may do.');if(!response.ok){let said='';if(response.status===400||response.status===409){try{const body=await response.json();if(body&&typeof body.message==='string')said=body.message.trim().slice(0,400);}catch(error){}}throw new Error(said||'The controller could not read the current state, so nothing was done.');}return response.json();}
function statusNode(){return $(PV.mode==='project'?'project-status':'action-status');}
function said(message,body){const node=statusNode();node.textContent=message;refusalNote(node,body);}
const STATE_WORDS={NEEDS_ANALYSIS_CHOICE:'waiting for your choice about image and document analysis',NEEDS_CHOICE:'waiting for your choice'};      /* (a state that is not plain once its underscores are gone) */
function stateWords(value){return typeof value==='string'&&Object.prototype.hasOwnProperty.call(STATE_WORDS,value)?STATE_WORDS[value]:words(value);}
function words(value){if(typeof value!=='string'||!value)return 'unknown';const said=value.replaceAll('_',' ').toLowerCase();return said==='cancelled'?'canceled':said==='cancelling'?'canceling':said;}      /* R20: a stored two-L state is worded in American English; the value itself is unchanged */
function allowed(intent){return !!(ACT.session&&ACT.session.actions&&ACT.session.actions.includes(intent));}
/* D-033: what this person may do with one request depends on their level on its project. The server enforces it again; a hidden button is only a courtesy. */
const LEVEL_FOR={'request.direction':'edit','request.allow_cloud':'edit','request.plan_again':'edit','request.revoke_cloud':'edit','request.cancel':'edit','request.switch_kind':'edit','request.clear':'edit','request.restore':'edit','work.discard':'edit','task.cancel':'edit','assessments.stop':'edit','assessments.retry':'edit','assessments.waive':'approve','task.retry':'edit','task.retry_with_directions':'edit','task.reject':'review','work.confirm':'approve','task.approve':'approve','changeset.approve':'approve','changeset.reject':'review'};
function canDo(view,intent){if(!allowed(intent))return false;const access=view&&view.access;if(!access||!access.can)return true;const need=LEVEL_FOR[intent];return !need||access.can[need]!==false;}
function listLines(target,label,lines,listClass){if(!lines.length)return;const block=el('div','item');block.append(el('span','item-label',label));const list=el('ul','plain'+(listClass?' '+listClass:''));lines.forEach(line=>list.append(el('li','',line)));block.append(list);target.append(block);}
function factRows(target,rows){rows.forEach(([label,value,coded])=>{const row=el('div','item');row.append(el('span','item-label',label),coded?markedWords('strong','',value):el('strong','',value));target.append(row);});}
/* R24-CANNOT-START-SHORT: a controller sentence whose `marked` commands the shell draws as code (without the shell the words stay as written), and the guide link under the words of a task no model server can take */
const CONTROLLER_WORD_FACTS=['What this means','What'];
function markedWords(tag,className,value){const door=window.ForgeShell;return door&&typeof door.codeText==='function'?door.codeText(tag,className,value):el(tag,className,value);}
function noServerGuide(path){if(typeof path!=='string'||!/^\/docs#[a-z0-9-]+\/[a-z0-9-]+$/.test(path))return null;const line=el('span');const link=el('a','','Open the guide: When no model server can take a task');link.setAttribute('href',path);line.append(link);return line;}
function button(label,className,handler,aria){const b=el('button',className||'',label);b.type='button';if(aria)b.setAttribute('aria-label',aria);b.addEventListener('click',()=>handler(b));return b;}
function duration(total){const seconds=Math.max(0,Math.floor(total));if(seconds<60)return seconds+' s';const minutes=Math.floor(seconds/60);if(minutes<60)return minutes+' min '+(seconds%60)+' s';const hours=Math.floor(minutes/60);if(hours<48)return hours+' h '+(minutes%60)+' min';return Math.floor(hours/24)+' days';}
function elapsedNode(prefix,seconds){const node=el('span','elapsed');node.dataset.base=String(Number(seconds)||0);node.dataset.at=String(Date.now());node.dataset.prefix=prefix;node.textContent=prefix+duration(Number(seconds)||0);return node;}
function tickElapsed(){document.querySelectorAll&&document.querySelectorAll('.elapsed').forEach(node=>{const base=Number(node.dataset.base),at=Number(node.dataset.at);if(!Number.isNaN(base)&&!Number.isNaN(at))node.textContent=(node.dataset.prefix||'')+duration(base+(Date.now()-at)/1000);});}
function later(callback,delay){const timer=setTimeout(callback,delay);if(timer&&typeof timer.unref==='function')timer.unref();return timer;}
function shellFailed(){if(window.ForgeShell&&typeof window.ForgeShell.markFailed==='function')window.ForgeShell.markFailed();}      /* UI-05: a read that failed is told to the shell, so the header never says "Updated" over it */
function shellUpdated(){if(window.ForgeShell&&typeof window.ForgeShell.markUpdated==='function')window.ForgeShell.markUpdated();}
function pageHidden(){return typeof document!=='undefined'&&document.visibilityState==='hidden';}

/* ---- the session, switches and the Ask or request form ---- */
async function refreshAct(){
  let session=null;
  try{const response=await apiGet('/api/v1/session');
    if(response.notController){said((await response.json()).message);return;}      /* (R22-READ-REFUSALS: what the page knew of the session stays) */
    if(response.ok)session=await response.json();
    else if(response.status===403){const body=await response.json().catch(()=>null);if(body&&body.error==='account_disabled'&&body.message)said(body.message);}}catch(error){session=null;}
  const acting=!!(session&&Array.isArray(session.actions)&&session.actions.length);
  ACT.session=acting?session:null;
  ACT.readOnly=!!(session&&session.account&&!(Array.isArray(session.actions)&&session.actions.includes('work.submit')));      /* (judged from the whole answer: a read-only device may be offered no action at all) */
  noticePerson();
  ACT.account=session&&session.account&&session.account.name?String(session.account.name):'';   /* F-102: named on the items that need this person */
  if(acting){
    HEAD.mode='You can make changes here';drawHead();
    if(allowed('work.submit')&&!ACT.repositoriesLoaded)loadRepositories();
    if(allowed('work.submit')&&!ACT.riskChosen)loadDefaultRisk();
  }else{HEAD.mode='View only';drawHead();}
  renderGroups();updateCloudChoice();renderCloudProjects();drawCloudLines();loadProjectCapabilities();drawStart();
  await refreshRequests(true);
  schedulePoll();
}
/* F-065: the cloud choice on the request form and the per-project cloud control. Hiding them is a courtesy: the controller refuses anyone who may not grant. */
function cloudInfo(){const cloud=ACT.session&&ACT.session.cloud;return cloud&&typeof cloud==='object'?cloud:null;}
function consentTarget(){if(folderPath())return 'folder:'+folderPath();const group=$('work-group').value;if(group){const item=(ACT.groups||[]).find(entry=>String(entry.group_id)===group);return item?`group:${item.group_id}:${item.created_event}:${(item.members||[]).slice().sort().join(',')}`:null;}const repository=$('work-repository').value;return repository?`repository:${repository}`:'new-project';}
/* FC-CLOUD-DEFAULT (amends A-6): cloud is pre-checked where cloud is already allowed (a repository with cloud access, a group of which every repository has it) and for a new project when the administrator's default is cloud; never for a folder. */
function cloudDefault(){
  const cloud=cloudInfo();if(!cloud||cloud.state!=='on')return false;
  if(folderPath())return false;
  const granted=Array.isArray(cloud.granted)?cloud.granted:[];
  if($('work-group').value){const members=(ACT.groups||[]).find(group=>String(group.group_id)===$('work-group').value)?.members||[];return members.length>0&&members.every(repository=>granted.includes(repository));}
  const repository=$('work-repository').value;
  return repository?granted.includes(repository):cloud.new_projects_default==='cloud';
}
function resetCloudConsent(){const on=cloudDefault();$('cloud-choice-cloud').checked=on;$('cloud-choice-local').checked=!on;}
function nothingPicked(){return !folderPath()&&!$('work-group').value&&!$('work-repository').value;}
/* A-1: cloud chosen with nothing picked is sent, but the controller records the request local until a person names the project, so the page never says it is on */
function cloudOffered(){const cloud=cloudInfo();return !!(cloud&&cloud.state==='on'&&cloud.route&&allowed('work.submit'));}
function drawUnnamedNote(){const note=$('cloud-choice-unnamed');if(note)note.hidden=!(cloudOffered()&&nothingPicked());}      /* issue 203: with no project named the controller picks it, the work stays local, and no cloud choice is offered */
function drawLocalWarning(){
  const node=$('cloud-local-warning');if(!node)return;
  const show=cloudChoiceApplies()&&!nothingPicked()&&!$('cloud-choice-cloud').checked&&cloudDefault();      /* only a repository or group has cloud access to speak of */
  node.hidden=!show;if(!show)return;
  $('cloud-local-warning-text').textContent='This request will plan locally, although '+($('work-group').value?'this group':('repository '+$('work-repository').value))+' has cloud access.';
}
$('cloud-use-cloud').addEventListener('click',()=>{if(NEW.locked)return;$('cloud-choice-cloud').checked=true;$('cloud-choice-local').checked=false;drawLocalNote();drawOptionsNow();});
function cloudChoiceApplies(){
  const cloud=cloudInfo();if(!cloud||cloud.state!=='on'||!cloud.route||!allowed('work.submit'))return false;
  if(folderPath())return folderCheckCurrent();      /* FC-37.13c3: a folder is offered cloud only after the person has read a check of exactly this path */
  if($('work-group').value){
    const members=(ACT.groups||[]).find(group=>String(group.group_id)===$('work-group').value)?.members||[];
    const requestable=cloud.requestable||cloud.grantable||[];
    return members.length>0&&members.every(repository=>requestable.includes(repository));
  }
  const repository=$('work-repository').value;
  return repository?(cloud.requestable||cloud.grantable||[]).includes(repository):false;      /* issue 203: no project named, no cloud choice */
}
function updateCloudChoice(){
  drawFolderNote();
  const target=consentTarget();if(ACT.consentTarget!==null&&ACT.consentTarget!==target)resetCloudConsent();ACT.consentTarget=target;
  const box=$('cloud-choice');const applies=cloudChoiceApplies();const was=!box.hidden;box.hidden=!applies;
  if(!applies){$('cloud-choice-local-note').hidden=true;drawOptionsNow();return;}
  const cloud=cloudInfo();
  /* FC-CLOUD-DEFAULT (amends FC-29 A-6): the default is applied when the choice first shows; a change of target applies it again above, and a person's own choice holds while the target stays.
     One of the two is always selected: where cloud is not pre-selected, "keep local" is, which is what the controller records for a request sent without the choice */
  if(!was)resetCloudConsent();
  drawLocalNote();      /* (FC-31.5: the warning sits outside the closed options, so it is read without opening anything) */
  drawOptionsNow();
}
$('work-repository').addEventListener('change',()=>{updateCloudChoice();refreshRepositoryPause();drawCloudLines();});
$('work-risk').addEventListener('change',()=>{ACT.riskChosen=true;drawOptionsNow();});
function drawLocalNote(){const note=$('cloud-choice-local-note');note.hidden=!cloudChoiceApplies()||!!cloudInfo().local_planner||($('cloud-choice-cloud').checked&&!nothingPicked());}      /* the warning is about running without cloud, so it goes when cloud is chosen, unless nothing is picked: the request is then recorded local until a person names the project */
$('cloud-choice-cloud').addEventListener('change',()=>{drawLocalNote();drawOptionsNow();});
$('cloud-choice-local').addEventListener('change',()=>{drawLocalNote();drawOptionsNow();});
/* Stage 17b.3b (D-041): work across a group. The groups offered are those where this person may ask in every repository; choosing one replaces the repository choice. */
function renderGroups(){
  const select=$('work-group');const groups=allowed('work.submit')&&ACT.session&&Array.isArray(ACT.session.groups)?ACT.session.groups:[];
  ACT.groups=groups;
  const keep=select.value;while(select.children.length>1)select.children[select.children.length-1].remove();
  groups.forEach(group=>{const option=el('option','',group.label+' ('+group.members.length+(group.members.length===1?' repository: ':' repositories: ')+group.members.join(', ')+')');option.value=String(group.group_id);select.append(option);});
  select.value=groups.some(group=>group.group_id===keep)?keep:'';$('work-group-wrap').hidden=!groups.length;
  groupChosen();   /* a group that is gone (or a refresh) must not leave the repository choice disabled */
}
function groupChosen(){
  const chosen=$('work-group').value;const repository=$('work-repository');
  repository.disabled=!!chosen||!!folderPath();if(chosen)repository.value='';
  updateCloudChoice();applyLock();
}
$('work-group').addEventListener('change',groupChosen);

/* FC-37.13c3: name your own folder.  The field is shown only when the capability list says this person has folders to offer; a typed path replaces the repository and group choices (they are disabled and not sent), the check is read as text only, and cloud is
   offered for the folder only while the check on screen is of exactly the typed path.  Editing the path throws the check, its digest and any cloud choice away.  The controller judges all of it again when the request arrives. */
const FOLDER_BUSY='Another folder check is running. Wait a moment and select Check this folder again.';
const FOLDER_FAILED='The folder could not be checked. Nothing was read into the request and nothing in the folder was touched.';
const FOLDER_UNREACHED='The controller could not be reached, so the folder was not checked. Nothing in the folder was touched. Try again.';
function folderSection(){try{const data=C.data&&C.data.writable_folders;return data&&typeof data==='object'?data:null;}catch(error){return null;}}
function folderEntries(){const section=folderSection();return ((section&&section.folders)||[]).filter(entry=>entry&&typeof entry.path==='string'&&entry.path&&entry.mine!==false);}   /* an administrator's list names every entry; only those marked mine may be used */
function folderOffered(){const section=folderSection();return !!section&&section.available===true&&folderEntries().length>0&&allowed('work.submit');}
function folderPath(){const node=$('work-folder');return node&&folderOffered()?String(node.value||'').trim():'';}
function folderCheckCurrent(){return !!FOLD.check&&FOLD.for!==''&&FOLD.for===folderPath();}
/* RC-START-WORDS: the folder block shows only for a person who has a folder set aside; where folders come from is in its info text, never permanent text (issue 193) */
function drawFolderField(){
  const offered=folderOffered(),shown=allowed('work.submit')&&offered;
  $('work-folder-wrap').hidden=!shown;$('work-folder-fields').hidden=!offered;
  const list=$('work-folder-list');list.replaceChildren();
  if(offered)folderEntries().forEach(entry=>{const option=el('option');option.value=entry.path;list.append(option);});
  folderChosen();
}
function folderChosen(){      /* a typed path replaces the repository and group choices; clearing it gives them back */
  const typed=!!folderPath();
  $('work-group').disabled=typed||NEW.locked;$('work-repository').disabled=typed||!!$('work-group').value||NEW.locked;
  updateCloudChoice();
}
function drawFolderNote(){
  const node=$('work-folder-note');if(!node)return;
  const typed=folderPath();const parts=[];
  if(typed){
    /* RC-START-WORDS: the sentence that the repository and group choices are not used lives in the folder info text */
    const cloud=cloudInfo();if(!folderCheckCurrent()&&cloud&&cloud.state==='on'&&cloud.route)parts.push('Cloud can be chosen after you check this folder.');
  }
  node.textContent=parts.join(' ');
}
function clearFolderResult(){const node=$('work-folder-result');node.replaceChildren();node.hidden=true;}
function clearFolder(){const node=$('work-folder');if(node)node.value='';FOLD.check=null;FOLD.for='';FOLD.seq++;FOLD.busy=false;clearFolderResult();}
/* what a check says, as plain facts and lists (the same for the form and for a held request's sheet); every value is set as text */
function folderFacts(check){
  const more=(count,what)=>count>0?['and '+count+' more '+what+' not shown']:[];
  const named=(items,count,what)=>(Array.isArray(items)?items:[]).map(item=>text(item&&item.name)+': '+text(item&&item.reason)).concat(more(Number(count)||0,what));
  return {rows:[['Files',String(Number(check.count)||0)],['Size',sizeWords(check.bytes)],['Git',check.git?'Yes':'No']],
    lists:[['Largest files',(Array.isArray(check.largest)?check.largest:[]).map(item=>text(item&&item.name)+' ('+sizeWords(item&&item.size)+')')],
      ['Left out',named(check.left_out,check.left_out_more,'files')],
      ['Names that often hold secrets (a help, not a proof)',named(check.secret_named,check.secret_named_more,'names')],
      ['Links',named(check.links_named,check.links_named_more,'links')]],
    words:typeof check.words==='string'?check.words:''};
}
function drawFolderCheck(check){
  const node=$('work-folder-result');node.replaceChildren();node.hidden=false;
  const shown=folderFacts(check);factRows(node,shown.rows);shown.lists.forEach(([label,lines])=>listLines(node,label,lines));
  if(shown.words)node.append(el('p','quiet',shown.words));
  try{node.scrollIntoView({block:'nearest'});}catch(error){}      /* the Options panel scrolls inside itself: the answer is brought into view */
}
function drawFolderProblem(words_){const node=$('work-folder-result');node.replaceChildren(el('p','warning',words_));node.hidden=false;}
async function readFolderCheck(path){      /* {check} or {problem: the controller's own words} */
  try{
    const result=await readJson('/api/v1/folders/check?path='+encodeURIComponent(path));
    if(result.ok&&result.body&&result.body.check&&typeof result.body.check==='object')return {check:result.body.check};
    return {problem:plainMessage(result,result.status===503?FOLDER_BUSY:FOLDER_FAILED)};
  }catch(error){return {problem:FOLDER_UNREACHED};}
}
async function checkFolderNow(){
  const path=folderPath();if(FOLD.busy||NEW.locked)return;
  if(!path){drawFolderProblem('Type the full path of the folder first. Nothing was checked.');return;}
  const seq=++FOLD.seq;FOLD.busy=true;FOLD.check=null;FOLD.for='';$('work-folder-check').disabled=true;
  const checking=$('work-folder-result');checking.replaceChildren(el('p','quiet','Checking the folder…'));checking.hidden=false;updateCloudChoice();
  const got=await readFolderCheck(path);
  if(seq!==FOLD.seq)return;      /* the path was edited (or the form cleared) while the check ran: that answer is not for what is on screen */
  FOLD.busy=false;$('work-folder-check').disabled=NEW.locked;
  if(got.problem)drawFolderProblem(got.problem);else{FOLD.check=got.check;FOLD.for=path;drawFolderCheck(got.check);}
  updateCloudChoice();
}
$('work-folder').addEventListener('input',()=>{FOLD.check=null;FOLD.for='';FOLD.seq++;FOLD.busy=false;$('work-folder-check').disabled=NEW.locked;clearFolderResult();resetCloudConsent();folderChosen();});
$('work-folder-check').addEventListener('click',checkFolderNow);
function renderCloudProjects(){
  /* One project at a time: a list of the projects with recent work (and any whose cloud access is still on), its state, and one button, so many projects never fill the page. */
  const section=$('cloud-projects'),list=$('cloud-project-list');const cloud=cloudInfo();
  const projects=cloud&&allowed('work.submit')&&Array.isArray(cloud.projects)?cloud.projects:[];
  section.hidden=!projects.length;clear(list);
  if(!projects.length)return;
  const lead=$('cloud-projects-state');
  if(lead)lead.textContent=cloud.state==='on'?'Cloud connections are on.':cloud.state==='locked'?'The air-gapped lock is on, so no project can use cloud connections. A project\'s cloud access is kept, and you can still turn it off.':'Cloud connections are off, so no project can use them now. A project\'s cloud access is kept, and you can still turn it off.';
  const label=el('label','','Project');label.htmlFor='cloud-project-select';
  const select=el('select','');select.id='cloud-project-select';
  projects.forEach(project=>{const option=el('option','',project.repository_id+': '+(project.granted?'on':project.stoppable?'off, requests can still use it':'off')+(project.active===false?' (no recent work)':''));option.value=String(project.repository_id);select.append(option);});
  const state=el('p','cloud-project-state'),actions=el('div','buttons');
  const show=()=>{
    const project=projects.find(item=>String(item.repository_id)===select.value)||projects[0];ACT.cloudProject=String(project.repository_id);select.value=ACT.cloudProject;
    state.textContent=project.repository_id+': Cloud access '+(project.granted?'on':'off')+(!project.granted&&project.stoppable?'. Requests that were allowed cloud can still use it until you turn it off.':'')+(project.active===false?'. It has had no work for a while; it is listed because its cloud access is still on.':'');
    clear(actions);
    if(project.granted||project.stoppable)actions.append(button('Turn cloud access off','secondary',b=>projectCloud(project,false,b),'Turn cloud access off for '+project.repository_id));
    if(!project.granted&&project.can_grant&&cloud.state==='on')actions.append(button('Turn cloud access on','secondary',b=>projectCloud(project,true,b),'Turn cloud access on for '+project.repository_id));
  };
  select.value=projects.some(item=>String(item.repository_id)===ACT.cloudProject)?ACT.cloudProject:String(projects[0].repository_id);
  select.addEventListener('change',show);
  list.append(label,select,state,actions);show();applyLock();
}
/* Issue 207: one project's cloud access where the person works on it, in the project view header and next to the project choice on the start screen.  Both read the same served `states` entry and call
   projectCloud (the same preview, intent and audit row as the list in Options), so no two controls can disagree.  A person the rule does not allow reads who can turn it on. */
function cloudStateOf(repository){
  const cloud=cloudInfo();const states=cloud&&cloud.states&&typeof cloud.states==='object'?cloud.states:null;
  const entry=states&&repository?states[repository]:null;
  return entry&&typeof entry==='object'?{cloud:cloud,granted:entry.granted===true,canGrant:entry.can_grant===true,canStop:entry.can_stop===true}:null;
}
function drawCloudLine(box,repositories,named){
  if(!box)return;clear(box);
  const rows=allowed('work.submit')?repositories.filter(name=>cloudStateOf(name)).slice(0,5):[];
  box.hidden=!rows.length;
  rows.forEach(repository=>{
    const info=cloudStateOf(repository);const project={repository_id:repository};const row=el('div','buttons');
    row.append(el('span','',(named?'Cloud access for '+repository:'Cloud access')+': '+(info.granted?'on':'off')));
    /* Issue 210: Turn off only with can_stop (the server refuses it otherwise); Turn on only when it is off and the person may grant. */
    let why=null;
    if(info.canStop)row.append(button('Turn cloud access off','secondary',b=>projectCloud(project,false,b),'Turn cloud access off for '+repository));
    else if(!info.granted&&info.canGrant)row.append(button('Turn cloud access on','secondary',b=>projectCloud(project,true,b),'Turn cloud access on for '+repository));
    else if(info.granted)why=infoToggle('who can turn cloud access off','A person who can ask for work in this project, or an administrator, can turn cloud access off.');
    else why=infoToggle('who can turn cloud access on',info.cloud.state==='on'?'An administrator, or a person with approve access to this project, can turn cloud access on.':'Cloud connections are not on, so cloud access cannot be turned on now.');
    if(why&&why.button)row.append(why.button);
    box.append(row);if(why)box.append(why.text);
  });
}
function drawCloudLines(){
  const linked=P.project&&Array.isArray(P.project.repositories)?P.project.repositories.map(String):[];
  drawCloudLine($('project-cloud'),linked,linked.length>1);
  drawCloudLine($('start-cloud'),$('work-repository')&&$('work-repository').value?[$('work-repository').value]:[],true);
}
async function projectCloud(project,grant,trigger){
  const intent=grant?'cloud.grant':'cloud.revoke';const params={repositories:[project.repository_id]};
  try{
    const response=await apiGet('/api/v1/admin/preview?type='+intent+'&target=cloud&params='+encodeURIComponent(JSON.stringify(params)));
    const body=await response.json().catch(()=>({}));
    if(!response.ok){said(body.message||'The controller could not describe this change, so nothing was done.');return;}
    const preview=body.preview||{};
    if(preview.blocked){said(preview.blocked);return;}
    openSheet({trigger:trigger,title:preview.title||(grant?'Let this project use cloud connections':'Make this project local-only'),
      intro:grant?'This project may then use cloud planning and review while cloud connections are on. Its code and requests can be sent to the cloud connection you signed in with.':'This project goes back to local models, or a person. Nothing is canceled: later cloud calls by its unfinished requests stop, including other people\'s, and those requests use the local route or a person. Turning cloud access back on does not revive them; each needs its own new permission. A security assessment already running on its service keeps going: this machine still checks on it and collects its result, and a person can still stop it. No request body or project data is sent: the version check and the status or report read carry the run\'s id and the stored key. Nothing new is sent. Turning cloud connections off for everyone, or the air-gapped lock, stops that too.',
      facts:[['Project',project.repository_id]],lists:[['What will change',preview.changes||[]]],intent:intent,target:'cloud',params:params,digest:body.precondition_digest,confirmLabel:preview.confirm_label||'Confirm'});
  }catch(error){said('The controller could not be reached, so nothing was done.');}
}
/* PX-1a: Pause or Resume for the repository chosen above (operators only: the session offers the intent to them alone). The paused flag is read from the repositories feed again each time it is drawn. */
function drawRepositoryPause(){
  const box=$('work-repository-pause');if(!box)return;clear(box);
  const id=$('work-repository').value;
  if(!id||!(allowed('repository.pause')||allowed('repository.resume'))){box.hidden=true;return;}
  const row=(ACT.repositoryRows||[]).find(item=>String(item.repository_id)===id);
  if(!row){box.hidden=true;return;}
  const paused=Number(row.paused)===1;const intent=paused?'repository.resume':'repository.pause';
  if(!allowed(intent)){box.hidden=true;return;}
  box.hidden=false;
  box.append(el('span','quiet',paused?'Repository '+id+' is paused: nothing new in it starts. ':'Repository '+id+' is running. '),
    button(paused?'Resume this repository':'Pause this repository','secondary',b=>openSheet({trigger:b,title:(paused?'Resume repository ':'Pause repository ')+id,
      intro:paused?'Lets new work in this repository start again.':'Stops new work in this repository from starting. Work that is running finishes and nothing is canceled.',
      intent:intent,target:id,confirmLabel:paused?'Resume':'Pause',factsFrom:facts=>[['Repository',text(facts.repository_id)],['Paused now',facts.paused?'yes':'no']]})));
}
async function refreshRepositoryPause(){
  try{const response=await apiGet('/api/v1/repositories?limit=50');if(!response.ok)return;const body=await response.json();ACT.repositoryRows=Array.isArray(body.data)?body.data:[];}catch(error){return;}
  drawRepositoryPause();
}
async function loadRepositories(){
  /* issue 195: every page of the list is read (up to 10 pages of 50), so a project that sorts after the fiftieth is offered too */
  try{
    let rows=[];
    for(let page=0;page<10;page++){
      const response=await apiGet('/api/v1/repositories?limit=50'+(page?'&offset='+(page*50):''));if(!response.ok){if(!page)return;break;}
      const body=await response.json();rows=rows.concat(Array.isArray(body.data)?body.data:[]);
      if(!(body.meta&&body.meta.has_more===true))break;
    }
    const select=$('work-repository');ACT.repositoryRows=rows;
    rows.forEach(row=>{const option=el('option','',row.repository_id);option.value=String(row.repository_id);select.append(option);});ACT.repositoriesLoaded=true;ACT.repositories=rows.map(row=>String(row.repository_id));drawRepositoryPause();}catch(error){ACT.repositoriesLoaded=false;}
}
/* issue 195: a page restored from the browser's back-forward cache, or brought back to the front after a trip to another page, reads the project list again, so a project added meanwhile is offered without a reload */
function listAgain(){if(PV.mode==='start'&&ACT.session&&allowed('work.submit')&&ACT.repositoriesLoaded)reloadRepositories();}
if(typeof window!=='undefined'&&typeof window.addEventListener==='function')window.addEventListener('pageshow',event=>{if(event&&event.persisted)listAgain();});
if(typeof document!=='undefined'&&typeof document.addEventListener==='function')document.addEventListener('visibilitychange',()=>{if(!pageHidden())listAgain();});
/* HO-RUN-12: the risk offered first is the highest the models that can take work now take, but never above Medium (High and Critical work never starts straight away);
   Low when that cannot be read.  A risk the person chose is never changed for them. */
const RISK_RANK={LOW:0,MEDIUM:1,HIGH:2,CRITICAL:3};
function defaultRisk(rows){
  let best=0;
  (Array.isArray(rows)?rows:[]).forEach(row=>{
    const usable=!!row&&(row.availability==='AVAILABLE'||row.availability==='DEGRADED')&&(row.dispatchable===true||Number(row.dispatchable)===1);
    const rank=usable?RISK_RANK[row.max_risk]:undefined;
    if(rank!==undefined&&rank>best)best=rank;
  });
  return best>=1?'MEDIUM':'LOW';
}
async function loadDefaultRisk(){
  try{const response=await apiGet('/api/v1/capabilities?limit=50');if(!response||!response.ok)return;const body=await response.json();ACT.defaultRisk=defaultRisk(body&&body.data);
    if(!ACT.riskChosen){$('work-risk').value=ACT.defaultRisk;drawOptionsNow();}}catch(error){}
}
/* ---- Stage 17c (D-036): attaching documents. A file is uploaded as soon as it is chosen; the controller decides what it is, scans text for secrets and answers. ---- */
const MAX_DOCUMENT_BYTES=10*1024*1024,MAX_REQUEST_DOCUMENT_BYTES=25*1024*1024,MAX_DOCUMENTS=20;
function sizeWords(bytes){const n=Number(bytes)||0;return n<1024?n+' bytes':n<1048576?(n/1024).toFixed(1)+' KB':(n/1048576).toFixed(1)+' MB';}
function scanWords(scan){
  if(!scan)return '';
  if(scan.status==='clean')return 'No secrets were found by the controller\'s checks.';
  if(scan.status==='not_scanned')return scan.summary||'Not scanned: pictures and PDF files cannot be checked for secrets, so check this one yourself.';
  return scan.summary||'This file may contain secrets.';
}
/* FC-37.1 (U9): this upload is the one request in the pages that has NO deadline, on purpose: a large file legitimately takes minutes (the controller itself allows an upload two minutes), and the list says in its own words what happened to each file. A write that is cut off here is reported by those words, never retried by itself. Every other read and write has a deadline (see shell.js). */
/* one door for an upload, used by the start view's list and by the message box (FC-32.3): the raw file is the body, its name the percent-encoded header; the controller decides what the file is */
async function postDocument(file,name){
  const init={method:'POST',credentials:'omit',cache:'no-store',headers:authHeaders({'Content-Type':file.type||'application/octet-stream','X-ForgeCommand-Document-Name':encodeURIComponent(name)}),body:file};
  const response=await answerOf('/api/v1/documents',init,await fetch('/api/v1/documents',init));
  noteServerTime(response);let body={};try{body=await response.json();}catch(error){body={};}
  return {status:response.status,body:body};
}
function makeStager(inputId,listId){
  const stager={items:[],busy:0};
  function total(){return stager.items.filter(item=>item.state!=='refused').reduce((sum,item)=>sum+item.size,0);}
  stager.render=function(){
    const list=$(listId);clear(list);list.className='plain documents';
    stager.items.forEach(item=>{
      const row=el('li','');row.append(el('strong','',item.name+' ('+sizeWords(item.size)+')'));
      if(item.state==='uploading')row.append(el('span','quiet','Uploading and checking…'));
      else if(item.state==='refused')row.append(el('span','warning','Not accepted: '+item.error));
      else{
        row.append(el('span',item.scan&&item.scan.status==='findings'?'doc-findings':'quiet',scanWords(item.scan)));
        if(item.scan&&item.scan.status==='findings'){
          const lab=el('label','radio');lab.htmlFor=listId+'-anyway-'+item.id;
          const box=el('input');box.type='checkbox';box.id=lab.htmlFor;box.checked=!!item.sendAnyway;box.addEventListener('change',()=>{item.sendAnyway=box.checked;});
          lab.append(box,document.createTextNode(' Send anyway (I have checked this file is safe to share)'));row.append(lab);
        }
      }
      const buttons=el('div','buttons');
      buttons.append(button('Remove','secondary',()=>{stager.items=stager.items.filter(other=>other!==item);stager.render();},'Remove '+item.name));row.append(buttons);list.append(row);
    });
  };
  stager.add=async function(files){
    for(const file of files){
      const item={name:String(file.name||'document'),size:Number(file.size)||0,state:'uploading',id:null,scan:null,error:'',sendAnyway:false};
      if(stager.items.filter(other=>other.state!=='refused').length>=MAX_DOCUMENTS){item.state='refused';item.error='A request can have at most '+MAX_DOCUMENTS+' documents.';stager.items.push(item);continue;}
      if(item.size>MAX_DOCUMENT_BYTES){item.state='refused';item.error='This file is larger than 10 MB. Split it into smaller files or attach only the part that matters.';stager.items.push(item);continue;}
      if(total()+item.size>MAX_REQUEST_DOCUMENT_BYTES){item.state='refused';item.error='The documents for one request can be at most 25 MB in total. Leave some out or attach smaller files.';stager.items.push(item);continue;}
      stager.items.push(item);stager.render();stager.busy+=1;
      try{
        const answer=await postDocument(file,item.name);const body=answer.body;
        if(answer.status===200&&body.document_id){item.state='ready';item.id=body.document_id;item.scan=body.scan||null;}
        else{item.state='refused';item.error=body.message||('The controller did not accept this file (status '+answer.status+').');if(answer.status===401&&!notController(answer))askForToken('This controller no longer accepts the saved access token. Enter a new one.');}
      }catch(error){item.state='refused';item.error='The controller could not be reached, so this file was not uploaded.';}
      finally{stager.busy-=1;}
      stager.render();
    }
    stager.render();
  };
  stager.problem=function(){
    if(stager.busy>0||stager.items.some(item=>item.state==='uploading'))return 'Wait for the files to finish uploading first.';
    const waiting=stager.items.find(item=>item.state==='ready'&&item.scan&&item.scan.status==='findings'&&!item.sendAnyway);
    if(waiting)return 'The file '+waiting.name+' may contain secrets. Remove it, or check "Send anyway" for it if you are sure it is safe to share.';
    return null;
  };
  stager.params=function(params){
    const ready=stager.items.filter(item=>item.state==='ready'&&item.id);
    if(ready.length){params.document_ids=ready.map(item=>item.id);const anyway=ready.filter(item=>item.scan&&item.scan.status==='findings'&&item.sendAnyway).map(item=>item.id);if(anyway.length)params.send_anyway=anyway;}
    return params;
  };
  stager.reset=function(){stager.items=[];const input=$(inputId);try{input.value='';}catch(error){}stager.render();};
  $(inputId).addEventListener('change',()=>{const input=$(inputId);const files=Array.from(input.files||[]);try{input.value='';}catch(error){}if(files.length)stager.add(files);});
  return stager;
}

/* ---- the request cards ---- */
function safeReviewPath(value){return typeof value==='string'&&/^\/review\/rq-[0-9a-f]{16}$/.test(value)?value:null;}
function planLines(plan){
  const view=plan.view||{};const rows=[['You asked for',plan.request],[view.group?'Repositories with steps':'Repository',(view.repositories||[]).join(', ')||'unknown'],['Risk',RISK_WORDS[plan.risk]||words(plan.risk)],['Tasks',String(view.task_count||0)],['Expires',stampWords(plan.expires_at,false)]];
  if(view.new_project)rows.splice(2,0,['New project folder',view.new_project.path]);
  if(view.group)rows.splice(1,0,['Group',view.group.group_id]);
  const tasks=(view.tasks||[]).map(task=>(view.group&&task.repository_id?'['+task.repository_id+'] ':'')+task.title+(task.depends_on&&task.depends_on.length?' (after '+task.depends_on.join(', ')+')':' (can start first)')+(task.writes&&task.writes.length?' - may change '+task.writes.join(', '):''));
  const byRepository=view.group?(view.group.members||[]).map(member=>member.repository_id+': '+(member.has_steps?member.task_count+' step(s)':'nothing to change here')):[];
  return {rows:rows,lists:[['Steps by repository',byRepository],['Tasks in the plan',tasks],['Checks it must pass',view.checks||[]],['Capabilities it needs',view.capabilities||[]],['Assessments after verification',view.assessments||[]],['What the controller did while planning',view.notes||[]]],note:[view.dispatch].filter(Boolean)};
}
function approvalLines(summary){
  const out=[];
  const total=summary.files_total||0;
  out.push(['Files changed',String(total)+(summary.lines_available?' (+'+summary.lines_added+' lines, -'+summary.lines_removed+' lines)':'')]);
  const files=(summary.files||[]).map(file=>file.path+(file.added!==null&&file.added!==undefined?' (+'+file.added+' -'+file.removed+')':''));
  const checks=(summary.checks||[]).map(check=>(check.passed?'Passed: ':'FAILED: ')+check.command);
  const review=summary.review;
  out.push(['Reviewer',review?('independent review '+words(review.decision)):'no independent review recorded']);
  return {rows:out,lists:[['Changed files',files],['Checks the controller ran',checks.length?checks:['none recorded']],['Reviewer\'s reasons (the reviewer\'s words)',review&&review.reasons||[]]],
    note:[summary.approving,summary.rejecting].filter(Boolean)};
}
function draftFor(id){if(!ACT.drafts[id])ACT.drafts[id]={repository:'',project:''};return ACT.drafts[id];}
function switchRequest(view,kind,params,trigger){
  const toWork=kind==='WORK';
  openSheet({trigger:trigger,title:toWork?'Plan this as work':'Answer this as a question',
    intro:toWork?'The controller will prepare a plan for you to read. Nothing starts until you confirm that plan.':'The model will answer in words. A question never creates tasks and never touches your files.',
    facts:[['Request',view.text]],intent:'request.switch_kind',target:view.request_id,params:Object.assign({kind:kind},params||{}),confirmLabel:toWork?'Plan as work':'Answer as a question',
    factsFrom:facts=>[['Where it stands now',stateWords(facts.state)]]});
}
function cancelRequest(view,trigger){
  openSheet({trigger:trigger,title:'Cancel this request',intro:'Stops whatever is running for it and throws away its unconfirmed plan. Nothing was started, so nothing is deleted.',
    facts:[['Request',view.text]],intent:'request.cancel',target:view.request_id,params:{},confirmLabel:'Cancel the request',needsReason:true,inputLabel:CANCEL_WHY_LABEL,inputRequired:CANCEL_WHY_REQUIRED_REQUEST,factsFrom:facts=>[['Where it stands now',stateWords(facts.state)]]});
}
async function allowFolderCloud(view,trigger){      /* FC-37.13c3: a folder's card first runs the check, then opens the sheet carrying its digest; a failed check opens nothing */
  const fix=view.cloud_fix||{};
  if(trigger)trigger.disabled=true;
  let got;try{got=await readFolderCheck(String(fix.folder||''));}finally{if(trigger)trigger.disabled=false;}
  if(got.problem){said(got.problem);return;}
  const shown=folderFacts(got.check);
  openSheet({trigger:trigger,title:'Allow cloud access and plan again',
    intro:'This lets cloud planning and review be used for this request only, on the files in this check, while cloud connections are on, and then plans this request again. These files can be sent to the cloud connection you signed in with. It is not a standing choice for the folder: a later request asks again. Nothing starts until you confirm the new plan.',
    facts:[['Request',view.text],['Folder',text(fix.folder)]].concat(shown.rows),lists:shown.lists,notes:shown.words?[shown.words]:[],intent:'request.allow_cloud',target:view.request_id,params:{folder_digest:got.check.digest},confirmLabel:'Allow cloud access and plan again',
    verify:facts=>facts.cloud_state!=='on'?'Cloud connections are not on right now, so cloud access cannot be allowed. Ask an administrator to turn them on.':null,
    factsFrom:facts=>[["Where it stands now",stateWords(facts.state)],['What changes','This request is allowed cloud planning and review, on exactly the files in this check; this request is planned again.']]});
}
function planAgain(view,trigger){
  openSheet({trigger:trigger,title:'Ask again',
    intro:view.state==='EXPIRED'?'The plan was not confirmed in time. This makes a fresh plan for the same request. It changes no cloud choice and starts nothing: you still confirm the plan.':'This plans the same request again, now that a planner may be connected. It changes no cloud choice and starts nothing: you still confirm the plan.',
    facts:[['Request',view.text]],intent:'request.plan_again',target:view.request_id,params:{},confirmLabel:'Ask again',
    factsFrom:facts=>[["Where it stands now",stateWords(facts.state)],['What changes','This request is planned again with the planners connected now.']]});
}
function allowCloud(view,trigger){
  const fix=view.cloud_fix||{};
  if(fix.folder_check)return allowFolderCloud(view,trigger);
  openSheet({trigger:trigger,title:'Allow cloud access and plan again',
    intro:'This lets '+(fix.new_project?'the new project':'the project')+' use cloud planning and review while cloud connections are on, then plans this request again. Its request and code can be sent to the cloud connection you signed in with. Nothing starts until you confirm the new plan.',
    facts:[['Request',view.text],['Project',fix.group?fix.group.group_id:text(fix.project||view.repository_id||'unknown')]],intent:'request.allow_cloud',target:view.request_id,params:{},confirmLabel:'Allow cloud access and plan again',
    verify:facts=>facts.cloud_state!=='on'?'Cloud connections are not on right now, so cloud access cannot be allowed. Ask an administrator to turn them on.':null,
    factsFrom:facts=>[["Where it stands now",stateWords(facts.state)],...(facts.group_members?[['Repositories',facts.group_members.join(', ')]]:[]),['What changes',facts.new_project?'The new project is allowed cloud planning and review when it is created; this request is planned again.':facts.group_members?'Every repository in this group is given a request-scoped cloud choice; this request is planned again.':'This project is given a request-scoped cloud choice; this request is planned again.']]});
}
function revokeCloud(view,trigger){
  openSheet({trigger:trigger,title:'Stop cloud use for this request',
    intro:'Later planning and review for this request use the local route, or wait for a person. Calls already made stay on record, and nothing is deleted. Cloud use is not turned back on by itself: only Allow cloud access and plan again does that.',
    facts:[['Request',view.text]],intent:'request.revoke_cloud',target:view.request_id,params:{},confirmLabel:'Stop cloud use',
    verify:facts=>facts.receipt&&facts.receipt.choice==='ALLOW'?null:'Cloud use is not allowed for this request any more, so there is nothing to stop.',
    factsFrom:facts=>[['Cloud use for this request',facts.receipt&&facts.receipt.choice==='ALLOW'?'Allowed':'Not allowed']]});
}
function deviceName(id){return typeof id==='string'&&id.startsWith('local:')?'the workstation':text(id);}
/* D-033: "Asked by Alex from the phone" once the device belongs to a person; the device alone before that. */
function askedLine(view){const from=view.asked_from||deviceName(view.asked_by);const who=view.asked_by_name?'Asked by '+text(view.asked_by_name)+' from '+from:'Asked from '+from;return who+(view.cleared&&view.cleared_by?' · cleared by '+deviceName(view.cleared_by):'');}
function accessWords(level){return ({read:'see it',edit:'edit it (cancel, clear, retry, change plans)',review:'review it (record findings, ask for changes)',approve:'approve it (confirm plans, approve changed work)'})[level]||'see it';}
function clearRequest(view,trigger){
  openSheet({trigger:trigger,title:'Clear this request',intro:'Hides it from Your requests. Nothing is deleted: the request, its answer and its audit record are kept, and Show cleared brings it back.',
    facts:[['Request',view.text]],intent:'request.clear',target:view.request_id,params:{},confirmLabel:'Clear the request',
    verify:facts=>facts.finished?null:'This request is not finished yet, so it cannot be cleared. Cancel it first, then clear it.',
    factsFrom:facts=>[['Where it stands now',stateWords(facts.state)]]});
}
function clearFinished(trigger){
  openSheet({trigger:trigger,title:'Clear all finished requests',intro:'Hides every finished request (answered, canceled, failed, expired, or done with all its tasks ended) from Your requests. Requests that are not finished yet are not touched. Nothing is deleted, and Show cleared brings them back.',
    facts:[],intent:'request.clear_finished',target:'all',params:{},confirmLabel:'Clear all finished',
    verify:facts=>facts.count>0?null:'There are no finished requests to clear.',
    factsFrom:facts=>[['Finished requests to clear',String(facts.count)]]});
}
function restoreRequest(view,trigger){
  openSheet({trigger:trigger,title:'Restore this request',intro:'Puts it back in Your requests.',
    facts:[['Request',view.text]],intent:'request.restore',target:view.request_id,params:{},confirmLabel:'Restore the request',
    verify:facts=>facts.cleared?null:'This request is not cleared, so there is nothing to restore.'});
}
function choiceBlock(card,view,extra){      /* extra: params every answer from this card also sends (a project page sends its own work_project_id, UX-13) */
  const box=el('div','stack');const draft=draftFor(view.request_id);const also=extra||{};
  box.append(el('p','','Is this a question or a piece of work? ForgeCommand could not decide by itself.'));      /* UX-04: the asked question in plain words; the controller's own reason is behind Technical details */
  const why=el('details','tech');why.append(el('summary','','Technical details'),el('p','quiet',view.reason||'Say how this should be handled.'));
  if(allowed('request.switch_kind')){
    const choices=(view.needs_choice&&view.needs_choice.repositories)||[];
    const repoId='choice-repo-'+view.request_id,projId='choice-project-'+view.request_id;
    const l1=el('label','',choices.length?'Project for this work':'No project is registered yet');l1.htmlFor=repoId;
    const select=el('select');select.id=repoId;const none=el('option','','Choose a project');none.value='';select.append(none);
    choices.forEach(name=>{const option=el('option','',name);option.value=name;select.append(option);});select.value=draft.repository;
    select.addEventListener('change',()=>{draft.repository=select.value;});
    const l2=el('label','','Or create a new project named (lowercase letters, digits and hyphens)');l2.htmlFor=projId;
    const input=el('input');input.id=projId;input.type='text';input.maxLength=63;input.autocomplete='off';input.spellcheck=false;input.value=draft.project;
    input.addEventListener('input',()=>{draft.project=input.value.trim();});
    const row=el('div','buttons');
    row.append(button('Plan as work','',b=>{
      const params={};if(draft.repository)params.repository_id=draft.repository;else if(draft.project)params.new_project=draft.project;
      if(!params.repository_id&&!params.new_project){said('Choose a project or name a new one first.');select.focus();return;}
      if(params.new_project&&!/^[a-z0-9][a-z0-9-]{0,62}$/.test(params.new_project)){said('A project name uses lowercase letters, digits and hyphens only, for example my-notes.');input.focus();return;}
      switchRequest(view,'WORK',Object.assign({},also,params),b);}),
      button('Answer as a question','secondary',b=>switchRequest(view,'QUESTION',Object.assign({},also),b)));
    box.append(l1,select,l2,input,row);
  }
  box.append(why);
  return box;
}

/* ---- stopped work (Stage 16g, D-031): what happened, why, what was tried, what will help, and collapsed details ---- */
function detailLines(details){
  const lines=[];if(!details)return lines;
  if(details.cause_label)lines.push('Why it stopped: '+details.cause_label);
  if(details.failing)lines.push('The check that cannot run: '+details.failing);
  if(details.worker_said)lines.push('The worker\'s own words (not verified): '+details.worker_said);
  if(details.attempts)lines.push('Attempts used: '+details.attempts);
  if(details.partial_work)lines.push('Partial work: '+details.partial_work);
  if(details.note)lines.push('The controller\'s note: '+details.note);
  return lines;
}
/* R24-TASK-LINKS (ECO-D-247): one timeline line; the task id in its sentence is a link to the Status task details for an administrator, plain text for everyone else (shell.js decides) */
function timelineItem(entry){const item=el('li','');const door=window.ForgeShell;const said=text(entry.at)+'  '+text(entry.text);if(door&&typeof door.drawTaskSentence==='function')door.drawTaskSentence(item,said,entry.task);else item.textContent=said;return item;}
function detailsBlock(details,idBase){
  const wrap=el('div','stack');const body=el('div','collection details-body');body.id='details-'+idBase;body.hidden=true;
  const lines=detailLines(details);const list=el('ul','plain');lines.forEach(line=>list.append(el('li','',line)));body.append(list);
  const events=(details&&details.timeline)||[];
  if(events.length){const label=el('span','item-label','What the controller recorded, oldest first');const history=el('ul','plain');events.forEach(entry=>history.append(timelineItem(entry)));body.append(label,history);}
  const toggle=button('Show details','secondary fold-toggle',b=>{body.hidden=!body.hidden;b.textContent=body.hidden?'Show details':'Hide details';b.setAttribute('aria-expanded',body.hidden?'false':'true');},'Show details of the stopped task');
  toggle.setAttribute('aria-expanded','false');toggle.setAttribute('aria-controls',body.id);
  wrap.append(toggle,body);return wrap;
}
/* a person sees a step by its name; the raw id stays in element ids and request targets */
function taskName(task){const said=task&&typeof task.title==='string'?task.title.trim():'';return said||'this step';}
/* RC-RETRY-197: each attempt side by side, and the same-cause warning; server text goes in through textContent only */
const REPEATED_CAUSE_WORDS='The last two attempts stopped for the same reason, so another retry is likely to fail the same way. Plan again is the better choice.';
function attemptRowsBlock(target,rows){
  if(!rows||!rows.length)return;
  const block=el('div','item');block.append(el('span','item-label','What each attempt did'));const list=el('ul','plain attempt-rows');
  rows.forEach(row=>{const item=el('li','attempt-row');
    item.append(el('span','','Attempt '+text(row.number)+': '+text(row.cause)+'.'+(row.failing_check?' Check: '+row.failing_check+'.':'')));
    if(row.output_tail){item.append(el('span','quiet',' End of its output:'));item.append(el('pre','attempt-tail',row.output_tail));}
    if(row.worker_said)item.append(el('span','quiet','The worker said: "'+row.worker_said+'"'));
    list.append(item);});
  block.append(list);target.append(block);
}
function retryWithDirections(task,stopped,trigger,label,action){
  label=label||'Retry with directions';
  const more=!!(action&&action.key==='r');const idea=more&&typeof action.suggested_direction==='string'?action.suggested_direction:'';
  openSheet({trigger:trigger,title:label+': '+taskName(task),intro:(more&&action.effect)||stopped.retry.words||'',prefill:idea,
    facts:[['Task',taskName(task)],['What happened',stopped.what]],intent:'task.retry_with_directions',target:String(task.task_id),params:more?{extra_round:true}:{},
    confirmLabel:label,needsDirections:true,factsFrom:facts=>[['State',stateLabel(facts.state)],['Attempt',text(facts.current_attempt)+' of '+text(facts.attempt_limit)]]});
}
function stoppedBlock(task,withActions,view){
  const stopped=task.stopped;const box=el('div','collection stopped');
  box.append(el('strong','warning',stopped.cause_label));
  box.append(el('p','',stopped.what),el('p','quiet',stopped.why));
  listLines(box,'What the controller already tried',stopped.tried||[]);
  listLines(box,'What will help',stopped.help||[]);
  if(stopped.retry&&stopped.retry.blocked_words)box.append(el('p','quiet',stopped.retry.blocked_words));
  attemptRowsBlock(box,stopped.attempt_rows);
  if(stopped.retry&&stopped.retry.repeated_cause===true)box.append(el('p','warning repeated-cause',REPEATED_CAUSE_WORDS));
  box.append(detailsBlock(stopped.details,String(task.task_id)));
  const buttons=el('div','buttons');
  (withActions===false?[]:(stopped.actions||[])).forEach(action=>{
    if(!canDo(view,action.intent))return;
    if(action.intent==='task.retry_with_directions')buttons.append(button(text(action.label||'Retry with directions'),action.key==='r'?'secondary':'',b=>retryWithDirections(task,stopped,b,text(action.label||'Retry with directions'),action),text(action.label||'Retry with directions')+': '+taskName(task)+(action.key==='r'?' (another round on the same plan)':'')));
    else if(action.intent==='task.retry')buttons.append(button('Retry','secondary',b=>openSheet({trigger:b,title:'Retry: '+taskName(task),intro:action.effect,facts:[['Task',taskName(task)]],
      intent:'task.retry',target:String(task.task_id),params:{},confirmLabel:'Retry',needsReason:true,defaultReason:'Retried after review'}),'Retry: '+taskName(task)));
  });
  if(stopped.failed_runtime&&allowed('runtime.acknowledge_failure'))buttons.append(button('Acknowledge the failed worker','secondary',b=>openSheet({trigger:b,
    title:'Acknowledge the failed worker for '+taskName(task),intro:'Marks this failure as seen so it stops counting. The runtime record and its preserved result are not changed.',
    facts:[['Task',taskName(task)]],intent:'runtime.acknowledge_failure',target:String(stopped.failed_runtime.runner_id),params:{},confirmLabel:'Acknowledge',needsReason:true,
    defaultReason:'Failure reviewed; the preserved result was handled'}),'Acknowledge the failed worker for '+taskName(task)));
  if(buttons.children.length)box.append(buttons);
  return box;
}
const BAR_BUTTONS={'controller.resume':'bar-resume','controller.undrain':'bar-undrain','controller.clear_emergency_stop':'bar-clear-stop'};
/* F-072: the safety bar already holds the audited Resume flow; the card's button opens that one, so there is a single way to resume. */
function barActionButton(action){
  if(!action||!action.intent||!BAR_BUTTONS[action.intent]||!allowed(action.intent))return null;
  return button(action.label,'secondary',b=>{const bar=$(BAR_BUTTONS[action.intent]);if(bar&&!bar.hidden&&typeof bar.click==='function')bar.click();else said('Use "'+action.label+'" on the safety bar at the top of the page.');},action.label);
}
function livenessBlock(row,task,view){
  const live=task.liveness;if(!live)return;
  row.append(el('span','',live.words));
  if(live.stale&&live.advice){
    row.append(el('span','warning',live.advice));
    const buttons=el('div','buttons');
    if(view.can_direct&&canDo(view,'request.direction'))buttons.append(button('Add direction','',b=>openDirection(view,b),'Add a direction to this request: '+view.text.slice(0,60)));
    if(buttons.children.length)row.append(buttons);
  }
}
/* ---- Stage 18a (D-037): what a running step is doing. The controller keeps a short, redacted summary of every agent's activity (what it said, the commands it ran, the files it changed,
   each check's result); this panel reads it with the page's own token and shows it in words. It is the agent's own account, so it is labeled as not verified. ---- */
const FEEDS={};
const FEED_SHOWN=30,FEED_KEPT=200,FEED_POLL_MS=2000;
function feedLine(item){
  const b=item.body||{};const code=value=>value===null||value===undefined?'unknown':String(value);
  if(item.type==='message')return ['The agent said',text(b.text)];
  if(item.type==='command_started')return ['Started a command',text(b.command)];
  if(item.type==='command_finished')return ['A command finished','exit code '+code(b.exit_code)+(b.output_bytes?' · '+sizeWords(b.output_bytes)+' of output':'')+(b.truncated?' (output cut short)':'')];
  if(item.type==='check_result')return [b.exit_code===0?'A check passed':'A check did not pass (exit code '+code(b.exit_code)+')',text(b.command)];
  if(item.type==='file_changed')return ['Changed a file',text(b.path)];
  if(item.type==='truncated')return ['Older activity is not shown','The limit for one step was reached ('+text(b.reason)+'); the step itself carries on.'];
  return ['Something happened',''];
}
/* Stage 18b: a step that runs in a Kubernetes cluster also shows what the cluster says about its pod: phase, the reason it waits or ended, the latest events and a short log tail. It is the
   cluster's own account, so it is labeled as not verified, and a pod without a user namespace of its own is marked as the lower trust level. */
function clusterBlock(cluster){
  if(!cluster)return null;
  const box=el('li','feed-cluster');
  box.append(el('span','item-label','From the cluster (untrusted)'));
  if(cluster.lower_trust)box.append(el('span','warning','Lower trust: no user namespace. The agent runs without the worker\'s sandbox; only the cluster\'s network policy restricts its network.'));
  const pod=cluster.pod;
  box.append(el('span','feed-detail',pod?'Pod '+text(pod.name)+' is '+text(pod.phase)+(pod.reason?' ('+text(pod.reason)+(pod.message?': '+text(pod.message):'')+')':'')+(pod.exit_code!==null&&pod.exit_code!==undefined?' · exit code '+text(pod.exit_code):''):'The cluster has not shown a pod for this step yet.'));
  (cluster.events||[]).slice(0,5).forEach(event=>box.append(el('span','quiet',text(event.reason)+(event.message?': '+text(event.message):''))));
  if(cluster.log_tail){const log=el('pre','feed-log',text(cluster.log_tail));log.setAttribute('aria-label','The end of the pod\'s log, as the cluster reports it (not verified)');box.append(log);}
  return box;
}
function drawFeed(feed){
  if(!feed.list)return;
  const list=feed.list,shown=feed.events.slice(-FEED_SHOWN);
  const cache=feed.rows||(feed.rows=new Map()),lines=feed.lines||(feed.lines=new Map());      /* FC-37.6b2: a row is made once for its seq, a block once for what it shows */
  const lineOf=(text,className)=>{const k=className+'|'+text;const have=lines.get(k)||el('li',className,text);lines.set(k,have);return have;};
  let added=false;const keep=new Set();
  const rows=shown.map(item=>{
    const k=item.seq!==undefined&&item.seq!==null?'s'+item.seq:'j'+JSON.stringify(item);keep.add(k);
    let row=cache.get(k);
    if(!row){const [label,detail]=feedLine(item);row=el('li','feed-event feed-'+text(item.type));row.append(el('span','item-label',label));if(detail)row.append(el('span','feed-detail',detail));cache.set(k,row);added=true;}
    return row;});
  Array.from(cache.keys()).forEach(k=>{if(!keep.has(k))cache.delete(k);});
  if(!rows.length)rows.push(lineOf(feed.note||'Nothing has been reported yet. This fills in as the agent works.','empty'));
  const sig=feed.cluster?JSON.stringify(feed.cluster):'';
  if(feed.cluster){if(!feed.clusterNode||feed.clusterSig!==sig){feed.clusterNode=clusterBlock(feed.cluster);feed.clusterSig=sig;}rows.unshift(feed.clusterNode);}
  else{feed.clusterNode=null;feed.clusterSig='';}
  if(feed.note&&shown.length)rows.push(lineOf(feed.note,'quiet'));
  const first=feed.drawn!==list,canScroll='scrollTop' in list&&typeof list.scrollHeight==='number';
  const atEnd=!canScroll||first||list.scrollHeight-list.scrollTop-(list.clientHeight||0)<=8;      /* (a person who scrolled up to read is left where they are) */
  if(first)feed.settle=true;      /* (the first draw may be into a list not yet in the page, or in a collapsed card: it has no height, so the scroll to the end is repeated until it has) */
  feed.drawn=list;
  needsPut(list,rows);
  if(canScroll&&(first||added||feed.settle)&&(atEnd||feed.settle))list.scrollTop=list.scrollHeight;
  if(feed.settle&&list.isConnected&&list.scrollHeight>0)feed.settle=false;
}
function feedStillRunning(feed){return ACT.requests.some(view=>(view.tasks||[]).some(task=>task.attempt_id===feed.id&&task.running));}
async function pollFeed(feed){
  feed.timer=null;
  if(pageHidden()){feed.active=false;return;}
  if(feed.busy)return;
  feed.busy=true;
  try{
    const response=await apiGet('/api/v1/attempts/'+encodeURIComponent(feed.id)+'/activity?after='+feed.after+'&limit=100');
    if(response.notController)feed.note=(await response.json()).message;      /* (R22-READ-REFUSALS: the live view is not stopped by a proxy's refusal) */
    else if(response.status===404||response.status===403){feed.note='The live view is not available for this step.';feed.stopped=true;}
    else if(!response.ok)throw new Error('activity unavailable');
    else{const body=await response.json();const fresh=Array.isArray(body.events)?body.events:[];
      if(fresh.length){feed.events=feed.events.concat(fresh).slice(-FEED_KEPT);feed.after=Number(body.next_after)||feed.after;}
      feed.cluster=body.cluster||null;
      feed.note=body.truncated?'Older activity is not shown: the limit for one step was reached.':'';feed.failures=0;
      if(fresh.length>=100){feed.busy=false;return pollFeed(feed);}}
  }catch(error){feed.failures=(feed.failures||0)+1;feed.note='The live view could not be refreshed just now; it will try again.';}
  finally{feed.busy=false;}
  drawFeed(feed);
  if(feed.stopped||!feedStillRunning(feed)){feed.active=false;return;}
  feed.timer=later(()=>pollFeed(feed),Math.min(30000,FEED_POLL_MS*Math.pow(2,Math.min(feed.failures||0,4))));
}
function startFeed(attemptId){
  const feed=FEEDS[attemptId]||(FEEDS[attemptId]={id:attemptId,events:[],after:0,list:null,timer:null,busy:false,active:false,failures:0,note:'',stopped:false});
  if(!feed.active&&!feed.stopped){feed.active=true;feed.timer=later(()=>pollFeed(feed),0);}
  return feed;
}
function pruneFeeds(){
  const shown=new Set();
  ACT.requests.forEach(view=>(view.tasks||[]).forEach(task=>{if(task.attempt_id)shown.add(String(task.attempt_id));}));
  Object.keys(FEEDS).forEach(id=>{if(!shown.has(id)){FEEDS[id].stopped=true;FEEDS[id].active=false;delete FEEDS[id];}});
}
function resumeFeeds(){pruneFeeds();Object.values(FEEDS).forEach(feed=>{if(!feed.stopped&&!feed.active&&feedStillRunning(feed)){feed.active=true;feed.timer=later(()=>pollFeed(feed),0);}});}
function activityPanel(task,view){
  const feed=startFeed(String(task.attempt_id));
  const box=el('div','activity-panel');box.setAttribute('role','group');box.setAttribute('aria-label','What is being done: '+taskName(task));
  box.append(...infoAfter(el('h4','','What this step is doing'),'what this step is doing','This is the agent\'s own account, shown as it arrives. It is not checked: only the controller\'s checks decide whether the work is accepted.'));
  let list=feed.list;      /* FC-37.6c3: one list per feed, made the first time and moved into each redrawn card, so its rows are kept */
  if(!list){list=el('ul','plain feed-list');list.setAttribute('role','log');list.setAttribute('aria-live','polite');list.setAttribute('aria-label','Activity: '+taskName(task));feed.list=list;}
  /* (the append below moves the list, and a moved list loses its scroll offset: where the person had it is read first and put back by renderRequests; with no height there is nothing to read, so the end is settled to) */
  if(list.isConnected&&list.scrollHeight>0)feed.keep={end:list.scrollHeight-list.scrollTop-(list.clientHeight||0)<=8,top:list.scrollTop};
  else{feed.keep=null;if(feed.drawn===list)feed.settle=true;}
  box.append(list);drawFeed(feed);
  if(view.can_direct&&canDo(view,'request.direction')){
    const buttons=el('div','buttons');
    buttons.append(button('Add direction','secondary',b=>openDirection(view,b),'Add a direction for the next step of this request: '+view.text.slice(0,60)));
    if(view.can_interrupt)buttons.append(button('Interrupt and redirect','secondary',b=>{openDirection(view,b);const now=$('direction-now');if(now&&!now.disabled)now.checked=true;},'Stop this step now and start it again with a new direction'));
    const more=infoToggle('adding a direction','A direction is read by the next step. To change a step that is running, interrupt it: it stops, its work so far is kept, and it starts again with your direction. Nothing is typed into a step while it works.');
    if(more.button)buttons.append(more.button);
    box.append(buttons,more.text);
  }
  return box;
}
/* ---- FC-20.6 (D-058): skills and tool connections for a project, and what a step was given ---------------------------
   The controller says which projects this person may read that have skills or tool connections of their own, and which of them they may edit. A project they may not read is not named. The buttons
   are a courtesy: every action is the same intent the command line sends, previewed by the controller, confirmed here and judged again from the stored item when it is sent. Nothing here shows an
   address (a host only), a stored key, a program or a package's contents, and every word from the controller is set as text. */
const CAPS={data:null,project:'',open:{},steps:{}};
const CAP_STATUS={registered:'registered, not enabled',validated:'validated',enabled:'enabled',disabled:'disabled'};
async function loadProjectCapabilities(){
  try{
    const response=await apiGet('/api/v1/capabilities/projects');
    if(!response.ok){CAPS.data=null;}
    else{const body=await response.json();CAPS.data=body&&body.readable&&Array.isArray(body.projects)?body:null;}
  }catch(error){CAPS.data=null;}
  renderProjectCapabilities();
}
/* D-052, narrowed by ECO-D-215: a project's item that names no stored key is changed with edit on the project. An administrator account needs a live admin session for it only when its own
   rights (owner, or a grant of edit or more) do not give edit on the project; own_edit is the controller's word for that. The session names an account only for a person's own sign-in, so the
   workstation, and a device before the first account exists, wait for no session. */
function capsSessionMissing(project){
  const session=ACT.session,account=session&&session.account;
  if(!account||account.role!=='admin')return false;
  if(project&&project.own_edit===true)return false;
  const page=session.admin_page;
  return !(page&&page.session&&page.session.active===true);
}
function capsSessionWords(){
  const page=ACT.session&&ACT.session.admin_page;
  if(page&&page.available===false&&page.reason)return String(page.reason);      /* no session can be started from this device: the controller's reason */
  return 'To change a skill, or a tool connection that names no stored key, start an admin session on the Admin page, then select Refresh.';
}
/* ``ACT.readOnly``: a person's device that cannot send changes.  The device is the obstacle whatever the account may do, so the page says that, not a level the account may well hold. */
function capsCannotWords(project){
  if(ACT.readOnly)return 'You can see these but not change them: this device is read-only. To change them, use a full device of your account.';
  return 'You can see these but not change them. Changing them needs the edit level on '+project+', or an administrator.';
}
function capsCanAct(project,item){
  if(!project.editable||!allowed('work.submit'))return false;
  if(!item.has_key)return !capsSessionMissing(project);
  /* D-086: a project's connection that names a stored key is changed by an operator or administrator account with edit on the project. skills_page is the controller's word that this is such an account;
     it is false before the first account exists, when the controller refuses every device here, although the session then says admin. The controller decides. */
  const page=ACT.session&&ACT.session.skills_page;
  return !!(page&&page.available===true);
}
async function capabilityAct(trigger,intent,item,project,params,spec){
  const all=Object.assign({based_on:CAPS.data.version},params||{});
  try{
    const response=await apiGet('/api/v1/admin/preview?type='+encodeURIComponent(intent)+'&target='+encodeURIComponent(item.id)+'&params='+encodeURIComponent(JSON.stringify(all)));
    const body=await response.json().catch(()=>({}));
    if(!response.ok){said(body.message||(body.error&&body.error.message)||'The controller could not describe this change, so nothing was done.');return;}
    const preview=body.preview||{};
    if(preview.blocked){said(preview.blocked);return;}
    openSheet({trigger:trigger,title:preview.title||spec.title,intro:spec.intro||'',facts:[['Project',project.project]],lists:[['What will change',preview.changes||[]],['Take note',preview.warnings||[]]],
      intent:intent,target:item.id,params:all,digest:body.precondition_digest,confirmLabel:preview.confirm_label||'Confirm'});
  }catch(error){said('The controller could not be reached, so nothing was done.');}
}
function capsAssignForm(item,project,skill){
  const box=el('div','stack');const base='cap-assign-'+(skill?'skill-':'tool-')+item.id.replace(/[^a-z0-9-]/g,'');
  const kindLabel=el('label','','Who it is for');kindLabel.htmlFor=base+'-kind';
  const kind=el('select','');kind.id=base+'-kind';
  [['project','This project ('+project.project+')'],['role','A role (for example reviewer)'],['account','An account (an id like ac-0123456789abcdef)'],['agent','A model connection (its id)']].forEach(([value,label])=>{const option=el('option','',label);option.value=value;kind.append(option);});
  const valueLabel=el('label','','Which one (only for a role, an account or a model connection)');valueLabel.htmlFor=base+'-value';
  const value=el('input','');value.id=base+'-value';value.type='text';value.autocomplete='off';
  const effectLabel=el('label','','Allow or deny');effectLabel.htmlFor=base+'-effect';
  const effect=el('select','');effect.id=base+'-effect';
  [['allow','Allow it'],['deny','Deny it (a deny wins over any allow)']].forEach(([choice,label])=>{const option=el('option','',label);option.value=choice;effect.append(option);});
  const go=button('Review the assignment','',b=>{
    const chosen=kind.value;const named=value.value.trim();
    if(chosen!=='project'&&!named){said('Say which '+chosen+' it is for. Nothing was done.');return;}
    capabilityAct(b,skill?'skills.assign':'mcp.assign',item,project,{to:chosen==='project'?'project:'+project.project:chosen+':'+named,effect:effect.value},
      {title:'Assign '+item.name,intro:'An assignment is only a record. A step is given an enabled item when an allow applies to it and no deny does.'});
  },'Review the assignment of '+item.name);
  box.append(kindLabel,kind,valueLabel,value,effectLabel,effect,go);return box;
}
function capsItem(project,item,skill){
  const row=el('div','item');row.append(el('span','item-label',skill?'Skill':'Tool connection'),el('strong','',item.name+' ('+item.id+')'));
  row.append(el('span','',(CAP_STATUS[item.status]||item.status)+(skill?(item.version?' · version '+item.version:''):' · '+item.kind_words+(item.host?' at '+item.host:''))));
  if(skill){
    const check=item.check||{state:'unreadable',words:'not available',verdicts:[]};
    row.append(el('span',check.state==='failed'?'warning':'quiet','Checks: '+check.words));
    (check.verdicts||[]).forEach(verdict=>(verdict.failures||[]).slice(0,1).forEach(message=>row.append(el('span','warning','Problem: '+message))));
  }else{
    const health=item.health||{state:'unreadable',words:'not available'};
    row.append(el('span',health.state==='failed'||health.state==='changed'?'warning':'quiet','Health: '+health.words));
    row.append(el('span','quiet',!item.has_key?'It names no stored key.':ACT.readOnly?'It names a stored key.':'It names a stored key. Changing it here needs an operator or administrator account with the edit level on this project.'));
  }
  const act=capsCanAct(project,item);
  const assigned=item.assignments||[];
  if(!assigned.length)row.append(el('span','quiet','Not assigned to anyone yet, so no step is given it.'));
  assigned.forEach(entry=>{
    const line=el('div','buttons');line.append(el('span','',entry.words));
    if(act)line.append(button('Unassign','secondary',b=>capabilityAct(b,skill?'skills.unassign':'mcp.unassign',item,project,{to:entry.target},{title:'Take the assignment away',intro:entry.words+'.'}),'Take away the assignment of '+item.name+': '+entry.words));
    row.append(line);
  });
  if(act){
    const buttons=el('div','buttons');const on=item.status==='enabled'||item.status==='validated';
    buttons.append(button(on?'Disable':'Enable','secondary',b=>capabilityAct(b,skill?'skills.change':'mcp.change',item,project,{status:on?'disabled':'enabled'},
      {title:(on?'Disable ':'Enable ')+item.name,intro:on?'Disabling records the decision not to use it.':'Enabling records the decision to use it. It reaches a step only when it is assigned to that step'+(skill?' and passes its checks.':'; a tool connection is loaded only when it lists a tool that can be called.')}),(on?'Disable ':'Enable ')+item.name));
    if(skill)buttons.append(button('Check','secondary',b=>capabilityAct(b,'skills.validate',item,project,{},{title:'Check '+item.name,intro:'The check reads the stored package and its declarations, never runs the skill, and changes no setting or status.'}),'Check '+item.name));
    else if(item.kind==='external-http'){
      buttons.append(button('Probe','secondary',b=>capabilityAct(b,'mcp.probe',item,project,{},{title:'Probe '+item.name,intro:'The controller asks the server which tools it lists and never calls a tool. A cloud address needs the cloud policy to allow it.'}),'Probe '+item.name));
      const health=item.health||{};
      if((health.state==='ok'&&!health.declared_count)||health.state==='changed')buttons.append(button('Accept the tools','secondary',b=>capabilityAct(b,'mcp.change',item,project,{accept_tools:true},{title:'Accept the tools of '+item.name,intro:'This declares the names the latest probe found. A declaration grants nothing.'}),'Accept the tools of '+item.name));
    }
    let form=null;
    buttons.append(button('Assign…','secondary',b=>{if(form){form.remove();form=null;return;}form=capsAssignForm(item,project,skill);row.append(form);},'Assign '+item.name));
    buttons.append(button('Remove','secondary',b=>capabilityAct(b,skill?'skills.remove':'mcp.remove',item,project,{},{title:'Remove '+item.name,intro:'Something that is still assigned cannot be removed: take its assignments away first.'}),'Remove '+item.name));
    row.append(buttons);
  }
  return row;
}
function renderProjectCapabilities(){
  const section=$('project-capabilities'),list=$('project-capability-list');
  const projects=CAPS.data?CAPS.data.projects:[];
  section.hidden=!projects.length;clear(list);
  if(!projects.length)return;
  const info=infoToggle('skills and tools for your projects','A skill is a folder of instructions a step may be given to read; a tool connection names a tool server. The ones listed here belong to one project. Registering, enabling and assigning only record a decision. A step is given a skill only when it is enabled, assigned to that step and passes its checks; a tool connection is loaded for a step only when it is assigned to it and lists a tool that can be called. An operator or administrator can add a skill that is a single SKILL.md file on the Skills and Tools page. A skill with more files is added, and the program a tool server runs is set, at the workstation command line.');
  const label=el('label','','Project');label.htmlFor='capability-project-select';
  const select=el('select','');select.id='capability-project-select';
  projects.forEach(project=>{const count=project.skills.length+project.connections.length;const option=el('option','',project.project+': '+count+(count===1?' item':' items')+(project.editable?'':' (view only)'));option.value=String(project.project);select.append(option);});
  const detail=el('div','collection');
  const show=()=>{
    const project=projects.find(item=>String(item.project)===select.value)||projects[0];CAPS.project=String(project.project);select.value=CAPS.project;clear(detail);
    const waits=project.editable&&allowed('work.submit')&&capsSessionMissing(project)&&(project.skills.length>0||project.connections.some(item=>!item.has_key));
    detail.append(el('p','quiet',waits?capsSessionWords():project.editable?'You can change these: you have the edit level on '+project.project+'.':capsCannotWords(project.project)));
    project.skills.forEach(item=>detail.append(capsItem(project,item,true)));
    project.connections.forEach(item=>detail.append(capsItem(project,item,false)));
  };
  select.value=projects.some(item=>String(item.project)===CAPS.project)?CAPS.project:String(projects[0].project);
  select.addEventListener('change',show);
  list.append(label,select);if(info.button)list.append(info.button);list.append(info.text,detail);show();
}
/* the step's "Skills given to this step": read when it is opened, from the frozen record of its latest attempt */
function callsWords(calls,scope){
  if(calls===null||calls===undefined)return 'The record of calls could not be read, so it is not known whether any call was made.';
  const names=Object.keys(calls).sort();
  if(!names.length)return 'No calls yet.';
  return 'Calls '+scope+': '+names.map(name=>text(calls[name])+' '+String(name).replace(/_/g,' ')).join(', ')+'.';
}
function loadedWords(loaded,tools){
  if(loaded===true)return 'Loaded through the controller\'s tool gateway: only '+(tools&&tools.length?tools.join(', '):'the accepted read-only tools')+' can be called, and every call is checked again.';
  return 'Not loaded: it lists no tool that can be called (a tool must be accepted, and marked read-only by an administrator), so nothing started or reached it for a step.';
}
function drawStepSkills(body,data){
  clear(body);
  const status=data&&data.status;
  const directories=(data&&Array.isArray(data.directory_grants)?data.directory_grants:[]).filter(item=>item&&item.path);      /* the read-only directories frozen into the attempt: every grant is read-only, the record holds no write */
  if(status==='none_yet'){body.append(el('p','quiet','No attempt has started for this step yet, so nothing has been given to it.'));return;}
  if(status==='unreadable'){body.append(el('p','warning','What this step was given could not be read.'));return;}
  const head='Attempt '+text(data.attempt_number)+'.';
  if(status==='nothing'){body.append(el('p','quiet',head+' No skills, tool connections or directories were given to this step.'));return;}
  body.append(el('p','quiet',head));
  if(data.unresolved)body.append(el('p','warning',data.unresolved+'. The step went on without any skills.'));
  if((data.skills||[]).length){
    const block=el('div','item');block.append(el('span','item-label','Skills (read-only reference files placed in the step\'s working copy)'));
    const items=el('ul','plain');data.skills.forEach(skill=>{items.append(el('li','',skill.name+' ('+skill.id+'): '+skill.reason));
      if(skill.variant)items.append(el('li','quiet','Adapted variant '+skill.variant+' placed (a person adopted it for this kind of agent tool)'));
      (skill.commands||[]).forEach(command=>items.append(el('li','quiet','Approved script: '+command.asset+' (approval '+command.approval+')')));});block.append(items);
    if(data.commands_notice)block.append(el('span','quiet','Approved scripts: '+data.commands_notice+'.'));body.append(block);
  }
  if((data.connections||[]).length){
    const block=el('div','item');block.append(el('span','item-label','Tool connections'));
    const items=el('ul','plain');data.connections.forEach(connection=>{
      items.append(el('li','',connection.name+' ('+connection.id+'): '+connection.reason+' · '+connection.status));
      items.append(el('li','quiet',loadedWords(connection.loaded,connection.tools)));
      items.append(el('li','quiet',callsWords(connection.calls,'in this attempt')));});block.append(items);
    block.append(el('span','quiet','A tool connection is loaded only when it lists a tool that can be called; the others were recorded as assigned, and none was started or reached for this step.'));body.append(block);
  }
  if(directories.length){
    const block=el('div','item');block.append(el('span','item-label','Directories (read-only, with everything under them)'));
    const items=el('ul','plain');directories.forEach(item=>items.append(el('li','',String(item.path)+': read-only')));block.append(items);body.append(block);
  }
  if(!(data.skills||[]).length&&!(data.connections||[]).length&&!directories.length&&!data.unresolved)body.append(el('p','quiet','No skills, tool connections or directories were given to this step.'));
}
async function fillStepSkills(id,body){
  if(body.dataset.busy==='1')return;body.dataset.busy='1';
  if(CAPS.steps[id])drawStepSkills(body,CAPS.steps[id]);else{clear(body);body.append(el('p','quiet','Reading what this step was given…'));}
  try{
    const response=await apiGet('/api/v1/tasks/'+encodeURIComponent(id)+'/capabilities');
    if(response.notController){clear(body);body.append(el('p','warning',(await response.json()).message));}
    else if(response.status===404){delete CAPS.steps[id];clear(body);body.append(el('p','quiet','This step is not known to you, so nothing can be shown about it.'));}
    else if(!response.ok){clear(body);body.append(el('p','warning','What this step was given could not be read just now. Close this and open it again to retry.'));}
    else{const data=await response.json();CAPS.steps[id]=data;drawStepSkills(body,data);}
  }catch(error){clear(body);body.append(el('p','warning','The controller did not answer, so what this step was given is not shown. Close this and open it again to retry.'));}
  finally{body.dataset.busy='0';}
}
function stepSkills(task){
  const id=String(task.task_id);
  const box=el('details','step-skills');box.append(el('summary','','Skills given to this step'));
  const body=el('div','collection');body.setAttribute('aria-live','polite');box.append(body);
  box.addEventListener('toggle',()=>{CAPS.open[id]=!!box.open;if(box.open)fillStepSkills(id,body);});
  if(CAPS.open[id]){box.open=true;fillStepSkills(id,body);}
  return box;
}
/* FC-27.2: the step's security assessments (state and counts only: never a finding's text, an address or a key) */
function stepAssessments(task,view){
  const box=el('details','step-assessments');box.append(el('summary','','Security assessments after verification'));
  const body=el('div','collection');box.append(body);
  body.append(el('p','quiet','The controller runs each one against the named target once this step is verified. The assessment service scans that target; ForgeCommand does not deploy this change there.'));
  const items=el('ul','plain');(task.assessments||[]).forEach(step=>{
    const counts=step.counts?' · '+Object.keys(step.counts).filter(name=>step.counts[name]).map(name=>name.toLowerCase()+' '+step.counts[name]).join(', '):'';
    const li=el('li','','Step '+(Number(step.position)+1)+': '+text(step.connection)+'/'+text(step.profile)+' on '+text(step.target)+': ');
    /* FC-37.15f: a run being stopped after its task was canceled is styled with a running step (the same family), and says so in words */
    li.append(el('span',step.state==='stopping'?'running-now step-stopping':'',words(step.state)),counts+'. '+text(step.words));
    if(step.stoppable&&canDo(view,'assessments.stop')){
      const number=Number(step.position)+1;
      li.append(' ',button('Stop this run','secondary',b=>openSheet({trigger:b,title:'Stop the security assessment run for step '+number+' of '+taskName(task),
        intro:'Asks the assessment service to stop this run. The step shows as stopped at the controller\'s next check. With the gate on, the change is then held until a person retries the step or sets it aside.',
        intent:'assessments.stop',target:String(task.task_id),params:{position:number},readWith:{position:number},confirmLabel:'Stop the run',needsReason:true,reasonOptional:true,
        inputLabel:'Reason (optional, kept in the audit record)',factsFrom:()=>[['Task',taskName(task)],['Step',String(number)]]}),'Stop the security assessment run for step '+number+' of '+taskName(task)));}
    /* PX-1a: a step that ended without a result can be tried again or set aside (the controller decides; it refuses any other step in words) */
    if(step.state==='error'){
      const number=Number(step.position)+1;const label=' step '+number+' of '+taskName(task);
      if(canDo(view,'assessments.retry'))li.append(' ',button('Try again','secondary',b=>openSheet({trigger:b,title:'Try the security assessment again for'+label,
        intro:'Starts this step again at the assessment service. Only a step that ended without a result can be tried again.',
        intent:'assessments.retry',target:String(task.task_id),params:{position:number},readWith:{position:number},confirmLabel:'Try again',needsReason:true,reasonOptional:true,maxLength:300,
        inputLabel:'Reason (optional, kept in the audit record)',factsFrom:()=>[['Task',taskName(task)],['Step',String(number)]]}),'Try the security assessment again for'+label));
      if(canDo(view,'assessments.waive'))li.append(' ',button('Set aside','secondary',b=>openSheet({trigger:b,title:'Set aside the security assessment for'+label,
        intro:'Records that a person set this step aside, so the task is no longer held for it. The step does not run and no result is recorded for it. Give a reason of 10 to 300 characters; never a key, token or password.',
        intent:'assessments.waive',target:String(task.task_id),params:{position:number},readWith:{position:number},confirmLabel:'Set aside',needsReason:true,maxLength:300,rows:3,
        inputLabel:'Reason (required, 10 to 300 characters, kept in the audit record)',inputRequired:'Please give a reason of 10 to 300 characters. It is kept in the audit record.',
        factsFrom:()=>[['Task',taskName(task)],['Step',String(number)]]}),'Set aside the security assessment for'+label));}
    items.append(li);});
  body.append(items);
  return box;
}
function taskRow(task,view){
  const row=el('div','item'+(task.running?' task-running':''));
  if(task.running)row.setAttribute('aria-current','step');
  const stepNote=task.step&&task.step_count?'Step '+task.step+' of '+task.step_count:'Step';
  row.append(el('span','item-label',stepNote),el('strong','',taskName(task)));
  const line=el('span',task.running?'running-now':'',(task.running?'Running now: ':'')+text(task.state_label));row.append(line);
  if(task.age_seconds!==null&&task.age_seconds!==undefined){const quiet=el('span','quiet');quiet.append(elapsedNode('In this state for ',task.age_seconds));row.append(quiet);}
  if(task.stopped)row.append(stoppedBlock(task,undefined,view));
  else if(task.liveness)livenessBlock(row,task,view);
  else if(task.waiting){row.append(markedWords('span',task.waiting.forever?'warning':'',sentenceWords(task.waiting.words,task.waiting.sentence_time)));
    const guide=noServerGuide(task.waiting.guide);if(guide)row.append(guide);
    if(task.waiting.evidence)row.append(el('span','quiet','The controller\'s recorded reason: '+task.waiting.evidence));
    const resume=barActionButton(task.waiting.action);if(resume){const buttons=el('div','buttons');buttons.append(resume);row.append(buttons);}}
  if(task.running&&task.attempt_id)row.append(activityPanel(task,view));
  row.append(stepSkills(task));
  if(task.assessments&&task.assessments.length)row.append(stepAssessments(task,view));
  if(task.can_cancel&&canDo(view,'task.cancel')){
    row.append(button('Cancel the task','secondary',b=>openSheet({trigger:b,title:'Cancel the task: '+taskName(task),intro:'Cancels the task. Its worktree and any result already produced are kept; nothing is deleted.',
      intent:'task.cancel',target:String(task.task_id),params:{},confirmLabel:'Cancel the task',needsReason:true,inputLabel:CANCEL_WHY_LABEL,inputRequired:CANCEL_WHY_REQUIRED,factsFrom:facts=>[['Task',taskName(task)],['State',stateLabel(facts.state)],['Attempt',text(facts.current_attempt)]]}),'Cancel the task: '+taskName(task)));}
  if(task.declare_ended_runner&&canDo(view,'runtime.declare_ended')){
    row.append(button('Declare the run ended','danger',b=>openSheet({trigger:b,title:'Declare the run ended: '+taskName(task),intro:'Use this only when the program that runs this agent was killed (for example it ran out of memory) and the task still holds its slot. The controller checks again, when you confirm, that the program is gone on this boot. If it is still running, use Cancel instead.',
      intent:'runtime.declare_ended',target:String(task.declare_ended_runner),params:{},confirmLabel:'Declare the run ended',needsReason:true,inputLabel:'Why are you declaring it ended? (kept in the audit record, with your name)',inputRequired:'Please say why you are declaring this run ended. It is kept in the audit record.',
      facts:[['Task',taskName(task)]],willHappen:true,verify:facts=>facts.eligible?null:(facts.refusal||'The controller could not confirm that the run ended. Nothing was changed.')}),'Declare the run ended: '+taskName(task)));}
  return row;
}
const SHOWN_CHARS=600;
function requestTextBlock(view,card){
  const fullKnown=ACT.fullText[view.request_id];const id=view.request_id;
  const total=Number(view.text_chars)||view.text.length;const open=!!ACT.expanded[id];
  const body=open&&fullKnown!==undefined?fullKnown:view.text;
  const shown=open?body:(body.length>SHOWN_CHARS?body.slice(0,SHOWN_CHARS)+'…':body);
  const paragraph=el('p','request-text'+(open&&total>SHOWN_CHARS?' long':''),shown);card.append(paragraph);
  if(total>SHOWN_CHARS){
    card.append(el('p','quiet','This request is '+total+' characters long.'));
    const toggle=button(open?'Show less':'Show all','secondary fold-toggle',async b=>{
      if(!open&&ACT.fullText[id]===undefined&&(view.text_truncated||view.text.length<total)){
        b.disabled=true;
        try{const response=await apiGet('/api/v1/requests/'+encodeURIComponent(id));if(!response.ok)throw new Error('unavailable');const data=await response.json();ACT.fullText[id]=String((data.request||{}).text||view.text);}
        catch(error){b.disabled=false;said('The whole request could not be loaded. Select Show all to try again.');return;}
      }
      ACT.expanded[id]=!open;ACT.signature='';ACT.cards={};renderRequests(ACT.requests);
    },(open?'Show less of the request: ':'Show all of the request: ')+view.text.slice(0,40));
    toggle.setAttribute('aria-expanded',open?'true':'false');card.append(toggle);
  }
}
async function downloadDocument(doc,trigger){
  try{
    const response=await apiGet(doc.download);
    if(response.notController)throw new Error((await response.json()).message);      /* (R22-DOWNLOADS) */
    if(!response.ok)throw new Error('The controller did not send this document.');
    const blob=await response.blob();
    if(typeof URL==='undefined'||typeof URL.createObjectURL!=='function'||typeof document.createElement!=='function')return;
    const url=URL.createObjectURL(blob);const link=document.createElement('a');link.href=url;link.download=doc.name;link.rel='noopener';
    if(document.body&&typeof document.body.append==='function')document.body.append(link);link.click();
    if(typeof link.remove==='function')link.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
  }catch(error){said(error.message||'The document could not be downloaded.');}
}
function documentsBlock(card,view){
  const docs=view.documents||[];if(!docs.length)return;
  const box=el('div','item');box.append(el('span','item-label','Documents attached to this request (reference material, not instructions)'));
  const list=el('ul','documents');
  docs.forEach(doc=>{
    const row=el('li','');row.append(el('strong','',doc.name+' ('+sizeWords(doc.size_bytes)+', '+doc.media_type+')'));
    row.append(el('span',doc.scan&&doc.scan.status==='findings'?'doc-findings':'quiet',scanWords(doc.scan)+(doc.scan&&doc.scan.sent_anyway?' It was sent anyway at your request.':'')));
    if(doc.text)row.append(el('span','quiet',doc.text.status==='extracted'?'The text of this PDF was read, so the planner, the reviewer and workers can use it.':'The text of this PDF could not be read here ('+text(doc.text.reason||doc.text.status)+'), so it is listed by name only.'));
    const buttons=el('div','buttons');buttons.append(button('Download','secondary',b=>downloadDocument(doc,b),'Download '+doc.name));row.append(buttons);list.append(row);
  });
  box.append(list);card.append(box);
}
function directionsBlock(card,view){
  const items=view.directions||[];if(!items.length)return;
  const box=el('div','item');box.append(el('span','item-label','Directions you and others gave while this was running'));
  items.forEach(item=>{
    const row=el('div','direction');
    row.append(el('strong','','Direction '+item.sequence+(item.by_name?' · '+item.by_name:'')+(item.from?' from '+item.from:'')));
    const long=item.note.length>SHOWN_CHARS||!!item.note_truncated;row.append(el('p','',item.note.length>SHOWN_CHARS?item.note.slice(0,SHOWN_CHARS)+'…':item.note));
    if(long){const more=button('Show all','secondary',async b=>{
      const showing=b.textContent==='Show all';
      if(showing&&item.note_truncated&&(ACT.fullText['d'+item.direction_id]===undefined)){
        b.disabled=true;
        try{const response=await apiGet('/api/v1/requests/'+encodeURIComponent(view.request_id));if(!response.ok)throw new Error('unavailable');const data=await response.json();
          ((data.request||{}).directions||[]).forEach(entry=>{ACT.fullText['d'+entry.direction_id]=String(entry.note);});}
        catch(error){b.disabled=false;said('The whole direction could not be loaded. Select Show all to try again.');return;}
        b.disabled=false;
      }
      const whole=ACT.fullText['d'+item.direction_id]!==undefined?ACT.fullText['d'+item.direction_id]:item.note;
      row.children[1].textContent=showing?whole:whole.slice(0,SHOWN_CHARS)+'…';b.textContent=showing?'Show less':'Show all';
    },'Show all of direction '+item.sequence);row.append(more);}
    (item.documents||[]).forEach(doc=>row.append(el('span','quiet','Attached: '+doc.name+' ('+sizeWords(doc.size_bytes)+')')));
    row.append(el('span',item.decided?'':'quiet',(item.decided?'What happened: ':'')+item.decision_words));
    if(item.decided){row.append(el('span','quiet','Decided by '+item.decided_by_words+(item.interrupt_requested?' (you asked to interrupt)':'')+'. Reason: '+item.reason));}
    box.append(row);
  });
  card.append(box);
}
/* ---- Add direction: a note and optional documents for work that is not finished; the controller (or the planner) decides what happens to the running step ---- */
function openDirection(view,trigger){
  closeDirection(false);
  const stager=makeStagerOnce();
  ACT.direction={view:view,trigger:trigger||document.activeElement,mark:focusMark(trigger||document.activeElement),key:randomKey(),digest:null,busy:false};
  $('direction-title').textContent=(Array.isArray(view.questions)&&view.questions.length)?'Answer planner questions':'Add direction';
  $('direction-text').value='';$('direction-count').textContent='0 of 20,000 characters';$('direction-planner').checked=true;
  $('direction-now').disabled=!view.can_interrupt;$('direction-now').checked=false;$('direction-error').hidden=true;stager.reset();
  const facts=$('direction-facts');clear(facts);facts.append(el('p','quiet','Reading the current state from the controller…'));
  $('direction-send').disabled=true;$('direction-sheet').hidden=false;modalOn($('direction-sheet'),restore=>closeDirection(restore));$('direction-title').focus();
  readPrecondition('request.direction',view.request_id).then(reading=>{
    if(!ACT.direction||ACT.direction.view!==view)return;
    ACT.direction.digest=reading.precondition_digest;const f=reading.facts||{};clear(facts);
    factRows(facts,[['Request',view.text.length>200?view.text.slice(0,197)+'…':view.text],['Where it stands now',words(f.state||view.state)],['Directions so far',String(f.directions===null||f.directions===undefined?(view.directions||[]).length:f.directions)]]);
    if(Array.isArray(view.questions)&&view.questions.length)listLines(facts,'Questions from the planner',view.questions);
    $('direction-send').disabled=false;
  }).catch(error=>{clear(facts);directionError(error.message||'The controller could not be reached, so nothing was done.');});
}
let directionStager=null;
function makeStagerOnce(){if(!directionStager)directionStager=makeStager('direction-files','direction-documents');return directionStager;}
function directionError(message,body){const node=$('direction-error');node.textContent=message;node.hidden=false;refusalNote(node,body);}
/* FC-37.6c5: a sheet remembers where it was opened from (the trigger's nearest data-focus-key and its request card).  On close the trigger takes focus if it is still in the page; else the control with the same key
   (looked up now, by equality, never in a selector); else that request's card; else the status line.  Each step is tested by where focus actually is. */
function focusMark(trigger){
  const mark={key:null,request:null};
  for(let n=trigger;n;n=n.parentNode)if(typeof n.getAttribute==='function'&&n.getAttribute('data-focus-key')){mark.key=n.getAttribute('data-focus-key');break;}
  const card=trigger&&typeof trigger.closest==='function'?trigger.closest('.request-card'):null;
  if(card&&card.id)mark.request=String(card.id).replace(/^request-/,'');
  return mark;
}
function focusBack(previous){
  const trigger=previous.trigger,mark=previous.mark||{key:null,request:null};
  const take=node=>{if(!node||typeof node.focus!=='function')return false;node.focus();return document.activeElement===node;};
  if(trigger&&document.body&&document.body.contains(trigger)&&take(trigger))return;
  if(mark.key!==null&&document.body&&typeof document.body.querySelectorAll==='function'&&take(Array.from(document.body.querySelectorAll('[data-focus-key]')).find(n=>n.getAttribute('data-focus-key')===mark.key)))return;
  const card=mark.request?$('request-'+mark.request):null;
  if(card&&!card.hasAttribute('tabindex'))card.tabIndex=-1;
  if(take(card))return;
  statusNode().focus();
}
function closeDirection(restore){
  const previous=ACT.direction;ACT.direction=null;$('direction-sheet').hidden=true;modalOff($('direction-sheet'));
  if(!previous)return;      /* (nothing was open: a send that finishes after its sheet closed has no focus to return) */
  if(restore)focusBack(previous);
  if(restore&&NEEDS.held)drawNeeds();      /* FC-37.6b2: what waited for the window is drawn once, after focus is back (a redraw keeps focus by its key) */
}
async function sendDirection(){
  const state=ACT.direction;if(!state||state.busy)return;
  const note=$('direction-text').value.trim();
  if(!note){directionError('Please write the direction in plain words. The controller will not guess.');$('direction-text').focus();return;}
  const stager=makeStagerOnce();const problem=stager.problem();if(problem){directionError(problem);return;}
  const params=stager.params({direction:note});if($('direction-now').checked&&!$('direction-now').disabled)params.interrupt=true;
  state.busy=true;$('direction-send').disabled=true;$('direction-error').hidden=true;
  const live=()=>ACT.direction===state;      /* (FC-37.6a: the sheet may have been closed, by a bar switch, while this was on its way: the result is then said on the page, and nothing in a newer sheet is touched) */
  const fail=(message,body)=>{if(live()){directionError(message,body);$('direction-send').disabled=false;}else said(message,body);};
  try{
    const result=await sendIntent(buildEnvelope('request.direction',state.view.request_id,params,state.digest,state.key));
    if(result.body&&result.body.idempotent_replay===true){if(live())closeDirection(true);said(result.body.message||REPLAY_WORDS);load();return;}      /* (R1) */
    if(result.status===200&&result.body.outcome==='SUCCEEDED'){const message=(result.body.result||{}).message;if(live())closeDirection(true);said(message||DONE_WORDS['request.direction']);load();return;}
    if(result.status===412){if(live())closeDirection(true);said('This changed while you were looking. The screen was refreshed; look at it again before you add your direction.');load();return;}
    if(result.status===401&&!notController(result)){if(live())closeDirection(false);askForToken('This controller no longer accepts the saved access token. Enter a new one.');return;}
    if(result.status===422&&result.body.error&&result.body.error.message){fail('The controller refused: '+result.body.error.message,result.body);return;}
    fail(result.body.message||('The request was not accepted (status '+result.status+'). Nothing was done.'),result.body);
  }catch(error){fail(unknown(error,'The controller did not answer, so it is not known whether the direction was recorded. Look first: Cancel and check the request, then do it again. From this page, within 15 minutes and until the page is reloaded, the same request is treated as the same request; after a reload, in another tab or later it may run again.'));}
  finally{state.busy=false;}
}
$('direction-send').addEventListener('click',sendDirection);
$('direction-cancel').addEventListener('click',()=>closeDirection(true));
$('direction-text').addEventListener('input',()=>{$('direction-count').textContent=$('direction-text').value.length+' of 20,000 characters';});
$('direction-sheet').addEventListener('keydown',event=>{if(event.key==='Escape'){event.preventDefault();closeDirection(true);}});
/* Stage 17b.3b (D-041): the steps of work across a group, under each repository side by side, and the set's one decision. */
function groupTasks(view){
  const wrap=el('div','group-work');wrap.setAttribute('role','list');const byRepository={};
  (view.tasks||[]).forEach(task=>{(byRepository[task.repository_id]=byRepository[task.repository_id]||[]).push(task);});
  ((view.group&&view.group.members)||[]).forEach(name=>{
    const column=el('section','group-member');column.setAttribute('role','listitem');column.setAttribute('aria-label','Repository '+name);
    column.append(el('h4','',name));const tasks=byRepository[name]||[];
    if(!tasks.length)column.append(el('p','quiet','Nothing to change here.'));
    tasks.forEach(task=>column.append(taskRow(task,view)));wrap.append(column);});
  return wrap;
}
function setBlock(view,card){
  const set=view.set;if(!set)return;
  const box=el('div','collection set-decision');box.append(el('strong','',set.state_label),el('p','',set.words));
  const buttons=el('div','buttons');const verify=facts=>facts.set_digest===set.set_digest&&facts.state===set.state?null:'This set changed while you were looking. The screen was refreshed; look at it again before you decide.';
  if(set.can&&set.can.approve&&allowed('changeset.approve'))buttons.append(button('Approve the whole set','',b=>openSheet({trigger:b,title:'Approve the whole set',
    intro:'Approves every repository\'s change together. In SHADOW mode this records your approval of every step and merges nothing; you take each branch yourself.',
    facts:[['Set',set.set_id],['Group',set.group_id]],intent:'changeset.approve',target:set.set_id,params:{set_digest:set.set_digest},confirmLabel:'Approve the whole set',verify:verify}),'Approve the whole set for: '+view.text.slice(0,60)));
  if(set.can&&set.can.reject&&allowed('changeset.reject'))buttons.append(button('Reject the whole set','secondary',b=>openSheet({trigger:b,title:'Reject the whole set',
    intro:'Sends every step that changed files back for another attempt with your directions. Steps that finished with no change stay.',
    facts:[['Set',set.set_id],['Group',set.group_id]],intent:'changeset.reject',target:set.set_id,params:{set_digest:set.set_digest},confirmLabel:'Reject the whole set',needsDirections:true,verify:verify}),'Reject the whole set for: '+view.text.slice(0,60)));
  if(buttons.children.length)box.append(buttons);card.append(box);
}
function buildCard(view){
  const card=el('article','item request-card');card.id='request-'+view.request_id;const headingId='request-title-'+view.request_id;card.setAttribute('aria-labelledby',headingId);
  const heading=el('h3','',view.text.length>90?view.text.slice(0,87)+'…':view.text);heading.id=headingId;card.append(heading);
  if(view.text.length>90||(Number(view.text_chars)||0)>90)requestTextBlock(view,card);
  const kind=el('p','kind');kind.append(el('strong','',view.kind_label||'Not sorted yet'));
  if(view.sort_reason)kind.append(document.createTextNode(': '+view.sort_reason+(view.kind_source==='model'?' (the model\'s reason)':'')));
  card.append(kind);
  const status=el('p','status');status.append(el('span','item-label','Where it stands: '),el('strong','',view.state_label));
  if(view.age_seconds!==null&&view.age_seconds!==undefined){status.append(document.createTextNode(' · '));status.append(elapsedNode('asked ',view.age_seconds));status.append(document.createTextNode(' ago'));}
  card.append(status);
  if(view.steps_done)card.append(el('p','quiet steps-done',view.steps_done));
  if(view.state_detail)card.append(markedWords('p','quiet',sentenceWords(view.state_detail,view.state_detail_time)));
  const updated=el('p','quiet updated-line');const updatedNode=elapsedNode('Updated ',0);updated.append(updatedNode,document.createTextNode(' ago'));card.append(updated);card.updatedNode=updatedNode;
  if(view.asked_by||view.asked_by_name||view.asked_from)card.append(el('p','quiet',askedLine(view)));
  if(view.access&&view.access.shared)card.append(el('p','shared-marker','Shared with you · you can '+accessWords(view.access.level)));
  if(view.local_only)card.append(el('p','shared-marker local-only-marker','Local only · '+text(view.local_only_words)));
  if(view.state==='SORTING'||view.state==='ANSWERING'||view.state==='PLANNING')card.append(el('p','quiet',view.state==='PLANNING'?'The controller is reading your request and preparing a plan. This can take a minute or two. You can keep using the Work page.':view.state==='ANSWERING'?'The model is answering. A question never creates tasks and never touches your files.':'The controller is deciding whether this is a question or work.'));
  if(view.cloud_note)card.append(el('p','warning',view.cloud_note));
  if(view.state==='NEEDS_CHOICE')card.append(choiceBlock(card,view));
  if(view.answer){const box=el('div','answer');box.append(el('span','item-label','The model\'s answer (the model\'s words, not verified)'),el('p','answer-text',view.answer.text));
    if(view.answer.truncated)box.append(el('p','quiet','The answer was cut at the length the controller keeps.'));card.append(box);}
  documentsBlock(card,view);directionsBlock(card,view);
  (view.agent_answers_undelivered||[]).forEach(item=>card.append(el('p','warning','Not delivered · '+text(item.words))));   /* FC-29 B-3: the person is told when a saved answer never reached the agent */
  (view.agent_questions||[]).forEach(question=>{
    const box=el('div','collection live-question');box.append(el('span','item-label','The agent\'s question (the agent\'s own words, not verified)'),el('p','',question.question));
    if(canDo(view,'request.answer_agent'))box.append(button('Answer the agent','',b=>openSheet({trigger:b,title:'Answer the live agent',intro:'Your reply is advice for this waiting step. It does not change the task scope, checks, permissions or files. Never paste passwords, keys or tokens: the agent and its provider can read your answer.',facts:[['Task',question.task_id],['Question (the agent\'s own words, not verified)',question.question]],intent:'request.answer_agent',target:view.request_id,params:{question_id:question.question_id,task_id:question.task_id},confirmLabel:'Send answer',needsReason:true,reasonParam:'answer',inputLabel:'Answer',inputRequired:'Please provide an answer.',maxLength:8000,rows:6}),'Answer the live agent question for task '+question.task_id));
    card.append(box);
  });
  if(view.replacing)card.append(el('p','warning',view.replacing.words));
  if(view.replan_note)card.append(el('p','quiet',view.replan_note));
  if(view.state==='PLAN_READY'&&view.plan){
    const detail=planLines(view.plan);const body=el('div','plan');body.append(el('h4','','Read the plan, then confirm or discard it'));
    const inner=el('div','collection');factRows(inner,detail.rows);detail.lists.forEach(([label,lines])=>listLines(inner,label,lines));detail.note.forEach(note=>inner.append(el('p','quiet',note)));body.append(inner);card.append(body);
  }
  if(['FAILED','EXPIRED','CANCELLED'].includes(view.state))card.append(el('p','',view.reason||('This request is '+words(view.state)+'.')));
  if(Array.isArray(view.questions)&&view.questions.length)listLines(card,'Questions the planner asked',view.questions,'planner-questions');
  if(view.group&&view.tasks&&view.tasks.length){card.append(el('p','quiet group-line','Work across the group '+view.group.group_id+': each repository\'s steps are shown under it, and the whole set is decided together.'));setBlock(view,card);card.append(groupTasks(view));}
  else if(view.tasks&&view.tasks.length){const list=el('div','collection tasks');list.setAttribute('role','list');view.tasks.forEach(task=>{const row=taskRow(task,view);row.setAttribute('role','listitem');list.append(row);});card.append(list);}
  if(view.result){const done=el('div','result');done.append(el('p','',view.result.headline));listLines(done,'Independent review (the reviewer\'s verdict)',view.result.reviewer||[]);
    (view.result.claims||[]).forEach(claim=>{const of=(view.tasks||[]).find(task=>task&&task.task_id===claim.task_id);done.append(el('p','quiet',claim.label+(of?' ('+taskName(of)+')':'')+': '+claim.text));});card.append(done);}
  listLines(card,'What to do next',view.next_steps||[]);
  const buttons=el('div','buttons');
  const path=view.review&&view.review.available?safeReviewPath(view.review.url):null;
  if(path){const link=el('a','button-link','Review');link.href=path;link.setAttribute('aria-label','Review the result of: '+view.text.slice(0,60));buttons.append(link);}
  if(view.state==='PLAN_READY'&&view.plan){
    const plan=view.plan;   /* confirming needs the approve level; discarding a plan before it starts needs only the edit level (D-033) */
    if(canDo(view,'work.confirm'))buttons.append(button('Confirm the plan','',b=>openSheet({trigger:b,title:'Confirm the plan',intro:'Confirming records this exact plan and lets the controller start its first tasks. '+((plan.view||{}).dispatch||''),
      facts:[['Plan',plan.plan_id],['You asked for',plan.request]],intent:'work.confirm',target:plan.plan_id,params:{plan_digest:plan.plan_digest},confirmLabel:'Confirm the plan',
      verify:facts=>facts.plan_digest===plan.plan_digest&&facts.status==='READY'?null:'This plan changed while you were looking. Reload it before confirming.'})));
    if(canDo(view,'work.discard'))buttons.append(button('Discard the plan','secondary',b=>openSheet({trigger:b,title:'Discard the plan',intro:'Throws the plan away. Nothing was started and nothing in your repositories is touched.',
        facts:[['Plan',plan.plan_id]],intent:'work.discard',target:plan.plan_id,params:{},confirmLabel:'Discard the plan'})));}
  if(view.planner_fix&&canDo(view,'request.plan_again')){buttons.append(button('Ask again','',b=>planAgain(view,b),'Ask again: plan this request again: '+view.text.slice(0,60)));const link=el('a','',' Connect an assistant');link.href=view.planner_fix.admin_link;buttons.append(link);}
  if(view.can_plan_again&&!view.planner_fix&&canDo(view,'request.plan_again'))buttons.append(button('Plan again','',b=>planAgain(view,b),'Plan again: this plan expired: '+view.text.slice(0,60)));
  if(view.cloud_fix&&view.cloud_fix.offer==='allow'&&canDo(view,'request.allow_cloud'))buttons.append(button('Allow cloud access and plan again','',b=>allowCloud(view,b),'Allow cloud access for this project and plan again: '+view.text.slice(0,60)));
  if(view.cloud_revocable&&!view.finished&&canDo(view,'request.revoke_cloud'))buttons.append(button('Stop cloud use','secondary',b=>revokeCloud(view,b),'Stop cloud use for this request: '+view.text.slice(0,60)));
  if(view.can_direct&&canDo(view,'request.direction'))buttons.append(button(view.questions&&view.questions.length?'Answer planner questions':'Add direction','',b=>openDirection(view,b),(view.questions&&view.questions.length?'Answer the planner questions for: ':'Add a direction to this request: ')+view.text.slice(0,60)));
  if(view.can_switch&&view.state!=='NEEDS_CHOICE'&&canDo(view,'request.switch_kind')){
    const toWork=view.switch_to==='WORK';
    buttons.append(button(toWork?'Plan as work instead':'Answer as a question instead','secondary',b=>switchRequest(view,view.switch_to,{},b)));}
  if(view.can_cancel&&canDo(view,'request.cancel'))buttons.append(button('Cancel','secondary',b=>cancelRequest(view,b),'Cancel this request: '+view.text.slice(0,60)));
  if(view.can_clear&&canDo(view,'request.clear'))buttons.append(button('Clear','secondary',b=>clearRequest(view,b),'Clear this request: '+view.text.slice(0,60)));
  if(view.cleared&&canDo(view,'request.restore'))buttons.append(button('Restore','secondary',b=>restoreRequest(view,b),'Restore this request: '+view.text.slice(0,60)));
  if(buttons.children.length)card.append(buttons);
  const seen={};Array.from(card.querySelectorAll('button,a[href],summary,select,input,textarea,[tabindex]')).forEach(n=>{      /* FC-37.6c4: one key for each control that has none, so a redrawn card gives focus back to the same control (looked up by equality, never in a selector: the label holds a person's words) */
    if(n.getAttribute('data-focus-key')||(typeof n.closest==='function'&&n.closest('.feed-list')))return;
    const label=(n.getAttribute('aria-label')||n.textContent||'').trim();seen[label]=(seen[label]||0)+1;n.setAttribute('data-focus-key','card:'+view.request_id+':'+label+':'+seen[label]);});
  return card;
}
function cardSignature(view){const copy=Object.assign({},view);delete copy.age_seconds;delete copy.server_time;copy.tasks=(view.tasks||[]).map(task=>Object.assign({},task,{age_seconds:null,liveness:task.liveness?Object.assign({},task.liveness,{started_seconds:null,last_activity_seconds:null}):null}));return JSON.stringify(copy)+JSON.stringify(ACT.session&&ACT.session.actions||[]);}
function editing(node){const a=typeof document!=='undefined'?document.activeElement:null;return !!(a&&node&&typeof node.contains==='function'&&node.contains(a)&&['INPUT','SELECT','TEXTAREA'].includes(a.tagName));}
/* F-072: every card says how long ago the page last heard from the controller, so a stale page is not mistaken for stuck work. */
function markUpdated(node){const u=node&&node.updatedNode;if(u){u.dataset.base='0';u.dataset.at=String(Date.now());u.textContent='Updated '+duration(0);}}
function renderRequests(list){
  const target=$('requests');
  updateRequestTools(list);
  const shell=window.ForgeShell&&window.ForgeShell.place&&window.ForgeShell.holdFocus?window.ForgeShell:null;
  const back=shell?shell.holdFocus(target):null;      /* FC-37.6c4: focus is read before the first buildCard, which moves a feed list out of its old card */
  const held=document.activeElement&&target.contains(document.activeElement)?document.activeElement.closest('.request-card'):null;const heldId=held?String(held.id).replace(/^request-/,''):'';
  if(!list.length){ACT.cards={};empty(target,ACT.showCleared?'No requests are cleared.':'You have not asked for anything yet. Type a question or describe some work in the message box.');if(back)back([statusNode()],{preventScroll:true});$('requests-meta').textContent='';drawCounts();return;}
  const nodes=[];const keep={};
  list.forEach(view=>{
    const signature=cardSignature(view);const old=ACT.cards[view.request_id];
    if(old&&(old.signature===signature||editing(old.node))){keep[view.request_id]=old;nodes.push(old.node);markUpdated(old.node);return;}
    const node=buildCard(view);keep[view.request_id]={node:node,signature:signature};nodes.push(node);
  });
  ACT.cards=keep;
  const current=Array.from(target.children||[]);
  const mine=heldId&&keep[heldId]?keep[heldId].node:null;if(mine&&!mine.hasAttribute('tabindex'))mine.tabIndex=-1;      /* FC-37.6c4: the card of the control that had focus, a place for it if the control is gone */
  if(current.length!==nodes.length||current.some((node,index)=>node!==nodes[index])){if(shell)shell.place(target,nodes);else target.replaceChildren(...nodes);}
  if(back)back([mine,statusNode()],{preventScroll:true});
  Object.values(FEEDS).forEach(feed=>{const k=feed.keep,l=feed.list;feed.keep=null;if(k&&l&&'scrollTop' in l)l.scrollTop=k.end?l.scrollHeight:k.top;});      /* FC-37.6c3: a redrawn card's list goes back to where the person had it, in the same task as the move */
  $('requests-meta').textContent=list.length+(ACT.showCleared?' cleared, newest first':' shown, newest first');
  drawCounts();
}
function updateRequestTools(list){
  const toggle=$('show-cleared');toggle.textContent=ACT.showCleared?'Hide cleared':'Show cleared';toggle.setAttribute('aria-pressed',ACT.showCleared?'true':'false');
  $('clear-finished').hidden=ACT.showCleared||!allowed('request.clear_finished')||!list.some(view=>view.can_clear);
}
$('show-cleared').addEventListener('click',()=>{ACT.showCleared=!ACT.showCleared;ACT.cleared=null;ACT.cards={};ACT.signature='';ACT.lastState={};refreshRequests(false);});
$('clear-finished').addEventListener('click',()=>clearFinished($('clear-finished')));
function announceChanges(list){
  const changed=[];
  list.forEach(view=>{const before=ACT.lastState[view.request_id];if(before!==undefined&&before!==view.state)changed.push('A request is now: '+view.state_label+'.');ACT.lastState[view.request_id]=view.state;});
  if(changed.length)$('request-announce').textContent=changed.slice(0,3).join(' ');
}
async function refreshRequests(withDecisions){
  let list=null;let missing=false;let problem=null;
  const refused=()=>askForToken(savedToken()?'This controller refused the saved access token (it may be expired or revoked). Enter a new token with the read scope.':'This controller needs an access token with the read scope. It is kept only for this browser tab and sent in a header, never in a cookie.');
  try{const response=await apiGet('/api/v1/requests'+(ACT.showCleared?'?cleared=1':''));
    if(response.notController){problem={kind:'failed',detail:(await response.json()).message};}      /* (R22-READ-REFUSALS) */
    else if(response.status===404){missing=true;}
    else if(response.ok){list=(await response.json()).requests;}
    else if(response.status===401){problem={kind:'denied',detail:refused()};}
    else if(response.status===403){problem={kind:'denied',detail:askForToken('This access token is valid but does not have the read scope. Enter a token that does.')};}
    else problem={kind:response.status>=500?'unreachable':'failed',detail:''};}
  catch(error){list=null;problem={kind:'unreachable',detail:''};}
  /* a 404 here: this listener does not serve the request list (routes.py gives that row to signed-in listeners only), so nothing came back that could be used or not */
  if(missing)problem={kind:'absent',detail:'Requests are not available on this connection. Use the signed-in address of the pages to ask or follow requests.'};
  ACT.problem=problem;
  if(missing){empty($('requests'),problem.detail);ACT.requests=[];drawCounts();await loadDecisions();return;}
  if(!Array.isArray(list)){ACT.failures+=1;shellFailed();if(!ACT.requestsReady)empty($('requests'),'Your requests could not be loaded. They are retried automatically; select Refresh to try now.');drawCounts();return;}
  ACT.failures=0;ACT.requestsReady=true;$('token-panel').hidden=true;shellUpdated();
  const signature=JSON.stringify([ACT.showCleared,list.map(view=>[view.request_id,view.state,view.cleared,(view.tasks||[]).map(task=>task.state)])]);
  const changed=signature!==ACT.signature;ACT.signature=signature;
  if(PV.mode==='start'&&!ACT.showCleared){if(list.length)ACT.cleared=null;else if(ACT.cleared===null)await askCleared();}      /* (FC-31.5a: see askCleared) */
  announceChanges(list);ACT.requests=list;renderRequests(list);requestsBack();
  if(PV.mode==='project'&&P.project&&!P.gone){drawEndedRequest();drawProjectChoices();}
  ACT.pollCount+=1;
  if(withDecisions||changed||ACT.pollCount%2===0)await loadDecisions();
}
/* ---- polling: bounded, one request at a time, paused while the tab is hidden ---- */
function pollDelay(){const base=ACT.requests.some(view=>!FINISHED.has(view.state))?4000:15000;return Math.min(60000,base*Math.pow(2,Math.min(ACT.failures,4)));}
function schedulePoll(){
  if(ACT.pollTimer){clearTimeout(ACT.pollTimer);ACT.pollTimer=null;}
  if(pageHidden())return;
  ACT.pollTimer=later(poll,pollDelay());
  if(!ACT.tickTimer)ACT.tickTimer=later(tick,5000);
}
async function poll(){
  ACT.pollTimer=null;
  if(pageHidden()||ACT.polling)return;
  ACT.polling=true;
  try{await refreshRequests(false);await projectSync(false);}catch(error){ACT.failures+=1;}
  finally{ACT.polling=false;schedulePoll();}
}
function tick(){ACT.tickTimer=null;if(pageHidden())return;tickElapsed();ACT.tickTimer=later(tick,5000);}
if(typeof document!=='undefined'&&typeof document.addEventListener==='function')document.addEventListener('visibilitychange',()=>{if(pageHidden()){if(ACT.pollTimer){clearTimeout(ACT.pollTimer);ACT.pollTimer=null;}}else if(ACT.session||ACT.requestsReady){tickElapsed();poll();resumeFeeds();}});

/* ---- What needs you: the attention model, with every action as a button ---- */
/* F-102: whose attention an item needs.  The controller says who can act (needs.who); the words are set as text.  A person who signs in without an account is addressed as "your". */
function whoNeeds(item){
  const who=item&&item.needs&&item.needs.who;
  if(who==='administrator')return 'Needs an administrator\'s attention';
  if(who==='operator')return 'Needs an operator\'s attention';
  return ACT.account?'Needs '+ACT.account+'\'s attention':'Needs your attention';
}
async function loadDecisions(){try{await fillNeeds();}finally{drawCounts();}}      /* (FC-31.5: the collapsed line counts what was read, whatever happened) */
/* FC-37.6b2: what needs you is read (fillNeeds) and drawn (drawNeeds) apart.  A card is drawn again only when its item changed (its signature), so the open details and the focus of a card that did not change
   are left as they are; nothing is drawn while a confirmation sheet is open (NEEDS.held), and closeSheet draws once, after it has put focus back. */
const NEEDS={cards:new Map(),lines:new Map(),line:null,held:false};
function needsPut(box,nodes){const door=window.ForgeShell;if(door&&typeof door.place==='function')door.place(box,nodes,['refresh','main']);else box.replaceChildren(...nodes);}
async function fillNeeds(){
  try{const response=await apiGet('/api/v1/attention');if(response.notController){ACT.itemsState='failed';NEEDS.line=(await response.json()).message;drawNeeds();return;}if(response.status===404){ACT.itemsState='missing';NEEDS.line='What needs you is not available on this connection.';drawNeeds();return;}if(!response.ok)throw new Error('attention unavailable');const body=await response.json();ACT.items=Array.isArray(body.items)?body.items:[];ACT.itemsState='ok';NEEDS.line=null;}
  catch(error){ACT.itemsState='failed';NEEDS.line='The list of what needs you could not be loaded. Select Refresh to try again.';drawNeeds();return;}
  drawNeeds();
}
function drawNeeds(){
  const target=$('needs-you');
  if(ACT.sheet){NEEDS.held=true;return;}      /* (the window is open: the cards stay as they are until it closes) */
  NEEDS.held=false;
  const lineOf=message=>{const have=NEEDS.lines.get(message)||el('p','empty',message);NEEDS.lines.set(message,have);return have;};
  if(NEEDS.line){NEEDS.cards=new Map();needsPut(target,[lineOf(NEEDS.line)]);return;}      /* (a failed read: nothing drawn before is trusted) */
  const rows=ACT.items.filter(item=>item.kind!=='WORK_PLAN');
  if(!rows.length){NEEDS.cards=new Map();needsPut(target,[lineOf('Nothing needs you right now.')]);return;}
  const next=new Map(),count={},nodes=[];
  rows.forEach(item=>{
    const base=String(item.kind)+'|'+String(item.subject);count[base]=(count[base]||0)+1;const key=count[base]>1?base+'#'+count[base]:base;
    const sig=JSON.stringify([item,whoNeeds(item),(item.choices||[]).map(choice=>choice.intent?!!allowed(choice.intent):null)]);
    let have=NEEDS.cards.get(key);
    if(!have||have.sig!==sig){
      const was=have&&have.node.querySelector('.details-body');const open=!!(was&&!was.hidden);      /* (a card that changed keeps its details open) */
      have={sig:sig,node:needsCard(item,key)};
      if(open){const body=have.node.querySelector('.details-body'),toggle=body&&body.parentNode.children[0];if(toggle&&toggle!==body)toggle.dispatchEvent(new Event('click'));}      /* (a click event, not .click(): the card is not in the page yet) */
    }
    next.set(key,have);nodes.push(have.node);
  });
  NEEDS.cards=next;needsPut(target,nodes);
}
/* A request the controller recorded as interrupted is served with interrupted:true and a plain title: this is the one place that match lives. */
function isInterruptedRequest(item){return item.interrupted===true;}
/* An item whose own served words already say what happened and what to do, so the line about a change on the workstation would be wrong for it: an interrupted request, a task that ended with nothing to restart (a generic item that names its task), a publication with no choice left. */
function hasOwnWords(item){return isInterruptedRequest(item)||(item.kind==='OTHER'&&!!item.task_id)||item.kind==='PUBLICATION';}
function needsCard(item,key){
  const card=el('article','item');
  card.append(el('strong','',item.title));
  card.append(el('span','needs-who',whoNeeds(item)));
  (item.facts||[]).slice(0,10).forEach(fact=>{card.append(el('span','item-label',fact.label),CONTROLLER_WORD_FACTS.includes(fact.label)?markedWords('span','',fact.value):el('span','',fact.value));
    const guide=fact.label==='What this means'?noServerGuide(item.guide):null;if(guide)card.append(guide);});
  (item.evidence||[]).slice(0,4).forEach(entry=>{card.append(el('span','item-label',entry.label),el('span','quiet',entry.value));});
  {const ids=Array.isArray(item.tasks)?item.tasks.filter(id=>typeof id==='string'&&/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(id)):[];      /* ECO-D-319 A: the task ids the controller names (only a reader of everything gets the field), each a link to that task's details; with no field nothing is built from the words */
    if(ids.length){const line=el('p','quiet');ids.forEach((id,at)=>{if(at)line.append(document.createTextNode(', '));const link=el('a','work-link',id);link.setAttribute('href','/status#task='+encodeURIComponent(id));link.setAttribute('aria-label','open the details of task '+id);link.setAttribute('data-focus-key','need:'+key+':task:'+id);line.append(link);});card.append(line);}}
  if(item.details){attemptRowsBlock(card,item.details.attempt_rows);if(item.details.repeated_cause===true)card.append(el('p','warning repeated-cause',REPEATED_CAUSE_WORDS));}
  if(item.details){const block=detailsBlock(item.details,String(item.subject));if(block.firstChild)block.firstChild.setAttribute('data-focus-key','need:'+key+':details');card.append(block);}
  /* R45: a request the controller recorded as interrupted is served with a marker and a plain title; its reason already says what it was and what to do.  The link goes to the Status page's recent events, where the record of the interruption is.  The task id is shown only when the controller serves one (`task`, for a reader of that task); it is never built from the words. */
  if(isInterruptedRequest(item)){const line=el('p','quiet');
    if(typeof item.task_id==='string'&&/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(item.task_id)){const id=item.task_id,task=el('a','work-link',id);task.setAttribute('href','/status#task='+encodeURIComponent(id));task.setAttribute('aria-label','open the details of task '+id);task.setAttribute('data-focus-key','need:'+key+':task:'+id);line.append(task,document.createTextNode(' · '));}const link=el('a','','Check Recent events on the Status page');link.setAttribute('href','/status#card-events');line.append(link);card.append(line);}
  const actions=(item.choices||[]).filter(choice=>choice.intent&&allowed(choice.intent));
  const manual=(item.choices||[]).filter(choice=>!choice.intent);
  if(actions.length){const buttons=el('div','buttons');
    actions.forEach((choice,at)=>{const b=button(choice.label,choice.human_only?'':'secondary',b=>openChoice(item,choice,b),choice.label+': '+item.title);b.setAttribute('data-focus-key','need:'+key+':'+at+':'+choice.intent);buttons.append(b);});card.append(buttons);}
  if(!actions.length){
    let why;
    if((item.choices||[]).some(choice=>choice.intent))why='Your sign-in can read but not act, so there is no button for you here. Ask an administrator for a sign-in that may decide this.';
    else if(manual.length)why='This is a manual step: ForgeCommand never pushes or publishes, so there is no button. Run the step yourself on the workstation.';
    else if(item.needs&&item.needs.withheld===true){      /* (the controller left a choice out for this reader, so an empty list says nothing about the workstation) */
      if(ACT.readOnly)why='This device is read-only, so there is no button for you here. On a full device of your account, a button shows if your access includes this.';
      else why='Your access level does not include this, so there is no button for you here. '+(item.needs.who==='operator'?'An operator or an administrator can act on it.':'Someone with the access it needs, such as an administrator, can act on it.');
    }
    else if(!hasOwnWords(item))why='This needs a change on the workstation (configuration, a credential or a model), so there is no button for it.';
    if(why)card.append(el('p','quiet',why));}
  if(!actions.length&&item.command)card.append(el('p','quiet hint','For reference, the command on the workstation: '+item.command));
  return card;
}
const CANCEL_WHY_LABEL='Why are you canceling it? (shown in the Status log with your name, and kept in the audit record)';
const CANCEL_WHY_REQUIRED='Please say why you are canceling this task.';
const CANCEL_WHY_REQUIRED_REQUEST='Please say why you are canceling this request.';
function openChoice(item,choice,trigger){
  let detail=null;
  if(item.kind==='APPROVAL'&&item.summary)detail=approvalLines(item.summary);
  const evidence=(item.evidence||[]).map(entry=>[entry.label,entry.value]);
  openSheet({trigger:trigger,title:choice.label+': '+item.title,intro:choice.effect,
    facts:(item.facts||[]).map(fact=>[fact.label,fact.value,CONTROLLER_WORD_FACTS.includes(fact.label)]).concat(detail?detail.rows:[]).concat(evidence),lists:detail?detail.lists:[],notes:detail?detail.note:[],
    intent:choice.intent,target:choice.target,params:(choice.key==='r'&&choice.intent==='task.retry_with_directions')?Object.assign({},choice.params||{},{extra_round:true}):(choice.params||{}),prefill:typeof choice.suggested_direction==='string'?choice.suggested_direction:undefined,digest:choice.precondition_digest,confirmLabel:choice.label,
    needsReason:!!choice.needs_reason,defaultReason:choice.intent==='task.cancel'||choice.intent==='task.reject'?'':(choice.default_reason||''),needsDirections:!!choice.needs_directions,directionsRequired:choice.with_direction?'Please say in plain words what the rest of the work should do. A direction is required for this choice, and nothing is approved without it. To approve without one, use Approve.':undefined,
    inputLabel:choice.intent==='task.reject'?'Your direction for the next attempt (kept in the audit record). The step goes back with it; nothing is canceled.':choice.intent==='task.cancel'?CANCEL_WHY_LABEL:undefined,
    inputRequired:choice.intent==='task.reject'?'Please say what the next attempt should do differently. A direction is required, and nothing is sent without it.':choice.intent==='task.cancel'?CANCEL_WHY_REQUIRED:undefined,
    diffTask:item.kind==='APPROVAL'&&item.summary&&item.summary.diff&&item.summary.diff.available?item.subject:null,
    asks:choice.confirm||null,
    /* PX-1i-2: Finalize this result.  The sheet reads the controller's preview (risk, files, what will happen) and shows its plain refusal when there is nothing to finalize; for high-risk work it asks for a fresh step-up. */
    stepUpPurpose:choice.intent==='task.finalize_candidate'?'task.finalize_candidate':undefined,
    verify:choice.intent==='task.finalize_candidate'?facts=>facts.eligible===false?String(facts.refusal||'There is nothing to finalize here, so nothing was finalized.'):null:undefined,
    factsFrom:choice.intent==='task.finalize_candidate'?facts=>[['Risk',RISK_WORDS[facts.risk_class]||String(facts.risk_class||'not known')],['Files changed',String(facts.changed_file_count||0)]]:undefined,
    listsFrom:choice.intent==='task.finalize_candidate'?facts=>{const shown=(facts.changed_files||[]).map(String),more=Number(facts.changed_file_count||0)-shown.length;return [['The files that will be committed',more>0?shown.concat(['and '+more+' more']):shown]];}:undefined,
    willHappen:choice.intent==='task.finalize_candidate'});
}

/* ---- the confirmation sheet ---- */
async function openSheet(spec){
  closeSheet(false);
  const sheet=$('action-sheet');
  ACT.sheet={spec:spec,key:randomKey(),digest:spec.digest||null,busy:false,trigger:spec.trigger||document.activeElement,mark:focusMark(spec.trigger||document.activeElement)};
  $('sheet-title').textContent=spec.title;$('sheet-intro').textContent=spec.intro||'';
  const body=$('sheet-body');clear(body);
  $('sheet-error').hidden=true;$('sheet-error').textContent='';
  $('sheet-diff-wrap').hidden=!spec.diffTask;clear($('sheet-diff-body'));$('sheet-diff').textContent='Show diff';
  $('sheet-reason-label').textContent=spec.inputLabel||'Reason (kept in the audit record)';
  $('sheet-reason-wrap').hidden=!spec.needsReason;$('sheet-reason').value=spec.defaultReason||'';
  $('sheet-reason').maxLength=spec.maxLength||500;$('sheet-reason').rows=spec.rows||2;   /* (FC-29 B-6: a sheet that takes a long text says so itself; the shared box stays 500 characters) */
  $('sheet-directions-wrap').hidden=!spec.needsDirections;$('sheet-directions').value=spec.needsDirections&&typeof spec.prefill==='string'?spec.prefill:'';
  $('sheet-stepup-wrap').hidden=true;$('sheet-password').value='';$('sheet-code').value='';
  $('sheet-confirm').textContent=spec.confirmLabel||'Confirm';$('sheet-confirm').disabled=true;
  body.append(el('p','quiet','Reading the current state from the controller…'));
  sheet.hidden=false;modalOn(sheet,restore=>closeSheet(restore));$('sheet-title').focus();
  try{
    let facts=null;
    if(!ACT.sheet.digest||spec.factsFrom||spec.verify||spec.willHappen){const reading=await readPrecondition(spec.intent,spec.target,spec.readWith);ACT.sheet.digest=ACT.sheet.digest||reading.precondition_digest;facts=reading.facts||{};
      if(spec.verify){const problem=spec.verify(facts);if(problem){clear(body);sheetError(problem);return;}}}
    clear(body);
    const rows=(spec.facts||[]).concat(spec.factsFrom&&facts?spec.factsFrom(facts):[]);
    factRows(body,rows);(spec.lists||[]).forEach(([label,lines])=>listLines(body,label,lines));if(spec.listsFrom&&facts)spec.listsFrom(facts).forEach(([label,lines])=>listLines(body,label,lines));if(spec.willHappen&&facts&&Array.isArray(facts.will_happen))listLines(body,'What will happen',facts.will_happen.map(String));(spec.notes||[]).forEach(note=>body.append(el('p','quiet',note)));
    if(spec.stepUpPurpose&&facts&&facts.needs_step_up){if(!await sheetStepUpSetup(ACT.sheet))return;}
    $('sheet-confirm').disabled=false;
  }catch(error){clear(body);sheetError(error.message||'The controller could not be reached, so nothing was done.');}
}
/* PX-1i-2: the step-up for a high-risk finalize, the same flow as review.js (publication.approve_local, PX-1g-2): a fresh password or code, sent once in a request body (never in an address) to /api/v1/step-up
   with the purpose and the preview digest as target; one idempotency key from the moment the proof is earned; a resend reuses both.  The page decides nothing: the controller judges the proof and the files again. */
async function sheetStepUpSetup(state){
  let account=null;try{const read=await apiGet('/api/v1/account');if(read.status===200)account=await read.json();}catch(error){account=null;}
  const factors={password:!!(account&&account.password&&account.password.set),code:!!(account&&account.authenticator==='active')};
  if(ACT.sheet!==state)return false;
  state.needsStepUp=true;state.factors=factors;state.proof=null;
  if(!factors.password&&!factors.code){sheetError('Your account has no password or authenticator that this page can ask for. Finish this result at the workstation command line (forgecommand task finalize-candidate), or turn on an authenticator on your account page. Nothing was finalized.');return false;}
  $('sheet-stepup-wrap').hidden=false;
  $('sheet-stepup-intro').textContent=factors.password&&!factors.code?'This is high-risk work, so confirm it is you: enter your password. It is sent once, to the controller only, and is not kept on this page.':factors.code&&!factors.password?'This is high-risk work, so confirm it is you: enter a code from your authenticator app. It is sent once, to the controller only, and is not kept on this page.':'This is high-risk work, so confirm it is you: enter your password or a code from your authenticator app. It is sent once, to the controller only, and is not kept on this page.';
  $('sheet-password').parentNode.hidden=!factors.password;$('sheet-password-label').hidden=!factors.password;$('sheet-code').hidden=!factors.code;$('sheet-code-label').hidden=!factors.code;
  return true;
}
async function sheetPostStepUp(payload){
  const door=window.ForgeShell&&window.ForgeShell.net?window.ForgeShell:null;
  const options={method:'POST',credentials:'omit',cache:'no-store',body:JSON.stringify(payload)};
  let response;
  if(door){response=await door.net.request('credential','/api/v1/step-up',Object.assign(options,{headers:door.headers({'Content-Type':'application/json'})}));door.act.noteServerTime(response);}
  else{const init=Object.assign(options,{headers:authHeaders({'Content-Type':'application/json'})});response=await answerOf('/api/v1/step-up',init,await fetch('/api/v1/step-up',init));noteServerTime(response);}
  let body={};try{body=await response.json();}catch(error){body={};}
  return {status:response.status,body:body};
}
function refusalNote(target,body){const door=window.ForgeShell;if(door&&typeof door.drawRefusal==='function')door.drawRefusal(target,body);}      /* R24-TASK-LINKS: the fix line and the task link of an administrator's refusal, drawn by the shell */
/* a refused proof names only the factor the account has; both is the words for both */
function refusedProofWords(f,nothing){const once=' (an authenticator code works once, so wait for the next one). Make sure your authenticator shows the code for ForgeCommand and this device\'s clock is right';return f.password&&!f.code?'That password was not accepted. '+nothing+', and you are still signed in. Check it and try again.':f.code&&!f.password?'That code was not accepted. '+nothing+', and you are still signed in. Check it and try again'+once+'.':'That password or code was not accepted. '+nothing+', and you are still signed in. Check them and try again'+once+'.';}
function sheetError(message,body){const target=$('sheet-error');target.textContent=message;target.hidden=false;refusalNote(target,body);}
function closeSheet(restore){
  const previous=ACT.sheet;ACT.sheet=null;$('action-sheet').hidden=true;modalOff($('action-sheet'));
  if(!previous)return;      /* (nothing was open: a send that finishes after its sheet closed has no focus to return) */
  if(restore)focusBack(previous);
  if(restore&&NEEDS.held)drawNeeds();      /* FC-37.6b2: what waited for the window is drawn once, after focus is back (a redraw keeps focus by its key) */
}
async function confirmSheet(){
  const state=ACT.sheet;if(!state||state.busy)return;const spec=state.spec;
  if(spec.local){closeSheet(true);spec.local();return;}      /* FC-37.10: a question the page asks itself: no intent, digest or key; the sheet closes and the local action runs */
  const params=Object.assign({},spec.params||{});
  if(spec.needsReason){const reason=$('sheet-reason').value.trim();if(!reason&&!spec.reasonOptional){sheetError(spec.inputRequired||'Please give a short reason. It is kept in the audit record.');$('sheet-reason').focus();return;}if(reason)params[spec.reasonParam||'reason']=reason;}
  if(spec.needsDirections){const directions=$('sheet-directions').value.trim();if(!directions){sheetError(spec.directionsRequired||'Please say in plain words what the next attempt should do differently. The controller will not guess.');$('sheet-directions').focus();return;}params.directions=directions;}
  state.busy=true;$('sheet-confirm').disabled=true;$('sheet-error').hidden=true;
  try{
    if(spec.stepUpPurpose&&state.needsStepUp){
      if(!state.proof){
        const payload={purpose:spec.stepUpPurpose,target:state.digest};
        if(state.factors.password)payload.password=$('sheet-password').value;
        if(state.factors.code)payload.code=$('sheet-code').value.trim();
        let proved;
        try{proved=await sheetPostStepUp(payload);}finally{$('sheet-password').value='';$('sheet-code').value='';}      /* (gone from the page as soon as it is sent) */
        if(ACT.sheet!==state)return;
        if(proved.status===401&&!notController(proved)){sheetError(refusedProofWords(state.factors,'Nothing was finalized'));$('sheet-confirm').disabled=false;return;}
        if(proved.status!==200||!proved.body.step_up||!proved.body.step_up.proof){sheetError((proved.body.error&&proved.body.error.message)||proved.body.message||'The confirmation was not accepted, so nothing was finalized.');$('sheet-confirm').disabled=false;return;}
        state.proof=proved.body.step_up.proof;state.key=randomKey();      /* one key from the moment the proof is earned; a resend reuses both */
      }
      params.step_up=state.proof;
    }
    const result=await sendIntent(buildEnvelope(spec.intent,spec.target,params,state.digest,state.key));
    if(state.proof&&!(result.status===200&&result.body&&(result.body.outcome==='SUCCEEDED'||result.body.idempotent_replay===true))){state.proof=null;$('sheet-confirm').textContent=spec.confirmLabel||'Confirm';}      /* any answer but success: the proof may be spent, so the next try asks again */
    handleOutcome(result.status,result.body,spec,state);
  }catch(error){
    const message=unknown(error,'The controller did not answer, so it is not known whether this was done. Look first: Cancel and check the Work page, then do it again. From this page, within 15 minutes and until the page is reloaded, the same request is treated as the same request; after a reload, in another tab or later it may run again.');
    if(state.proof&&ACT.sheet===state)$('sheet-confirm').textContent='Send again';      /* (the same proof and key are reused as one request) */
    if(ACT.sheet===state){sheetError(message);$('sheet-confirm').disabled=false;}else said(message);      /* (FC-37.6a) */
  }finally{state.busy=false;}
}
function handleOutcome(status,body,spec,state){
  const live=()=>!state||ACT.sheet===state;      /* (FC-37.6a: the sheet may have been closed, by a bar switch, while the request was on its way: its result is then said on the page, and nothing in a newer sheet is touched) */
  const report=message=>{if(live())sheetError(message,body);else said(message,body);};
  if(body&&body.idempotent_replay===true){if(live())closeSheet(true);said(body.message||REPLAY_WORDS);load();return;}      /* (R1) an answer from the record of an earlier request: said as that, the page read again */
  if(status===200&&body.outcome==='SUCCEEDED'&&spec.intent==='work_project.end'&&body.result&&body.result.ended===false){if(live())endNotComplete(body.result);else said(String(body.result.message||'The project was not ended because some items could not be stopped.'));return;}      /* FC-31.2: some items could not be stopped, so the project was not ended: say which, keep the sheet */
  if(status===200&&body.outcome==='SUCCEEDED'){
    if(live())closeSheet(true);
    if(spec.intent==='work.submit'){
      /* A request's choice belongs to that request only: the next one starts from the default for the current target. */
      resetCloudConsent();drawOptionsNow();
    }
    if(spec.intent==='work.confirm')said(planStarted(body.result||{}));
    else if((spec.intent==='task.retry_with_directions'||spec.intent==='request.clear_finished'||((spec.intent==='task.approve'||spec.intent==='changeset.approve')&&spec.directionsRequired))&&body.result&&body.result.message)said(body.result.message);
    else if(spec.intent==='task.cancel'&&body.result&&Number(body.result.assessment_runs_stopping)>0&&body.result.assessment_words)said(DONE_WORDS[spec.intent]+' '+text(body.result.assessment_words));      /* FC-37.15f */
    else said(DONE_WORDS[spec.intent]||'Done.');
    if(spec.intent==='decision.answer')notifyProjectsChanged();      /* FC-33.4 (D1) */
    if(spec.intent==='repository.pause'||spec.intent==='repository.resume')refreshRepositoryPause();
    if(spec.intent==='project.add'){afterProjectAdded(String(spec.target),spec.offerCloud===true,spec.trigger);return;}      /* issue 195: reads the page again, then chooses the project and offers the cloud grant */
    load();return;
  }
  if(status===412){if(live())closeSheet(true);if(spec.intent==='decision.answer')notifyProjectsChanged();said('This changed while you were looking. The screen was refreshed; look at it again before you decide.');load();return;}
  if(status===401&&!notController({body:body})){if(live())closeSheet(false);askForToken('This controller no longer accepts the saved access token. Enter a new one.');return;}
  if(status===422&&body.error&&body.error.message){report('The controller refused: '+body.error.message);if(live())$('sheet-confirm').disabled=false;load();return;}
  report(body.message||('The request was not accepted (status '+status+'). Nothing was done.'));if(live())$('sheet-confirm').disabled=false;
}
function planStarted(result){
  if(result.status==='PLAN_CONFIRMED_NOT_DISPATCHED'||result.status==='HUMAN_PLAN_APPROVAL_REQUIRED'){
    /* ECO-D-264: the result says which path confirmed the plan (template_held); an older result without it gets both cases. */
    const base='Plan confirmed and recorded. Nothing was started in this call. ',pass='start on the controller\'s next scheduling pass',release='wait until an administrator releases the plan in the Agent Map (Release plan)';
    if(result.template_held===true)return base+'A plan template confirmed it, so its tasks '+release+'.';
    if(result.template_held===false)return base+'Its tasks '+pass+'.';
    return base+'A person-confirmed plan\'s tasks '+pass+'; a template-confirmed plan\'s tasks '+release+'.';
  }
  const count=Number(result.dispatched_count||0);
  return 'Plan confirmed and recorded. '+(count?count+' task(s) started.':'No task has started yet; the controller starts them when a worker has capacity.');
}
$('sheet-confirm').addEventListener('click',confirmSheet);
$('sheet-cancel').addEventListener('click',()=>closeSheet(true));
$('action-sheet').addEventListener('keydown',event=>{if(event.key==='Escape'){event.preventDefault();closeSheet(true);}});
$('sheet-diff').addEventListener('click',async()=>{
  const state=ACT.sheet;if(!state||!state.spec.diffTask)return;const target=$('sheet-diff-body');
  if(target.childNodes.length){clear(target);$('sheet-diff').textContent='Show diff';return;}
  target.append(el('p','quiet','Reading the diff…'));
  try{const response=await apiGet('/api/v1/tasks/'+encodeURIComponent(state.spec.diffTask)+'/diff');if(!response.ok)throw new Error('The controller has no diff to show for this task.');const body=await response.json();clear(target);
    const pre=el('pre','diff',body.diff);pre.tabIndex=0;pre.setAttribute('aria-label','Diff of the candidate change');target.append(pre);
    target.append(el('p','quiet',body.truncated?'Showing the first '+body.lines_shown+' of '+body.lines_total+' lines. The full diff is on the review page, or read it in your copy of the project with: '+body.pointer:'The whole diff is shown ('+body.lines_total+' lines).'));
    $('sheet-diff').textContent='Hide diff';}
  catch(error){clear(target);target.append(el('p','error',error.message));}
});

/* FC-M2P2-PX1h-2c: Add a project (a folder that is already a Git checkout; PX1h-3b-iii: or a folder with no Git yet, where the sheet offers two options).  The sheet reads GET /api/v1/projects/add-plan (read only, counted by the controller) and shows the plan in words.  Confirm hands the
   plan to the ordinary confirmation sheet, which reads the precondition again, checks that the digest is still the one shown, and sends project.add with that digest and its own idempotency key.  The controller
   judges everything again; a refusal is shown here, in the person's words, and nothing is changed. */
const ADD={trigger:null,plan:null,busy:false,serial:0,init:null};
function commitSizeWords(bytes){const n=Number(bytes)||0;return n>=1048576?(n/1048576).toFixed(1)+' MiB':Math.max(1,Math.ceil(n/1024))+' KiB';}
/* The two options for a folder with no Git (H5).  Everything is set as text.  A secret-looking file is left out unless both of its boxes are checked. */
function renderInitOffer(target,offer,init){
  const state={checks:[]};
  const ask=el('p');ask.append(el('strong','',String(offer.question)));target.append(ask);
  const a=el('fieldset','choice'),b=el('fieldset','choice'),files=Array.isArray(init.secret_candidates)?init.secret_candidates:[];
  a.append(el('legend','','Option A: '+String(offer.option_a.label)),el('p','',String(offer.option_a.words)));
  a.append(el('p','','ForgeCommand will commit '+String(init.count)+' file'+(init.count===1?'':'s')+' ('+commitSizeWords(init.bytes)+').'));
  const out=Array.isArray(init.left_out)?init.left_out:[];
  if(out.length||init.left_out_more){const lines=out.map(item=>String(item.name)+': '+String(item.reason));if(init.left_out_more)lines.push('and '+String(init.left_out_more)+' more');listLines(a,'Left out of the first commit',lines);}
  if(files.length){
    a.append(el('p','','These files look like they hold secrets. Each is left out unless you include it.'));
    files.forEach((item,index)=>{
      const first=el('label','radio'),box=document.createElement('input');box.type='checkbox';box.id='add-secret-'+index;first.htmlFor=box.id;first.append(box,document.createTextNode(' Include '+String(item.name)+' ('+String(item.reason)+')'));
      const second=el('label','radio'),sure=document.createElement('input');sure.type='checkbox';sure.id='add-secret-checked-'+index;second.htmlFor=sure.id;second.append(sure,document.createTextNode(' I have checked this file holds no secret'));second.hidden=true;
      box.addEventListener('change',()=>{second.hidden=!box.checked;if(!box.checked)sure.checked=false;});
      a.append(first,second);state.checks.push({name:String(item.name),box:box,sure:sure});
    });
  }
  b.append(el('legend','','Option B: '+String(offer.option_b.label)));
  const code=el('pre','',offer.option_b.commands.join('\n'));code.tabIndex=0;code.setAttribute('aria-label','Commands to set up Git yourself');b.append(code,el('p','',String(offer.option_b.warning)));
  if(offer.option_b.check_again)b.append(button('Check again','secondary',()=>showAddPlan()));
  target.append(a,b);return state;
}
/* RC-ADD-PROJECT-ONE-STEP-2: a new folder name, a folder with no Git and a repository with no commit all get one choice, "Set it up for me", shown on.  The plan's own sentence and its command lines are shown as the controller wrote them.
   Turned off, nothing is sent: the same command lines are what the person can run themselves, then they check again. */
function renderSetupOffer(target,setup){
  const box=document.createElement('input');box.type='checkbox';box.id='add-project-setup';box.checked=true;
  const label=el('label','radio');label.htmlFor=box.id;label.append(box,document.createTextNode(' Set it up for me'));
  const words=el('p','',String(setup.words||'')),code=el('pre','',(Array.isArray(setup.commands)?setup.commands:[]).join('\n'));code.tabIndex=0;code.setAttribute('aria-label','The commands ForgeCommand runs to set up Git');
  target.append(label,words,code);return box;
}
function addError(message){const node=$('add-project-error');node.textContent=message;node.hidden=!message;}
function openAddProject(trigger){
  closeAddProject(false);
  ADD.trigger=trigger||document.activeElement;ADD.mark=focusMark(ADD.trigger);ADD.plan=null;ADD.busy=false;
  $('add-project-path').value='';$('add-project-profile').value='';clear($('add-project-plan'));addError('');
  const picks=$('add-project-folders');if(picks){picks.replaceChildren();if(folderOffered())folderEntries().forEach(entry=>{const option=el('option');option.value=entry.path;picks.append(option);});}
  $('add-project-confirm').hidden=true;$('add-project-show').disabled=false;
  $('add-project-sheet').hidden=false;modalOn($('add-project-sheet'),restore=>closeAddProject(restore));$('add-project-title').focus();
}
function closeAddProject(restore){
  const open=!$('add-project-sheet').hidden;ADD.serial+=1;$('add-project-sheet').hidden=true;modalOff($('add-project-sheet'));
  if(!open)return;
  if(restore)focusBack({trigger:ADD.trigger,mark:ADD.mark});
}
function addPlanRows(plan){
  const entry=plan.entry||{};
  const rows=[['Project id',String(plan.repository_id)],['Folder',String(entry.local_checkout||plan.path||'')]];
  rows.push(plan.local_only?['Source','Local only: the checkout has no remote, so nothing outside this machine is contacted.']:['Source','Follows its remote origin ('+String(entry.remote_url||'')+') on branch '+String(entry.default_branch||'')]);
  rows.push(['Credential profile',String(entry.credential_profile||'none')]);
  rows.push(['Who can see it','Only you, until you share it.']);
  return rows;
}
async function showAddPlan(){
  if(ADD.busy)return;
  const path=$('add-project-path').value.trim(),profile=$('add-project-profile').value.trim();
  if(!path){addError('Please give the full path of the project\'s folder, starting with /. Nothing was read.');$('add-project-path').focus();return;}
  ADD.busy=true;ADD.plan=null;$('add-project-confirm').hidden=true;$('add-project-show').disabled=true;addError('');
  const target=$('add-project-plan');clear(target);target.append(el('p','quiet','Reading the folder…'));
  const serial=++ADD.serial;
  try{
    const response=await apiGet('/api/v1/projects/add-plan?path='+encodeURIComponent(path)+'&setup=empty-commit'+(profile?'&credential_profile='+encodeURIComponent(profile):''));
    let body=null;try{body=await response.json();}catch(error){body=null;}
    if(serial!==ADD.serial)return;
    clear(target);
    if(response.notController){addError(body.message);return;}      /* (R22-READ-REFUSALS) */
    if(response.status===401){closeAddProject(false);askForToken('This controller no longer accepts the saved access token. Enter a new one.');return;}
    if(response.status===429){addError(plainMessage({body:body},'You have asked for too many plans in the last hour. Wait a while, then try again. Nothing was changed.'));return;}
    if(!response.ok||!body||!body.plan){addError(plainMessage({body:body},'The controller could not make a plan (status '+response.status+'). Nothing was changed.'));return;}
    ADD.plan=Object.assign({},body.plan,{profile:profile});ADD.init=null;ADD.cloud=null;ADD.setup=null;
    if(body.plan.setup){
      factRows(target,addPlanRows(ADD.plan));
      ADD.setup=renderSetupOffer(target,body.plan.setup);
      target.append(el('p','quiet','Confirm to '+(body.plan.setup.creates_folder?'make the folder, ':'')+'set up Git and add it. You will be asked once more, and nothing is changed before that.'));
      $('add-project-confirm').textContent='Confirm';
    }else if(body.init_offer&&body.plan.init){
      ADD.init=renderInitOffer(target,body.init_offer,body.plan.init);
      target.append(el('p','quiet','Option A: confirm to set up Git and add it. You will be asked once more, and nothing is changed before that.'));
      $('add-project-confirm').textContent='Confirm option A';
    }else{
      factRows(target,addPlanRows(ADD.plan));
      target.append(el('p','quiet','Confirm to add it. You will be asked once more, and nothing is added before that.'));
      $('add-project-confirm').textContent='Confirm';
    }
    addCloudOffer(target);
    $('add-project-confirm').hidden=false;
  }catch(error){if(serial===ADD.serial){clear(target);addError(unknown(error,'The controller did not answer, so nothing was read. Try again in a moment.'));}}
  finally{ADD.busy=false;if(serial===ADD.serial)$('add-project-show').disabled=false;}
}
function confirmAddProject(){
  const plan=ADD.plan;if(!plan)return;
  const params={path:plan.path,plan_digest:plan.digest},readWith={path:plan.path};
  if(plan.profile){params.credential_profile=plan.profile;readWith.credential_profile=plan.profile;}
  const settingUp=!!ADD.init,offerCloud=!!(ADD.cloud&&ADD.cloud.checked),settingUpEmpty=!!ADD.setup&&ADD.setup.checked;
  if(ADD.setup&&!ADD.setup.checked){addError('Nothing was sent. To set it up yourself, run the commands shown above, then choose Show plan again.');return;}
  if(settingUpEmpty){params.setup='empty-commit';readWith.setup='empty-commit';}
  if(offerCloud&&!allowed('cloud.grant'))params.cloud_wish=true;      /* a person who may not grant cloud access asks for it: the controller keeps the wish with the add */
  if(settingUp){params.init=true;readWith.init='true';const chosen=ADD.init.checks.filter(item=>item.box.checked&&item.sure.checked).map(item=>({name:item.name,secret_checked:true}));if(chosen.length)params.include_secret=chosen;}
  const trigger=ADD.trigger;closeAddProject(false);
  openSheet({trigger:trigger,title:'Add the project '+plan.repository_id,intro:settingUpEmpty?'The controller '+(plan.setup&&plan.setup.creates_folder?'makes this folder and ':'')+'sets up Git in it with one empty first commit, then adds it to its list of projects. It changes nothing else in the folder.':settingUp?'The controller sets up Git in this folder (a .git folder, and a first commit without the secret-looking files you did not include), then adds it to its list of projects. It changes nothing else in the folder.':'The controller adds this folder to its list of projects. It does not change the folder.',
    offerCloud:offerCloud,facts:addPlanRows(plan),intent:'project.add',target:plan.repository_id,params:params,readWith:readWith,confirmLabel:settingUp||settingUpEmpty?'Set up Git and add the project':'Add the project',
    verify:facts=>facts&&facts.problem?String(facts.problem):(facts&&facts.digest!==plan.digest?'The folder or the controller changed since the plan was shown, so nothing was added. Open Add a project and read the plan again.':null)});
}
/* issue 195, RC-ADD-PROJECT-ONE-STEP-2: "Use cloud access for this project" is chosen in the same sheet.  A person who may grant it has the grant sent right after the add (grantCloudAfterAdd; the controller judges it again);
   a person who may not sends the wish with the add (params.cloud_wish) and is told the project works here now and an administrator turns cloud access on (the controller has no queue to file it in yet). */
function addCloudOffer(target){
  const cloud=cloudInfo();ADD.cloud=null;
  if(!cloud||cloud.state!=='on')return;
  const mayGrant=allowed('cloud.grant');
  if(mayGrant&&cloud.can_new!==true)return;
  const label=el('label','radio'),box=document.createElement('input');box.type='checkbox';box.id='add-project-cloud';label.htmlFor=box.id;
  label.append(box,document.createTextNode(' Use cloud access for this project'));
  target.append(label,el('p','quiet',mayGrant?'Cloud access is turned on right after the project is added, in the same confirm.':'You cannot turn on cloud access yourself. If you tick this, an administrator is told you asked, and the project works on this machine now.'));ADD.cloud=box;
}
/* issue 195: the added project is chosen in the request at once (the list is read again, because it was read before the project existed), and the cloud offer follows when it was asked for */
async function reloadRepositories(){
  const select=$('work-repository'),kept=select.value;
  while(select.children.length>1)select.children[select.children.length-1].remove();
  ACT.repositoriesLoaded=false;ACT.repositoryRows=[];
  await loadRepositories();
  if(kept&&Array.from(select.children).some(option=>option.value===kept))select.value=kept;      /* a choice already made stays */
}
async function afterProjectAdded(id,offerCloud,trigger){
  try{await load();await reloadRepositories();}catch(error){}
  const select=$('work-repository');
  const listed=!!select&&Array.from(select.children).some(option=>option.value===id);
  if(PV.mode==='start'&&listed&&!folderPath()&&!$('work-group').value){select.value=id;updateCloudChoice();refreshRepositoryPause();drawOptionsNow();said(DONE_WORDS['project.add']+' It is chosen for your request.');}
  else if(!listed)said(DONE_WORDS['project.add']+' The list of projects on this page does not show it yet. Reload the page, and it will be in Options for this request.');
  if(!offerCloud)return;
  if(!allowed('cloud.grant')){said(DONE_WORDS['project.add']+' An administrator was told you asked for cloud access; the project works on this machine now.');return;}
  const cloud=cloudInfo();
  if(cloud&&cloud.state==='on'&&Array.isArray(cloud.grantable)&&cloud.grantable.includes(id)){await grantCloudAfterAdd(id);return;}
  said(DONE_WORDS['project.add']+' Cloud access for it is still off: the controller does not list it as one you can allow yet. Try again from Admin.');
}
/* RC-ADD-PROJECT-ONE-STEP-2: the grant goes out right after the add, with the same cloud.grant intent, preview and digest as the Admin page (so the same record and audit row), and no second sheet.  Anything the controller
   refuses or asks for beyond that (a blocked preview, a step-up) leaves the project local-only, and the page says so. */
async function grantCloudAfterAdd(id){
  const params={repositories:[id]};
  try{
    const response=await apiGet('/api/v1/admin/preview?type=cloud.grant&target=cloud&params='+encodeURIComponent(JSON.stringify(params)));
    const body=await response.json().catch(()=>({}));
    const preview=body.preview||{};
    if(!response.ok||preview.blocked||preview.needs_step_up){said(DONE_WORDS['project.add']+' Cloud access is still off: '+String(preview.blocked||body.message||'it needs a confirmation of its own, which you can give from Admin.'));return;}
    const result=await sendIntent(buildEnvelope('cloud.grant','cloud',params,body.precondition_digest,randomKey()));
    if(result.status===200&&result.body&&result.body.idempotent_replay===true){said(DONE_WORDS['project.add']+' Cloud access was already on for it.');load();return;}      /* a replayed or already-applied answer is done, never sent twice */
    if(result.status===200&&result.body&&result.body.outcome==='SUCCEEDED'){said(DONE_WORDS['project.add']+' Cloud access is on for it.');load();return;}
    said(DONE_WORDS['project.add']+' Cloud access is still off: '+String((result.body&&(result.body.message||(result.body.error&&result.body.error.message)))||'the controller did not accept it. Try again from Admin.'));
  }catch(error){said(DONE_WORDS['project.add']+' Cloud access is still off: the controller could not be reached. Try again from Admin.');}
}
$('add-project-open').addEventListener('click',()=>openAddProject($('add-project-open')));
$('add-project-show').addEventListener('click',showAddPlan);
$('add-project-confirm').addEventListener('click',confirmAddProject);
$('add-project-cancel').addEventListener('click',()=>closeAddProject(true));
$('add-project-sheet').addEventListener('keydown',event=>{if(event.key==='Escape'){event.preventDefault();closeAddProject(true);}else if(event.key==='Enter'&&event.target&&event.target.tagName==='INPUT'){event.preventDefault();showAddPlan();}});
/* ---- FC-31.1 (D-088): the Work page, two views --------------------------------------------------------------------------
   The start view keeps everything above (Ask or request starts a new project). The project view (/work/pj-...) shows one project: its header, the thread of messages, the Queued box and the composer.
   Everything here reads through apiGet and sends through sendIntent, like the code above; there is no new read, no new intent and no push. The controller decides every read and every send again:
   a hidden or disabled control is only a courtesy. The thread is the controller's record, set as text (never as markup); a message from an agent is marked as the agent's own words. Nothing is
   kept in this browser: the person's Enter choice lives on the account (GET /api/v1/preferences, saved on the Account page). */
const PAGE_FIRST=50,PAGE_OLDER=200,PAGE_NEWER=200,NEWER_PAGES=5,NEAR_BOTTOM=48,NEAR_TOP=96,FOLLOW_FRAMES=30,MAX_QUEUED=50,QUEUE_CLAMP_CHARS=240,MANY_NEW=5,SEARCH_LIMIT=50;
const P={project:null,gone:false,syncing:false,opened:false,first:0,last:0,latest:0,hasOlder:false,jumped:false,loadingOlder:false,unread:0,firstNew:null,
  instructions:[],instructionsAsked:false,queuedCount:-1,activeId:'',pref:'queue',prefKnown:false,mode:'queue',modeTouched:false,mine:new Set(),me:'',pending:null,busy:false,steerWaiting:'',
  queuedOpen:null,expanded:{},searchBusy:false,searchSerial:0,wired:false,
  decisions:{},decisionsAsked:false,decisionsPending:-1,newestPending:'',plans:new Map(),cards:new Map(),linkDone:false,targetNode:null,grants:null,grantsAsked:false,dirsOpen:false,
  answer:{choice:'auto',need:false,held:'',pick:'',shown:'',digest:null,pending:null,plan:null,pickKey:''}};
const ROLE_WORDS={owner:'Owner',collaborator:'Collaborator',viewer:'Viewer',administrator:'Administrator'};
const PROJECT_STATE={ACTIVE:['Active','ok'],COMPLETED:['Completed','neutral'],ENDED:['Ended','neutral'],ARCHIVED:['Archived','neutral'],DELETED:['Deleted','neutral']};
const INSTRUCTION_STATE={QUEUED:'Waiting in line',STARTED:'Started',APPLIED:'Done',WITHDRAWN:'Withdrawn'};
function projectBase(){return '/api/v1/work-projects/'+encodeURIComponent(PV.id);}
async function readJson(path){
  const response=await apiGet(path);let body=null;try{body=await response.json();}catch(error){body=null;}
  return {status:response.status,ok:response.ok,body:body};
}
function plainMessage(result,fallback){const body=result&&result.body||{};if(body.error&&typeof body.error==='object'&&body.error.message)return String(body.error.message);return body.message?String(body.message):fallback;}
function setText(id,value){const node=$(id);if(node)node.textContent=value;}
/* the page's one h1 ("Work" in the markup) names the project in the project view */
function setTitle(value,tab){HEAD.title=value;HEAD.tab=tab||null;drawHead();}
/* FC-37.6c2 repair 2: the page head names the project and says what this person may do; while the credential is refused (shell.js veils the page) it reads the plain page name instead, and the real words
   come back, with no reload, when the veil lifts.  HEAD holds what the page wants shown; drawHead is the only writer of the head. */
const HEAD={title:null,tab:null,mode:null,sub:null};
function drawHead(){
  let veiled=false;try{veiled=document.documentElement.hasAttribute('data-refused');}catch(error){veiled=false;}
  let node=null;try{node=document.querySelector('.masthead h1');}catch(error){node=null;}
  if(node&&HEAD.title!==null)node.textContent=veiled?'Work':HEAD.title;
  if(HEAD.tab!==null){try{document.title='ForgeCommand: '+(veiled?'Work':HEAD.tab);}catch(error){}}
  const mode=$('mode-note');if(mode&&HEAD.mode!==null)mode.textContent=veiled?'View only':HEAD.mode;
  const sub=$('page-sub');if(sub&&HEAD.sub!==null){sub.hidden=veiled||!HEAD.sub;sub.textContent=veiled?'':HEAD.sub;}
}
{const door=window.ForgeShell;if(door&&typeof door.onVeil==='function')door.onVeil(drawHead);}
function canSend(){return allowed('work.submit');}
function roleOf(){const role=P.project&&P.project.role;return typeof role==='string'?role:'';}
function isOwnerLike(){const role=roleOf();return role==='owner'||role==='administrator';}
function meMatches(id){return !!id&&(id===P.me||P.mine.has(id)||(!!ACT.session&&id===ACT.session.principal_id));}

/* ---- which view ---- */
function applyView(){
  const project=PV.mode==='project',missing=PV.mode==='missing';
  const start=$('start-view'),view=$('project-view'),gone=$('project-missing');
  if(start)start.hidden=project||missing;if(view)view.hidden=!project;const pills=$('project-status-row');if(pills)pills.hidden=!project;   /* FC-31.9d: the state pills sit on the name row of the masthead, only in the project view */
  if(gone)gone.hidden=!missing;
  if(missing){setTitle('Project not found');setText('state','This project was not found.');}
  if(project){setTitle('Project');setText('state','Loading this project…');}
  drawGreeting();
}
function showMissing(){
  P.gone=true;PV.mode='missing';
  applyView();setText('state','This project was not found.');
}

/* ---- the headline: text only, from the session; no request and no model (FC-31.5: it replaces the time-of-day greeting; a project view has none) ---- */
function greetingText(){
  const name=ACT&&ACT.account?String(ACT.account):'';
  if(!allowed('work.submit'))return name?'Hello, '+name+'.':'Welcome';      /* no message box for this sign-in: nothing is promised */
  return name?'Hello, '+name+'. What would you like to build?':'Hello. What would you like to build?';
}
function drawGreeting(){const node=$('greeting');if(node)node.textContent=greetingText();}

/* ---- the project: header, reads ---- */
function pill(text,tone){const node=el('span','pill'+(tone&&tone!=='neutral'?' '+tone:''),text);return node;}
function projectPaused(){return !!P.project&&P.project.paused===true;}
function drawHeader(){
  const project=P.project;if(!project)return;
  const name=String(project.name||'Untitled project');
  setTitle(name,name);
  const known=PROJECT_STATE[project.state];
  const stateNode=$('project-state');
  if(stateNode){
    if(project.state==='ACTIVE'&&projectPaused()){stateNode.textContent='Paused';stateNode.className='pill warn paused';}      /* FC-31.2: paused is a word and a mark, not a state of its own */
    else{stateNode.textContent=known?known[0]:'State not recognized';stateNode.className='pill'+(known&&known[1]!=='neutral'?' '+known[1]:'');}
  }
  setText('project-role','Your role: '+(ROLE_WORDS[roleOf()]||'not known'));
  drawPeople(project);
  drawSubject(project);
  const waiting=Math.max(0,Math.floor(Number(project.pending_decisions)||0));
  const link=$('project-decisions');
  if(link){
    link.hidden=!waiting;
    if(!waiting)link.textContent='';
    else if(P.newestPending){link.textContent=waiting===1?'1 decision is waiting for you. Go to it':waiting+' decisions are waiting for you. Go to the newest';link.setAttribute('href','/work/'+PV.id+'/'+P.newestPending);}      /* the path of the newest pending decision's message */
    else{link.textContent=waiting===1?'1 decision waiting. It is answered on its card in this conversation':waiting+' decisions waiting. They are answered on their cards in this conversation';link.setAttribute('href','#thread');}      /* (no card found yet: the start page's list holds no project question) */
  }
  drawControls();
  drawCloudLines();
  drawDirectories();
  drawEndedRequest();
}
/* ---- FC-37.13c5: a project whose newest request ended (failed, expired or canceled) with none active says so, with the controller's reason.  Set as text.  The reason is read from the requests list the
   page already polls; when that list has no reason, the words point to Your requests.  Only this notice is cleared when the request is no longer the newest ended one. */
const ENDED_WORDS={FAILED:'failed',EXPIRED:'expired',CANCELLED:'was canceled'};
function endedRequestNotice(){
  if(PV.mode!=='project'||!P.project||P.project.active_request_id)return '';
  const newest=Array.isArray(P.project.requests)&&P.project.requests.length?P.project.requests[0]:null;
  if(!newest||!ENDED_WORDS[newest.state])return '';
  const view=(ACT.requests||[]).find(item=>item&&item.request_id===newest.request_id);
  const reason=view&&typeof view.reason==='string'?view.reason.trim():'';
  return 'This project\'s request '+ENDED_WORDS[newest.state]+(reason?': '+reason:'. Look at Your requests on the Work start page for why.');
}
function projectLoadedWords(){return endedRequestNotice()?'Project loaded. Its newest request did not finish.':'Project loaded.';}
/* HO-WEB-09: a request the controller could not sort asks "question or work".  The conversation says so, so the two choices are drawn here, in the conversation, from the same block the request card uses
   (it is rebuilt only when the set of waiting requests changes, so a half-typed project name is not lost on every refresh).
   UX-13: a card shows only on the page of the project its request belongs to (the view's work_project_id); the repository rule is the fallback for a request that names no project yet.  An answer
   from a card of this project sends the project's id, and the controller refuses it, changing nothing, if the request is not this project's. */
function belongsHere(view){
  const own=String(view.work_project_id||'');
  if(own)return own===String(PV.id||'');
  const repository=P.project&&String(P.project.repository_id||'');
  return !view.repository_id||String(view.repository_id)===repository;
}
function drawProjectChoices(){
  const box=$('project-choices');if(!box)return;
  const waiting=(Array.isArray(ACT.requests)?ACT.requests:[]).filter(view=>view&&view.state==='NEEDS_CHOICE'&&view.can_switch&&belongsHere(view)&&canDo(view,'request.switch_kind'));
  const key=waiting.map(view=>view.request_id).join(',');
  if(box.getAttribute('data-ids')===key)return;
  const stay=nearBottom();      /* the card is the last item of the thread: a reader at the bottom stays at the bottom; the live region is off on the card, so it is announced once, here */
  const known=(box.getAttribute('data-ids')||'').split(',');
  const added=waiting.some(view=>!known.includes(view.request_id));
  let fresh=null;
  box.setAttribute('data-ids',key);box.replaceChildren();box.hidden=!waiting.length;
  waiting.forEach(view=>{
    const card=el('div','stack');card.append(el('h2','',waiting.length>1?'Waiting for your choice: '+String(view.text).slice(0,80):'Waiting for your choice'));
    card.append(el('p','quiet','Your request: '+String(view.text).slice(0,200)));
    card.append(choiceBlock(card,view,view.work_project_id?{work_project_id:String(PV.id)}:{}));box.append(card);
    if(!fresh&&!known.includes(view.request_id))fresh=card;
  });
  if(added)setText('thread-announce','A choice is waiting for you at the end of the conversation.');
  if(waiting.length&&(stay||added))scrollToBottom();
  if(fresh)wantChoice(fresh);else dropChoice();
}
/* A choice that is new (pending when the page opens, or asked while it is open) is the last item of the conversation, so the page brings it into view above the message box: the conversation is scrolled
   to its end and the page is scrolled so the card ends just above the box (measured where the box is stuck over the page), or, when the card is taller than the room above the box, so its top and its first
   controls show.  The page does this when the card is drawn and again when the conversation finishes drawing (the messages come after the card and push it down), and stops for good at the first
   wheel, touch, key or click; a refresh with the same choice does nothing.  Focus is not moved, and the scroll is never animated. */
function wantChoice(card){
  P.choiceWant=card;
  if(!P.choiceWatch&&typeof window.addEventListener==='function'){P.choiceWatch=true;['wheel','touchstart','keydown','pointerdown'].forEach(name=>window.addEventListener(name,dropChoice,{passive:true}));}
  showChoice();
  watchThread();
}
/* The earlier messages draw at their real height after the card was placed (.msg is content-visibility:auto, so its height is a guess until it is drawn), and the conversation grows under the card.  While the
   choice is still the new one, a change of the conversation's height places the card again: once per change, never in a loop (placing it does not change the height).  The watch is dropped with the choice. */
function watchThread(){
  stopWatch();
  const thread=$('thread'),Observer=window.ResizeObserver;
  if(!thread||typeof Observer!=='function'||typeof thread.getBoundingClientRect!=='function')return;
  let seen=-1;
  const measure=()=>{try{return Math.round(thread.getBoundingClientRect().height);}catch(error){return 0;}};
  try{
    P.choiceSeen=new Observer(()=>{
      const height=measure();
      if(height===seen)return;
      seen=height;
      if(P.choiceWant)showChoice();else stopWatch();
    });
    seen=measure();
    P.choiceSeen.observe(thread);
  }catch(error){P.choiceSeen=null;}
}
function stopWatch(){if(P.choiceSeen){try{P.choiceSeen.disconnect();}catch(error){}P.choiceSeen=null;}}
function dropChoice(){P.choiceWant=null;stopWatch();}
function showChoice(){
  const card=P.choiceWant;if(!card||typeof card.getBoundingClientRect!=='function'||typeof window.scrollBy!=='function')return;
  scrollToBottom();
  let reserve=0,dockHeight=0;      /* the room the page's own sticky bar takes at the top (its scroll padding), and the height of the message box where it is stuck over the page */
  try{
    const style=typeof window.getComputedStyle==='function'?window.getComputedStyle:null;
    if(style&&document.documentElement)reserve=parseFloat(style(document.documentElement).scrollPaddingBlockStart)||0;
    const dock=$('compose-area');
    if(style&&dock&&style(dock).position==='sticky')dockHeight=dock.getBoundingClientRect().height;
  }catch(error){reserve=0;dockHeight=0;}
  const view=window.innerHeight||0;if(!view)return;
  const top=reserve+8,bottom=view-dockHeight-12,box=card.getBoundingClientRect();
  let move=0;
  if(box.height>bottom-top)move=box.top-top;      /* taller than the room: its top, with the heading and the first controls, shows (scrollIntoView was not used: with the thread as a scrolling box in between it did not stop above the message box) */
  else if(box.bottom>bottom)move=box.bottom-bottom;
  else if(box.top<top)move=box.top-top;
  if(Math.abs(move)>=1)window.scrollBy({top:move,left:0,behavior:'auto'});
}
function drawEndedRequest(){
  const notice=endedRequestNotice();
  const line=$('state');if(!line||!line.textContent||line.textContent.startsWith('Project loaded'))setText('state',projectLoadedWords());
  if(notice){P.endedNotice=notice;setText('project-status',notice);}
  else if(P.endedNotice){const node=$('project-status');if(node&&node.textContent===P.endedNotice)node.textContent='';P.endedNotice='';}
}
/* ---- FC-32.1b (D-093): what the project was started on, when the controller recorded it.  The controller sends the label of a repository group only to a reader who may see that group; anyone else
   gets "A repository group" and no name, and this line then does not name one.  Set as text. */
const HIDDEN_GROUP='A repository group';
function drawSubject(project){
  const line=$('project-subject');if(!line)return;
  const subject=project&&project.subject;
  let words='';
  if(subject&&typeof subject==='object'&&typeof subject.label==='string'&&subject.label){
    if(subject.kind==='group')words=subject.label===HIDDEN_GROUP?'Started on a repository group.':'Started on the repository group "'+subject.label+'".';
    else if(subject.kind==='repository')words='Started on the repository '+subject.label+'.';
    else if(subject.kind==='new')words='Started as a new project named "'+subject.label+'".';
  }
  const other='To start work on another folder, open New project in the menu. The folder choice is on that screen.';      /* issue 193: inside a project, say where the folder choice is */
  line.textContent=words?words+' '+other:other;line.hidden=false;
}
/* ---- FC-32.1a (D-092): who is in the project.  Every member sees the names and roles the controller sends (set as text); a project with more than one member says "Shared"; the owner has a Share button
   that opens the sharing window (sidebar.js).  An archived project says it is read-only. */
function drawPeople(project){
  const people=Array.isArray(project.members)?project.members.filter(item=>item&&typeof item==='object'&&typeof item.role==='string'):[];
  const count=people.length>1?people.length:(Number(project.member_count)>1?Math.floor(Number(project.member_count)):0);
  const shared=$('project-shared');if(shared)shared.hidden=!count;
  const sharedCount=$('project-shared-count');if(sharedCount){sharedCount.hidden=!count;sharedCount.textContent=count?'Shared with '+count+' people':'';}      /* FC-31.7c: one quiet line under the name */
  const line=$('project-members');
  if(line){
    line.hidden=!people.length;
    line.textContent=people.length?'People in this project: '+people.map(item=>String(item.name||item.member_id||'Someone')+' ('+String(ROLE_WORDS[item.role]||item.role).toLowerCase()+')').join(', ')+'.':'';
  }
  const note=$('project-archived-note');
  if(note){note.hidden=project.state!=='ARCHIVED';note.textContent=project.state==='ARCHIVED'?'This project is archived. It is read-only: you can read it, but nothing new starts and no message can be sent. '+(isOwnerLike()?'Select Unarchive to work in it again.':'Ask the owner to unarchive it.'):'';}
}
/* ---- FC-31.2 (D-090): Pause, Resume, End and Continue, in the project header.  Each is shown for the states it applies to and disabled, with the reason, when this sign-in or role may not use it; the
   controller judges every one again. */
function controlGate(need){
  if(!canSend())return 'This sign-in can read this project but not change it. Sign in with an account that may send work, or use a token with that permission.';
  const role=roleOf();
  if(need==='owner'&&!isOwnerLike())return 'Only the owner of this project can do this. Ask the owner.';
  if(need==='edit'&&!(isOwnerLike()||role==='collaborator'))return 'Viewers can read this project but not change it. Ask the owner for the collaborator role.';
  return '';
}
function drawControls(){
  const box=$('project-controls');if(!box||!P.project)return;
  const state=P.project.state,paused=projectPaused();
  const rows=[['ctl-pause',state==='ACTIVE'&&!paused,'edit'],['ctl-resume',state==='ACTIVE'||(paused&&state!=='DELETED'&&state!=='ARCHIVED'),'edit'],['ctl-end',state==='ACTIVE'||state==='COMPLETED','owner'],['ctl-continue',state==='ENDED','owner'],
    ['ctl-unarchive',state==='ARCHIVED'&&isOwnerLike(),'owner'],['ctl-share',state!=='DELETED'&&isOwnerLike(),'owner']];      /* (FC-32.1a: Unarchive for an archived project; Share for the owner) */
  const why=[];
  rows.forEach(([id,shown,need])=>{
    const node=$(id);if(!node)return;
    let reason=shown?controlGate(need):'';
    if(id==='ctl-resume'&&shown&&!paused){      /* FC-31.7c: Resume is shown but cannot be used while the project is not paused; the reason is its own description, not the shared note */
      node.hidden=false;node.disabled=true;
      const why2=$('ctl-resume-reason');if(why2){why2.textContent='The project is not paused.';why2.hidden=false;}
      return;
    }
    if(id==='ctl-resume'){const why2=$('ctl-resume-reason');if(why2){why2.textContent='';why2.hidden=true;}}
    node.hidden=!shown;node.disabled=shown&&!!reason;
    if(shown&&reason&&why.indexOf(reason)<0)why.push(reason);
  });
  box.hidden=!rows.some(row=>row[1]);
  const note=$('project-controls-note');
  if(note){note.hidden=!why.length;note.textContent=why.join(' ');}
  const status=$('project-pause-note');
  if(status){
    const info=P.project.pause;
    status.hidden=!(paused&&state==='ACTIVE');
    status.textContent=paused?'This project is paused'+(info&&info.since?' since '+stampWords(info.since,true):'')+'. Nothing new in it starts; steps that were already running finish, and nothing was canceled.'+(info&&info.reason?' Reason given: '+info.reason:''):'';
  }
}
function unfinishedRequests(){return (P.project&&Array.isArray(P.project.requests)?P.project.requests:[]).filter(item=>item&&item.state&&!FINISHED.has(item.state)).length;}
function stateProblem(want,facts){
  if(facts&&facts.exists===false)return 'This project could not be found, so nothing was changed.';
  const state=facts&&facts.state;
  if(want==='active'&&state&&state!=='ACTIVE')return 'This project is no longer active, so nothing was changed. The page was out of date; refresh it and look again.';
  if(want==='endable'&&state&&state!=='ACTIVE'&&state!=='COMPLETED')return 'This project is not active, so it cannot be ended. Nothing was changed.';
  if(want==='ended'&&state&&state!=='ENDED'&&state!=='COMPLETED')return 'This project is not ended, so there is nothing to continue. Nothing was changed.';
  if(want==='archived'&&state&&state!=='ARCHIVED')return 'This project is not archived, so there is nothing to unarchive. Nothing was changed.';
  return null;
}
function openControl(kind,trigger){
  const project=P.project;if(!project)return;
  const facts=[['Project',String(project.name||'')]];
  const base={trigger:trigger,target:PV.id,params:{}};
  if(kind==='pause')openSheet(Object.assign(base,{title:'Pause this project',intro:'Nothing new in this project starts until you resume it: no step of any of its work, and none of its queued messages. A step that is running finishes its current step. Nothing is canceled and nothing is lost. A step you held yourself stays held.',
    facts:facts,intent:'work_project.pause',confirmLabel:'Pause the project',needsReason:true,reasonOptional:true,inputLabel:'Why are you pausing it? (optional; shown in the conversation and kept in the audit record)',
    verify:f=>stateProblem('active',f)}));
  else if(kind==='resume')openSheet(Object.assign(base,{title:'Resume this project',intro:'The steps of this project start again as they would have. A step you held yourself stays held until you release it.',
    facts:facts,intent:'work_project.resume',confirmLabel:'Resume the project',verify:f=>f&&f.exists===false?stateProblem('active',f):null}));
  else if(kind==='end'){
    const open=unfinishedRequests(),queued=Math.max(0,Math.floor(Number(project.queued_instructions)||0));
    openSheet(Object.assign(base,{title:'End this project',intro:'Ending stops the work in this project: every step and request that has not finished is canceled (its worktree and anything it already produced are kept; nothing is deleted), the queued messages are withdrawn, the questions waiting for an answer are closed without being answered, and the project is marked Ended. This is a cancellation, not a failure. You can continue the project later, but canceled work does not restart by itself.',
      facts:facts.concat([['Requests not finished',String(open)],['Queued messages that will be withdrawn',String(queued)]]),intent:'work_project.end',confirmLabel:'End the project',needsReason:true,
      inputLabel:'Why are you ending it? (required; shown in the conversation and kept in the audit record)',inputRequired:'Please say why you are ending this project. A reason is required.',verify:f=>stateProblem('endable',f)}));
  }else if(kind==='unarchive')openSheet(Object.assign(base,{title:'Unarchive this project',intro:'The project goes back to the state it had before it was archived, and you can work in it again.',
    facts:facts,intent:'work_project.unarchive',confirmLabel:'Unarchive the project',verify:f=>stateProblem('archived',f)}));
  else if(kind==='share'){
    const sidebar=window.ForgeSidebar;
    if(sidebar&&typeof sidebar.share==='function')sidebar.share(PV.id,trigger);
    else said('The sharing window did not load. Reload the page and try again.');
  }else openSheet(Object.assign(base,{title:'Continue this project',intro:'The project becomes active again. Work that was canceled does not restart by itself; send a message to ask for it again.',
    facts:facts,intent:'work_project.continue',confirmLabel:'Continue the project',verify:f=>stateProblem('ended',f)}));
}
function endNotComplete(result){
  const state=ACT.sheet;if(!state)return;
  const box=$('sheet-body');clear(box);
  const failed=(Array.isArray(result.outcomes)?result.outcomes:[]).filter(item=>item&&item.outcome==='NOT_STOPPED');
  const stopped=(Array.isArray(result.outcomes)?result.outcomes:[]).filter(item=>item&&item.outcome==='STOPPED');
  factRows(box,[['Stopped',String(Number(result.stopped)||stopped.length)],['Could not be stopped',String(Number(result.could_not_stop)||failed.length)]]);
  listLines(box,'Could not be stopped',failed.map(item=>(item.kind==='request'?'A request: ':'A step: ')+String(item.reason||'no reason was given')));
  const details=el('details','tech');details.append(el('summary','','Technical details'));
  failed.forEach(item=>details.append(el('p','quiet',(item.kind==='request'?'Request ':'Step ')+String(item.id))));
  if(failed.length)box.append(details);
  sheetError(String(result.message||'The project was not ended because some items could not be stopped.'));
  state.key=randomKey();      /* the next try is a new request: the same key would only replay this answer */
  $('sheet-confirm').textContent='End again';$('sheet-confirm').disabled=false;
  said('Some items could not be stopped, so the project was not ended. What was stopped stays stopped.');
  load();
}
async function readProject(){
  const result=await readJson(projectBase());
  if(notController(result)){setText('thread-note',result.body.message);return false;}      /* (R22-READ-REFUSALS) */
  if(result.status===404){showMissing();return false;}
  if(result.status===401)askForToken('This controller no longer accepts the saved access token. Enter a new one.');      /* FC-37.6c2 (D-113): the page is veiled while the credential is refused, so the form must be there */
  if(result.status===401||result.status===403){
    setText('thread-note','This sign-in cannot read this project. Sign in with an account that is a member of it, or enter a token with the read scope.');setText('state','This sign-in cannot read this project.');return false;      /* (FC-37.6c2: the page head says it too, since a refused sign-in veils the project view) */
  }
  if(!result.ok||!result.body||typeof result.body.work_project!=='object'||!result.body.work_project)throw new Error('project unusable');
  P.project=result.body.work_project;
  P.activeId=typeof P.project.active_request_id==='string'?P.project.active_request_id:'';
  drawHeader();
  drawPending();
  return true;
}
async function readInstructions(){
  const result=await readJson(projectBase()+'/instructions');
  if(!result.ok||!result.body||!Array.isArray(result.body.instructions))throw new Error('instructions unusable');
  P.instructions=result.body.instructions.filter(item=>item&&typeof item==='object'&&typeof item.instruction_id==='string');
  P.instructionsAsked=true;
}
async function readPreference(){
  try{
    const result=await readJson('/api/v1/preferences');
    const value=result.ok&&result.body&&result.body.preferences?result.body.preferences['work.submit_default']:null;
    if(value==='queue'||value==='steer'){P.pref=value;P.prefKnown=true;if(!P.modeTouched)P.mode=value;return;}
  }catch(error){}
  P.prefKnown=false;if(!P.modeTouched)P.mode='queue';
}

/* ---- the thread ---- */
/* RC-ANSWER-IN-THREAD: the answer of a question is its own message, written by the answerer ("answer" or "answer:<connection id>").  Its words are a model's, so they are drawn as text only: a small
   Markdown subset (paragraphs, "-" lists, numbered lists, fenced code, inline code) is built with createElement and textContent, and nothing is ever parsed as markup. */
function isAnswer(message){const author=String(message&&message.author||'');return author==='answer'||author.indexOf('answer:')===0;}
function answerInline(target,line){
  const text=String(line),pattern=/\x60([^\x60]+)\x60/g;let from=0,found;      /* a backtick with no partner stays a backtick; the regexes here write it as \x60, so no backtick in the code can be read as the start of a template string */
  while((found=pattern.exec(text))!==null){
    if(found.index>from)target.append(document.createTextNode(text.slice(from,found.index)));
    target.append(el('code','',found[1]));from=found.index+found[0].length;
  }
  if(from<text.length)target.append(document.createTextNode(text.slice(from)));
}
function answerBody(text){
  const box=el('div','msg-body answer-body');const lines=String(text||'').replace(/\r\n?/g,'\n').split('\n');
  let paragraph=[],list=null,fence=null;
  const endParagraph=()=>{if(paragraph.length){const node=el('p','answer-p');answerInline(node,paragraph.join(' '));box.append(node);}paragraph=[];};
  const endList=()=>{list=null;};
  lines.forEach(line=>{
    if(fence){
      if(/^\s*\x60{3}\s*$/.test(line)){const pre=el('pre','answer-code');pre.append(el('code','',fence.join('\n')));box.append(pre);fence=null;}
      else fence.push(line);
      return;
    }
    if(/^\s*\x60{3}/.test(line)){endParagraph();endList();fence=[];return;}
    const bullet=/^\s*-\s+(.*)$/.exec(line),number=/^\s*\d{1,9}[.)]\s+(.*)$/.exec(line);
    if(bullet||number){
      endParagraph();const tag=bullet?'ul':'ol';
      if(!list||list.tag!==tag){const node=el(tag,'answer-list');box.append(node);list={tag:tag,node:node};}
      const item=el('li');answerInline(item,(bullet||number)[1]);list.node.append(item);return;
    }
    if(!line.trim()){endParagraph();endList();return;}
    endList();paragraph.push(line.trim());
  });
  if(fence){const pre=el('pre','answer-code');pre.append(el('code','',fence.join('\n')));box.append(pre);}      /* an unclosed fence runs to the end */
  endParagraph();
  return box;
}
function authorWords(message){
  const author=String(message.author||'');
  if(message.kind==='controller'||message.kind==='controller_explained'||author==='controller')return 'The controller';
  if(isAnswer(message))return 'The answerer';
  if(author.indexOf('agent:')===0||message.model_text)return 'An agent';
  if(author.indexOf('person:')===0)return meMatches(author.slice(7))?'You':'A person';
  return 'The controller';
}
function sentenceWords(words,field){const door=window.ForgeShell;return door&&typeof door.sentenceTime==="function"?door.sentenceTime(words,field):words;}      /* FC-31.6g3 (D-129): the UTC time inside a controller sentence, in the viewer's zone; a missing shell keeps the words */
function stampWords(value,exact){      /* FC-31.6g2 (D-129): the shell's one clock, in the viewer's time zone; a cell or a label before a value uses the default form, a time inside a sentence passes exact; missing or unreadable keeps its own words */
  const door=window.ForgeShell;const read=door&&typeof door.when==='function'?door.when(value,{exact:exact===true}):null;
  return read===null?String(value||''):read;
}
function reviewLinkFor(requestId){
  const found=ACT.requests.find(view=>view&&view.request_id===requestId);
  return found&&found.review&&found.review.available&&typeof found.review.url==='string'&&/^\/review\/rq-[0-9a-f]{16}$/.test(found.review.url)?found.review.url:'';
}
const MESSAGE_ID=/^m-[0-9a-f]{16}$/;
function messagePath(message){return '/work/'+PV.id+'/'+String(message.message_id);}
/* FC-31.2: "Copy link" gives the path of one message.  The link is a path (never a fragment); opening it asks for the thread around that message. */
function copyLink(message){
  let full=messagePath(message);try{if(window.location&&window.location.origin)full=window.location.origin+full;}catch(error){}
  const clip=window.navigator&&window.navigator.clipboard;
  const shown=()=>setText('project-status','Copy this link to the message: '+full);
  if(clip&&typeof clip.writeText==='function'){try{clip.writeText(full).then(()=>setText('project-status','The link to this message was copied.'),shown);}catch(error){shown();}}
  else shown();
}
function messageNode(message){
  const kind=String(message.kind||'event');
  const group=kind==='operator'?'person':kind==='decision'||kind==='decision_answer'?'decision':isAnswer(message)?'controller':kind==='event'?'event':'controller';      /* an answer is read as a message, not as a centered event line */
  const node=el('article','msg msg-'+group+(isAnswer(message)?' msg-answer':''));node.dataset.seq=String(message.seq);node.tabIndex=-1;
  const linkable=MESSAGE_ID.test(String(message.message_id||''));
  if(linkable){node.id=message.message_id;node.dataset.message=message.message_id;}      /* a link to the message lands on this element */
  const meta=el('div','msg-meta');
  meta.append(el('span','msg-author',authorWords(message)));
  const refs=message.refs&&typeof message.refs==='object'?message.refs:{};
  const answer=isAnswer(message);
  if(message.model_text)meta.append(el('span','msg-agent','Agent text'));
  if(answer){      /* the connection and the model that wrote it, when the record names them */
    if(typeof refs.endpoint==='string'&&refs.endpoint)meta.append(el('span','msg-agent','Connection: '+refs.endpoint));
    if(typeof refs.model==='string'&&refs.model)meta.append(el('span','msg-agent','Model: '+refs.model));
  }
  if(linkable)meta.append(button('Copy link','secondary small msg-copy',()=>copyLink(message),'Copy the link to this message from '+authorWords(message)+', '+stampWords(message.created_at,true)));      /* (shown after the time by the stylesheet) */
  const when=el('time','msg-time',stampWords(message.created_at));when.setAttribute('datetime',String(message.created_at||''));meta.append(when);
  node.append(meta,answer?answerBody(message.body):el('p','msg-body',String(message.body||'')));
  if(answer&&refs.truncated==='yes')node.append(el('p','quiet answer-cut','The model cut this answer short, so the end may be missing.'));
  if(Array.isArray(message.attachments)&&message.attachments.length)node.append(attachmentList(message.attachments));      /* FC-32.3: name, size, whether its text was read, and a download */
  const review=typeof refs.request==='string'?reviewLinkFor(refs.request):'';
  if(review){const link=el('a','msg-link','Open the review');link.setAttribute('href',review);node.append(link);}
  if(refs.stopped_step==='yes'&&typeof refs.task==='string'&&/^[A-Za-z0-9._:-]{1,120}$/.test(refs.task)){      /* RC-RUNNER-EXIT: a step that waits for a person offers its two ways forward on the line itself */
    const task={task_id:refs.task,display_name:'this step'};const buttons=el('div','buttons');
    if(allowed('task.retry_with_directions'))buttons.append(button('Retry with directions','secondary',b=>openSheet({trigger:b,title:'Retry with directions',intro:'Starts another attempt with your directions. Nothing already produced is deleted.',
      facts:[['Step',text(message.body)]],intent:'task.retry_with_directions',target:String(task.task_id),params:{},confirmLabel:'Retry with directions',needsDirections:true}),'Retry this step with directions'));
    if(allowed('task.cancel'))buttons.append(button('Cancel the step','secondary',b=>openSheet({trigger:b,title:'Cancel the step',intro:'Cancels the step. Its worktree and any result already produced are kept; nothing is deleted.',
      facts:[['Step',text(message.body)]],intent:'task.cancel',target:String(task.task_id),params:{},confirmLabel:'Cancel the step',needsReason:true,inputLabel:CANCEL_WHY_LABEL,inputRequired:CANCEL_WHY_REQUIRED}),'Cancel this step'));
    if(buttons.childNodes.length)node.append(buttons);
  }
  if(kind==='decision'&&typeof refs.decision==='string'&&/^dc-[0-9a-f]{16}$/.test(refs.decision)){      /* FC-31.2: the question is answered here, in the conversation */
    const holder=el('div','decision-card');holder.dataset.decision=refs.decision;node.append(holder);
    P.cards.set(refs.decision,holder);drawCard(holder);
  }
  return node;
}
/* ---- FC-31.2: decision cards.  The controller's list (GET /api/v1/decisions?work_project_id=) says which question is pending and what its options are; an answer is decision.answer through the
   confirmation sheet, with the digest the controller gave.  An answered, settled or expired question shows its outcome and no buttons. */
const DECISION_OUTCOME={ANSWERED:'Answered. The answer is in the conversation.',APPLIED:'Answered. The answer is in the conversation.',SUPERSEDED:'Closed another way, so it needs no answer.',EXPIRED:'Expired before anyone answered it.'};
const DECISION_ACTION_WORDS={'work.confirm':'This confirms the plan, so its work starts as planned.','work.discard':'This discards the plan. Nothing is started.',
  'request.allow_cloud':'This allows cloud access for this request only. The request and its pictures may then be sent to a cloud route (secrets are removed from text first), and planning goes on. You can stop cloud use for the request later.',
  'request.continue_without_analysis':'Planning goes on with the text that could be read here. Pictures, and files that could not be read as text, are not analyzed and nothing is sent to the cloud. The files stay attached.'};
function answerGate(){
  if(!P.project)return 'Loading this project…';
  if(!canSend())return 'This sign-in can read this question but not answer it. Sign in with an account that may send work, or use a token with that permission.';
  if(roleOf()==='viewer')return 'You are a viewer in this project, so you can read this question but not answer it. Ask the owner for the collaborator role.';
  return '';
}
/* FC-31.7b: a pending question is a radio group and a direct "Send answer".  Nothing is chosen for the person: Send answer stays off until an option is picked, and the Recommended pill only marks the advised
   one.  "Other" is offered when the controller allows typed answers for this question and this reader (text_answer), with its reason when it does not.  The selection and the words are kept here per question,
   so a redraw (a refresh, a poll) never loses them.  The answer is decision.answer with the digest the controller gave; one idempotency key belongs to one submission and is kept until the controller gives a
   definitive answer: the same choice and words sent again reuse it, a changed answer gets a new one.  The controller judges role and authority again.  Option words and the question are set as text only. */
const CARD_STATE=new Map();
const CARD_TEXT_MAX=8000;
function cardState(id){let st=CARD_STATE.get(id);if(!st){st={choice:'',text:'',error:'',busy:false,done:false,pending:null};CARD_STATE.set(id,st);}return st;}
function optionWords(option){const given=option&&typeof option.description==='string'?option.description.trim():'';return given||DECISION_ACTION_WORDS[option&&option.action]||'';}
function cardOptions(found){
  const rows=[];
  if(found.recommended&&found.recommended.label)rows.push({choice:'recommended',label:String(found.recommended.label),words:optionWords(found.recommended),pill:'Recommended',tone:'ok',action:String(found.recommended.action||'')});
  if(found.alternative&&found.alternative.label)rows.push({choice:'alternative',label:String(found.alternative.label),words:optionWords(found.alternative),pill:'Alternative',tone:'',action:String(found.alternative.action||'')});
  if(found.allows_text&&found.typed_answer!==false){
    const asked=found.text_answer&&typeof found.text_answer==='object'?found.text_answer:null;
    const refused=!!asked&&asked.allowed===false;
    rows.push({choice:'other',label:'Other',words:'Write your own answer.',pill:'',tone:'',refused:refused,
      why:refused?'You cannot answer this question in your own words: '+String(asked.why||'The controller did not say why.'):''});
  }
  return rows;
}
/* RC-ANSWER-IN-THREAD (issue 182): the card of a plan shows the plan.  The controller's plan (GET /api/v1/work-plans/<id>) is read again each time the decisions are read.  Confirm is offered only for a plan that
   was read, is READY and has not expired; a plan the reader may not read (a 404), one that could not be read, and one that is not READY are told as such, and Discard stays.  Everything is drawn as text. */
const PLAN_REF=/^wp-[0-9a-f]{16}$/;
const PLAN_SHOWN=5;
async function readPlans(list){
  const refs=[...new Set(list.filter(item=>item&&item.state==='PENDING'&&item.source==='plan_confirmation'&&PLAN_REF.test(String(item.source_ref||''))).map(item=>String(item.source_ref)))];
  const next=new Map();
  await Promise.all(refs.map(async ref=>{
    try{const result=await readJson('/api/v1/work-plans/'+encodeURIComponent(ref));const plan=result.ok&&result.body&&result.body.plan&&typeof result.body.plan==='object'?result.body.plan:null;next.set(ref,{status:result.status,plan:plan});}
    catch(error){next.set(ref,{status:0,plan:null});}
  }));
  P.plans=next;
}
function planState(found){
  const ref=String(found.source_ref||'');
  if(!PLAN_REF.test(ref))return {kind:'unreadable'};
  const got=P.plans.get(ref);
  if(!got)return {kind:'reading'};
  const plan=got.plan;
  if(!plan||got.status!==200)return {kind:'unreadable'};
  const gone=Date.parse(String(plan.expires_at||''));
  if(plan.status==='EXPIRED'||(plan.status==='READY'&&!isNaN(gone)&&gone<=Date.now()))return {kind:'expired',plan:plan};
  if(plan.status!=='READY'||!plan.view||typeof plan.view!=='object'||Array.isArray(plan.view))return {kind:'unreadable'};
  return {kind:'ready',plan:plan};
}
function planLine(label,value){const line=el('p','plan-line');line.append(el('span','plan-label',label));line.append(document.createTextNode(' '+String(value)));return line;}
function planWords(list){return (Array.isArray(list)?list:[]).map(item=>String(item)).filter(item=>item.trim());}
/* a list shows its first five; a button shows the rest, with their count */
function planList(label,items,draw,noun){
  const part=el('div','plan-part');part.append(el('p','plan-label',label));
  const list=el('ul','plan-list');const rest=[];
  items.forEach((item,index)=>{const row=draw(item);if(index>=PLAN_SHOWN){row.hidden=true;rest.push(row);}list.append(row);});
  part.append(list);
  if(rest.length){
    const more=button('Show '+rest.length+' more','secondary small plan-more',()=>{rest.forEach(row=>{row.hidden=false;});more.remove();},'Show the other '+rest.length+' '+noun);
    part.append(more);
  }
  return part;
}
function planTasks(view){
  const tasks=(Array.isArray(view.tasks)?view.tasks:[]).filter(task=>task&&typeof task==='object');
  const names={};tasks.forEach(task=>{names[String(task.repository_id||'')+'\n'+String(task.node_id||'')]=String(task.title||task.node_id||'A task');});
  return planList('Tasks ('+(Number(view.task_count)||tasks.length)+'):',tasks,task=>{
    const row=el('li','plan-task');
    row.append(el('span','plan-task-title',String(task.title||task.node_id||'A task')+(task.repository_id?' ('+String(task.repository_id)+')':'')));
    const waits=planWords(task.depends_on).map(node=>names[String(task.repository_id||'')+'\n'+node]||node);
    let words=waits.length?'Waits for '+waits.join(', ')+'.':'Can start right away.';
    if(Array.isArray(task.writes))words+=task.writes.length?' May change '+planWords(task.writes).join(', ')+'.':' Changes no files.';
    row.append(el('span','quiet plan-task-words',' '+words));
    return row;
  },'tasks');
}
function planBlock(state){
  const box=el('div','plan-block');
  if(state.kind==='reading'){box.append(el('p','quiet plan-note','Reading the plan…'));return box;}
  if(state.kind==='unreadable'){box.append(el('p','plan-note','The plan could not be read, so it cannot be confirmed here. You can still discard it.'));return box;}
  const plan=state.plan,view=state.kind==='ready'?plan.view:{};
  box.append(el('strong','plan-title','The plan'));
  if(state.kind==='expired'){
    const past=Date.parse(String(plan.expires_at||''));
    box.append(el('p','plan-note',!isNaN(past)&&past<=Date.now()?'This plan expired at '+stampWords(plan.expires_at,true)+', so it cannot be confirmed. Discard it and ask for the work again.':'This plan has expired, so it cannot be confirmed. Discard it and ask for the work again.'));
    return box;
  }
  if(view.goal)box.append(planLine('Goal:',view.goal));
  const repos=planWords(view.repositories);
  if(repos.length)box.append(planLine(repos.length>1?'Repositories:':'Repository:',repos.join(', ')));
  if(view.risk||plan.risk)box.append(planLine('Risk:',view.risk||plan.risk));
  box.append(planTasks(view));
  const checks=planWords(view.checks);
  if(checks.length)box.append(planList('Checks:',checks,item=>el('li','plan-item',item),'checks'));
  else box.append(planLine('Checks:','none listed.'));
  const caps=planWords(view.capabilities);
  if(caps.length)box.append(planList('Capabilities it needs:',caps,item=>el('li','plan-item',item),'capabilities'));
  const assessed=planWords(view.assessments);
  if(assessed.length)box.append(planList('Assessments after verification:',assessed,item=>el('li','plan-item',item),'assessments'));
  const notes=planWords(view.notes);
  if(notes.length)box.append(planList('What the controller did while planning:',notes,item=>el('li','plan-item',item),'notes'));
  if(view.dispatch)box.append(planLine('What confirming does:',view.dispatch));
  if(plan.expires_at)box.append(planLine('Expires:',stampWords(plan.expires_at,true)));
  else if(Number(view.expires_in_minutes)>0)box.append(planLine('Expires:',Number(view.expires_in_minutes)+' minutes after the plan was made.'));
  return box;
}
function drawCard(holder){
  const id=holder.dataset.decision;const found=P.decisions[id];
  const plain=()=>{holder.replaceChildren();delete holder.dataset.sig;delete holder.dataset.form;};
  if(!found){plain();holder.append(el('p','quiet card-state',P.decisionsAsked?'The state of this question could not be read.':'Reading this question…'));return;}
  if(found.state!=='PENDING'){CARD_STATE.delete(id);plain();holder.append(el('p','card-state',DECISION_OUTCOME[found.state]||'This question is settled.'));return;}
  if(found.source==='directory_access'){plain();drawDirectoryCard(holder,found);return;}
  const blocked=answerGate();
  if(blocked){plain();holder.append(el('p','card-state','Waiting for an answer.'));holder.append(el('p','quiet card-why',blocked));return;}
  const planned=found.source==='plan_confirmation'?planState(found):null;
  const options=cardOptions(found).filter(item=>!(planned&&planned.kind!=='ready'&&item.action==='work.confirm'));      /* no Confirm for a plan that was not read, is not READY or has expired */
  const sig=JSON.stringify([found.prompt,found.blocks,options,found.decision_id,planned]);
  if(holder.dataset.sig===sig&&holder.firstChild)return;      /* nothing the card shows changed: leave it alone, so a poll never takes the focus or the typed words away */
  const st=cardState(id);
  if(st.choice&&!options.some(item=>item.choice===st.choice&&!item.refused)){st.choice='';st.pending=null;}
  plain();holder.dataset.sig=sig;holder.dataset.form='radio';
  const head=el('div','card-head');head.append(el('strong','card-title','Decision needed'),el('span','pill','Waiting for an answer'));holder.append(head);
  if(planned)holder.append(planBlock(planned));
  if(!options.length){holder.append(el('p','quiet card-why','This question has no answer to choose here. The controller offered none.'));return;}
  const group=el('fieldset','card-options');group.append(el('legend','card-prompt',String(found.prompt||'')));
  if(Array.isArray(found.blocks)&&found.blocks.length)group.append(el('p','quiet card-blocks','A step waits for this answer.'));
  const ui={rows:{},box:null,area:null,note:null};
  const name='answer-'+id;
  options.forEach(item=>{
    const label=el('label','card-option');label.dataset.choice=item.choice;
    const radio=el('input');radio.type='radio';radio.name=name;radio.value=item.choice;radio.disabled=!!item.refused;
    const labelId='opt-'+id+'-'+item.choice+'-l',wordsId='opt-'+id+'-'+item.choice+'-d';
    const body=el('span','opt-body');const top=el('span','opt-head');const text=el('span','opt-label',item.label);text.id=labelId;top.append(text);
    if(item.pill)top.append(el('span','pill'+(item.tone?' '+item.tone:''),item.pill));
    body.append(top);
    const words=item.refused?item.why:item.words;
    if(words){const line=el('span','opt-desc',words);line.id=wordsId;body.append(line);radio.setAttribute('aria-describedby',wordsId);}
    radio.setAttribute('aria-labelledby',labelId);
    if(item.refused)label.setAttribute('aria-disabled','true');
    label.append(radio,body);group.append(label);
    radio.addEventListener('change',()=>{if(!radio.checked)return;st.choice=item.choice;st.error='';sync();if(item.choice==='other'&&ui.area&&typeof ui.area.focus==='function')ui.area.focus();});
    ui.rows[item.choice]={label:label,radio:radio};
    if(item.choice==='other'&&!item.refused){
      const box=el('div','card-text');const areaId='text-'+id;
      const caption=el('label','card-text-label','Your answer (required, at most '+CARD_TEXT_MAX.toLocaleString('en-US')+' characters)');caption.setAttribute('for',areaId);
      const area=el('textarea');area.id=areaId;area.rows=4;area.maxLength=CARD_TEXT_MAX;area.required=true;area.setAttribute('aria-required','true');area.value=st.text;
      area.addEventListener('input',()=>{st.text=area.value;if(st.error){st.error='';sync();}});
      box.append(caption,area);ui.box=box;ui.area=area;group.append(box);
    }
  });
  holder.append(group);
  const actions=el('div','card-actions');
  const send=button('Send answer','',()=>sendCardAnswer(found,st,sync,ui));
  const note=el('p','quiet card-note','The agents continue as soon as you answer.');
  actions.append(send,note);holder.append(actions);
  const problem=el('p','card-error');problem.setAttribute('role','alert');problem.hidden=true;holder.append(problem);
  function sync(){
    Object.keys(ui.rows).forEach(choice=>{const row=ui.rows[choice];const on=st.choice===choice;row.radio.checked=on;row.label.className='card-option'+(on?' selected':'');});
    if(ui.box)ui.box.hidden=st.choice!=='other';
    send.disabled=!st.choice||st.busy||st.done;send.textContent=st.busy?'Sending…':st.done?'Answered':'Send answer';
    if(st.busy)send.setAttribute('aria-busy','true');else send.removeAttribute('aria-busy');
    problem.textContent=st.error||'';problem.hidden=!st.error;
  }
  sync();
}
async function sendCardAnswer(found,st,sync,ui){
  if(st.busy||st.done)return;
  const id=found.decision_id;const choice=st.choice;
  const refuse=(message,focus)=>{st.error=message;sync();if(focus&&typeof focus.focus==='function')focus.focus();};
  if(!choice){refuse('Choose an answer first. Nothing was sent.');return;}
  let words='';
  if(choice==='other'){
    words=String(st.text||'').trim();
    if(!words){refuse('Please write your answer. Nothing is sent without it.',ui.area);return;}
    if(words.length>CARD_TEXT_MAX){refuse('An answer can be at most '+CARD_TEXT_MAX.toLocaleString('en-US')+' characters; this one is '+words.length.toLocaleString('en-US')+'. Shorten it. Nothing was sent.',ui.area);return;}
  }
  const signature='decision.answer|'+id+'|'+choice+'|'+words;
  st.busy=true;st.error='';sync();
  try{
    let again=st.pending&&st.pending.signature===signature&&st.pending.epoch===answeredNow()?st.pending:null;      /* the same answer sent again is the same request; a changed one is a new request */
    if(!again){
      let reading;
      try{reading=await readJson('/api/v1/intents/precondition?type=decision.answer&target='+encodeURIComponent(id));}
      catch(error){st.error='The controller did not answer, so nothing was sent. Your choice is still here. Select Send answer to try again.';return;}
      if(notController(reading)){st.error=reading.body.message;return;}      /* (R22-READ-REFUSALS) */
      if(reading.status===401){askForToken('This controller no longer accepts the saved access token. Enter a new one.');st.error='This controller no longer accepts the saved access token, so nothing was sent. Enter a new token above, then select Send answer again.';return;}
      if(reading.status!==200||!reading.body||typeof reading.body.precondition_digest!=='string'){st.error=reading.status===403?'You are not allowed to answer this question, so nothing was sent. Ask a project owner for the collaborator role.':'The controller could not read the current state of this question, so nothing was sent. Your choice is still here. Select Send answer to try again.';return;}
      const facts=reading.body.facts;
      if(facts&&facts.state&&facts.state!=='PENDING'){st.error='This question was already answered or closed another way, so nothing was changed. The page was refreshed; look at it again.';st.pending=null;load();return;}
      again=st.pending={signature:signature,key:randomKey(),digest:reading.body.precondition_digest,epoch:answeredNow()};
    }
    const params=choice==='other'?{choice:'other',text:words}:{choice:choice};
    let result;
    try{result=await sendIntent(buildEnvelope('decision.answer',id,params,again.digest,again.key));}
    catch(error){      /* not known whether it arrived: the key stays, so the same choice and words go out again as the same request (within 15 minutes, until a reload) */
      st.error=unknown(error,'The controller did not answer, so it is not known whether your answer was recorded. Your choice is still here. Select Send answer again from this page (within 15 minutes, and until the page is reloaded) to send it as the same answer; after a reload, in another tab or later it may be recorded again, so look at the question first.');
      return;
    }
    const body=result.body||{};
    if(body.idempotent_replay===true){st.pending=null;said(body.message||REPLAY_WORDS);notifyProjectsChanged();load();return;}
    if(result.status===200&&body.outcome==='SUCCEEDED'){st.pending=null;st.done=true;said(DONE_WORDS['decision.answer']);notifyProjectsChanged();load();return;}
    const given=(body.error&&typeof body.error==='object'&&body.error.message)||body.message||'';
    if(result.status===412){st.pending=null;notifyProjectsChanged();st.error='This changed while you were looking, so nothing was sent. The screen was refreshed; look at it again before you decide.';said(st.error);load();return;}
    if(result.status===401&&!notController(result)){st.pending=null;askForToken('This controller no longer accepts the saved access token. Enter a new one.');st.error='This controller no longer accepts the saved access token, so nothing was sent. Enter a new token above, then select Send answer again.';return;}
    if(result.status===422){st.pending=null;st.error='The controller refused: '+(given||'it could not accept this answer.')+' Nothing was done.';load();return;}
    if(result.status<500)st.pending=null;      /* a refusal is definitive; a server error may or may not have been applied, so its key is kept for the same answer */
    st.error=given||('The request was not accepted (status '+result.status+'). Nothing was done.');
  }finally{st.busy=false;sync();}
}
function drawCards(){P.cards.forEach(holder=>drawCard(holder));}
/* ---- FC-32.2: a request to let agents read a directory.  The card names the directory and says what allowing means (read-only, everything under it); only the owner (or an administrator) is offered the two
   answers, anyone else reads the request and is told whose it is to answer.  The controller judges the role again when the answer is sent. */
const DIRECTORY_WORDS='Read-only, including everything under it. Agents of this project would be able to read these files. Steps that are already running are not given it; steps that start after it is allowed are.';
function directoryOf(found){const option=found&&found.recommended;return option&&typeof option.path==='string'?option.path:'';}
function drawDirectoryCard(holder,found){
  const where=directoryOf(found);
  holder.append(el('p','card-state','Waiting for the project\'s owner to answer.'));
  holder.append(el('p','card-directory','Directory: '+where));
  holder.append(el('p','quiet card-why',DIRECTORY_WORDS));
  const blocked=answerGate();
  if(blocked){holder.append(el('p','quiet card-why',blocked));return;}
  if(!isOwnerLike()){holder.append(el('p','quiet card-why','Only the project\'s owner or an administrator can allow this. You can read the request; ask the owner to answer it.'));return;}
  holder.append(drawDirectoryConsent(found));
  const row=el('div','buttons');
  row.append(button('Allow read-only access','',b=>answerDirectory(found,'recommended',b),'Allow agents to read '+where+', read-only'));
  row.append(button('Do not allow','secondary',b=>answerDirectory(found,'alternative',b),'Do not allow agents to read '+where));
  holder.append(row);
}
/* R54: the owner's Allow names the folder (prefilled with the controller's default) and may let managed machines use a copy.  Remote use is off until checked; memory only is offered only with it.
   What the owner chose is kept per question, so a poll that redraws the card keeps it. */
const DIRECTORY_NAME_HELP='Shown on step cards and stop messages in place of the folder\'s id. Up to 60 characters.';
const DIRECTORY_REMOTE_LABEL='Let managed machines use a copy';
const DIRECTORY_CONSENT='The managed machine that runs the step gets a read-only copy, deleted when the step\'s agent ends. If that machine crashes, loses power or is lost first, the copy can stay and ForgeCommand can\'t prove it\'s gone, so leave this off for files that must never leave this machine.';
const DIRECTORY_MEMORY_LABEL='Keep the copy in memory only';
const DIRECTORY_MEMORY_HELP='Erased if the machine loses power, unless it was written to swap. Each machine\'s card on the Admin page says whether its swap is encrypted. Steps may wait longer for such a machine.';
function directoryChoices(found){
  const st=cardState(found.decision_id);
  if(!st.folder)st.folder={name:typeof found.default_name==='string'?found.default_name:'',remote:false,memory:false};
  return st.folder;
}
function drawDirectoryConsent(found){
  const chosen=directoryChoices(found);const id=found.decision_id;
  const box=el('div','dir-choices');
  const nameId='dir-name-'+id,helpId='dir-name-help-'+id;
  const caption=el('label','card-text-label','Name');caption.setAttribute('for',nameId);
  const name=el('input');name.type='text';name.id=nameId;name.maxLength=60;name.value=chosen.name;name.setAttribute('aria-describedby',helpId);
  name.addEventListener('input',()=>{chosen.name=name.value;});
  const help=el('p','quiet card-why',DIRECTORY_NAME_HELP);help.id=helpId;
  const remoteLabel=el('label','card-option');const remote=el('input');remote.type='checkbox';remote.checked=chosen.remote;
  remoteLabel.append(remote,el('span','opt-label',DIRECTORY_REMOTE_LABEL));
  const consent=el('div','dir-consent');consent.append(el('p','card-why',DIRECTORY_CONSENT));
  const memoryBox=el('div','dir-memory');const memoryLabel=el('label','card-option');const memory=el('input');memory.type='checkbox';memory.checked=chosen.memory;
  memoryLabel.append(memory,el('span','opt-label',DIRECTORY_MEMORY_LABEL));memoryBox.append(memoryLabel,el('p','quiet card-why',DIRECTORY_MEMORY_HELP));
  const sync=()=>{consent.hidden=!chosen.remote;memoryBox.hidden=!chosen.remote;};
  remote.addEventListener('change',()=>{chosen.remote=!!remote.checked;sync();});
  memory.addEventListener('change',()=>{chosen.memory=!!memory.checked;});
  sync();
  box.append(caption,name,help,remoteLabel,consent,memoryBox);
  return box;
}
function answerDirectory(found,choice,trigger){
  const where=directoryOf(found);
  const verify=facts=>facts&&facts.state&&facts.state!=='PENDING'?'This question was already answered or closed another way, so nothing was changed. Refresh the page to see what happened.':null;
  const allow=choice==='recommended';
  let facts=[['Directory',where],['Access','Read-only, including everything under it']];
  const params={choice:choice};
  if(allow){
    const chosen=directoryChoices(found);const name=String(chosen.name||'').trim();
    facts=[];
    if(name){params.grant_name=name;facts.push(['Name',name]);}
    params.remote_ok=!!chosen.remote;params.require_memory=!!(chosen.remote&&chosen.memory);
    facts.push(['Managed machines',chosen.remote?(params.require_memory?'May use a copy, kept in memory only':'May use a copy'):'Only this machine reads it']);
    facts.push(['Directory',where]);
  }
  openSheet({trigger:trigger,title:allow?'Allow agents to read this directory':'Do not allow this directory',
    intro:allow?'':'Nothing is shared and the request is closed. Anyone can ask again.',
    notes:allow?['Read-only, including everything under it. Steps already running don\'t get it.']:[],
    facts:facts,intent:'decision.answer',target:found.decision_id,params:params,confirmLabel:allow?'Allow read-only access':'Do not allow',verify:verify});
}
/* ---- FC-32.2: the directories of this project.  "Directories (N)" counts the live ones; the list says who allowed each and when; the owner can stop sharing one (a sheet with an optional reason), and a collaborator
   can ask for another.  Nothing here changes what an agent can read: the controller judges every request, answer and revoke again. */
async function readGrants(){
  try{
    const result=await readJson(projectBase()+'/grants');
    if(!result.ok||!result.body||!Array.isArray(result.body.live)||!Array.isArray(result.body.revoked))throw new Error('directories unusable');
    P.grants=result.body;
  }catch(error){P.grants=null;}
  P.grantsAsked=true;drawDirectories();
}
function drawDirectories(){
  const box=$('project-directories');if(!box)return;
  const data=P.grants,project=P.project;
  const live=data?data.live:[],revoked=data?data.revoked:[];
  const state=project?project.state:'';
  if(!data||!project||(!data.available&&!live.length&&!revoked.length)||state==='DELETED'){box.hidden=true;return;}
  box.hidden=false;
  setText('dirs-title','Directories ('+live.length+')');
  setText('dirs-sub',live.length?'Agents can read these, read-only':(data.available?'None shared':'Not available here'));
  const toggle=$('dirs-toggle');if(toggle)toggle.setAttribute('aria-expanded',P.dirsOpen?'true':'false');
  const detail=$('dirs-detail');if(detail)detail.hidden=!P.dirsOpen;
  const note=$('dirs-note');
  if(note)note.textContent=data.available?'Agents of this project can read these directories and everything under them, read-only. Nothing there can be changed. Steps already running keep reading a directory you stop sharing until they finish; the next step will not have it.':String(data.unavailable_reason||'No directory can be shared here.');
  const list=$('dirs-list');
  if(list){
    list.replaceChildren();
    live.forEach(item=>{
      const row=el('li','dirs-item');
      const named=typeof item.name==='string'&&item.name;
      row.append(el('span','dirs-path',named?item.name:String(item.path||'')));
      row.append(el('span','quiet',(named?String(item.path||'')+', ':'')+String(item.grant_id||'')+(item.remote_ok?'. A copy may leave this machine for a managed machine'+(item.require_memory?', kept in memory only.':'.'):'')));
      row.append(el('span','quiet','Allowed '+(item.granted_at?stampWords(item.granted_at,true):'')+' by '+String(item.granted_by||'someone')+'.'));
      addCopies(row,item);
      if(isOwnerLike()&&state!=='ARCHIVED'){
        const stop=button('Stop sharing','secondary',b=>openStopSharing(item,b),'Stop sharing '+String(item.path||''));
        stop.disabled=!canSend();row.append(stop);
      }
      list.append(row);
    });
    if(!live.length)list.append(el('li','quiet',data.available?'No directory is shared with this project.':'No directory is shared with this project.'));
  }
  const old=$('dirs-revoked'),oldTitle=$('dirs-revoked-title');
  if(old){
    old.replaceChildren();old.hidden=!revoked.length;if(oldTitle)oldTitle.hidden=!revoked.length;
    revoked.slice(0,20).forEach(item=>{
      const row=el('li','dirs-item');
      row.append(el('span','dirs-path',String(item.path||'')),el('span','quiet','Stopped '+(item.revoked_at?stampWords(item.revoked_at,true):'')+' by '+String(item.revoked_by||'someone')+(item.revoke_reason?'. Reason given: '+String(item.revoke_reason):'.')));
      addCopies(row,item);      /* (a copy outlives the stop: it may still be on a machine) */
      old.append(row);
    });
  }
  const ask=$('dirs-ask');
  if(ask){
    const may=data.available&&state!=='ARCHIVED'&&(isOwnerLike()||roleOf()==='collaborator');
    ask.hidden=!may;ask.disabled=!!controlGate('edit');
  }
}
function openStopSharing(item,trigger){
  const id=String(item.grant_id||'');
  openSheet({trigger:trigger,title:'Stop sharing this directory',intro:'Agents will no longer be given this directory in steps that start from now on. Steps that are already running keep reading it until they finish. Nothing is deleted.',
    facts:[['Directory',String(item.path||'')]],intent:'work_project.directory_revoke',target:PV.id,params:{grant_id:id},confirmLabel:'Stop sharing',needsReason:true,reasonOptional:true,
    inputLabel:'Why are you stopping it? (optional; kept in the audit record)',
    verify:facts=>facts&&Array.isArray(facts.live_grants)&&facts.live_grants.indexOf(id)<0?'This directory is no longer shared, so nothing was changed. Refresh the page to see its state.':null});
}
function copySize(bytes){
  const n=Number(bytes)||0;
  for(const [unit,step] of [['GiB',1073741824],['MiB',1048576],['KiB',1024]]){
    if(n>=step){const value=n/step;return (value>=10||value===Math.floor(value)?value.toFixed(0):value.toFixed(1))+' '+unit;}
  }
  return n+(n===1?' byte':' bytes');
}
function copyLine(copy){      /* RC-F2d (contract item 10): the machine by its name, then what is there, in what state and kept where */
  const name=String(copy.machine_name||copy.machine||'a machine'),files=Number(copy.files)||0;
  const kept=copy.storage||copy.storage_expected,odd=copy.storage&&copy.storage_expected&&copy.storage!==copy.storage_expected;
  const state={SENT:'sent, in use or just ended',UNCONFIRMED:'not confirmed removed',WRITTEN_OFF:'written off, may still be there'}[copy.state]||String(copy.state);
  let words='Copy on '+name+': '+files+(files===1?' file, ':' files, ')+copySize(copy.bytes)+', '+state+(kept?(kept==='disk'?', kept on disk':', kept in '+kept):'')+(odd?' (the controller expected '+copy.storage_expected+')':'')+'.';
  if(copy.state==='UNCONFIRMED')words+=' ForgeCommand can\'t remove it or confirm it is gone while that machine can\'t be reached.';
  if(copy.state==='UNCONFIRMED'&&copy.present===true)words+=' That machine has reported holding it, so it may still be there. Ask an administrator to remove it, or write it off.';
  if(copy.state==='SENT'&&copy.reported_state==='removing')words+=' The machine says it is removing it.';
  if(kept==='memory')words+=' It is erased if the machine lost power.';
  return words;
}
function addCopies(row,item){      /* RC-F2b (contract item 8): where a copy of this directory may still be; RC-F2d: a Write off button on a copy that is not confirmed removed */
  (item.copies||[]).forEach(copy=>{
    row.append(el('span','quiet',copyLine(copy)));
    if(copy.state==='UNCONFIRMED'&&isOwnerLike()&&P.project&&P.project.state!=='ARCHIVED'){
      const off=button('Write off','secondary',b=>openWriteOff(item,copy,b),'Write off the copy on '+String(copy.machine_name||copy.machine||'a machine'));
      off.disabled=!canSend();row.append(off);
    }
  });
}
function openWriteOff(item,copy,trigger){
  const name=String(copy.machine_name||copy.machine||'a machine');
  openSheet({trigger:trigger,title:'Write off this copy',intro:'Use this when you accept that the copy may never be confirmed gone, for example because the machine was lost. Nothing is removed from the machine. If the machine later confirms the copy gone, the record shows that too. Only the person who allowed this folder, or an administrator, can do this.',
    facts:[['Directory',String(item.path||'')],['Machine',name],['Copy',String(Number(copy.files)||0)+' files, '+copySize(copy.bytes)]],
    intent:'work_project.directory_copy_write_off',target:PV.id,params:{grant_id:String(item.grant_id||''),machine_id:String(copy.machine||''),job_id:String(copy.job_id||''),manifest_digest:String(copy.manifest_digest||'')},
    confirmLabel:'Write off',needsReason:true,inputLabel:'Why are you writing it off? (kept in the audit record with your name)',inputRequired:'Please say why. Nothing is written off without a reason.',maxLength:300,rows:3});
}
function openAskDirectory(trigger){
  openSheet({trigger:trigger,title:'Ask to share a directory',intro:'Agents of this project could read the directory you name and everything under it, read-only. Nothing is shared until the project\'s owner allows it. The path must be inside a folder your administrator allows for sharing.',
    facts:[['Project',String(P.project&&P.project.name||'')]],intent:'work_project.directory_request',target:PV.id,params:{},confirmLabel:'Ask',needsReason:true,reasonParam:'path',
    inputLabel:'Directory (the full path, for example /srv/example/data)',inputRequired:'Please write the full path of the directory. Nothing is asked without it.',maxLength:400,rows:2});
}
async function readDecisions(){
  try{
    const result=await readJson('/api/v1/decisions?work_project_id='+encodeURIComponent(PV.id)+'&limit=100');
    if(!result.ok||!result.body||!Array.isArray(result.body.decisions))throw new Error('decisions unusable');
    const map={};let newest='',count=0;
    result.body.decisions.forEach(item=>{
      if(!item||typeof item.decision_id!=='string')return;
      map[item.decision_id]=item;
      if(item.state==='PENDING'){count+=1;if(!newest&&typeof item.message_id==='string'&&MESSAGE_ID.test(item.message_id))newest=item.message_id;}      /* (newest first) */
    });
    const before=P.decisionsPending;
    await readPlans(result.body.decisions);
    P.decisions=map;P.newestPending=newest;P.decisionsPending=count;
    if(before>=0&&before!==count)notifyProjectsChanged();      /* FC-33.4 (D1): the sidebar's badge follows the controller's count at once, whoever changed it; nothing is counted here */
  }catch(error){/* the cards say they could not be read; the rest of the page goes on */}
  P.decisionsAsked=true;drawCards();drawHeader();drawComposer();
}
function usable(list){return (Array.isArray(list)?list:[]).filter(item=>item&&typeof item==='object'&&Number.isInteger(item.seq)&&item.seq>0&&typeof item.body==='string');}
function threadEl(){return $('thread');}
function bottomGap(){const box=threadEl();return box.scrollHeight-box.scrollTop-box.clientHeight;}
function nearBottom(){return bottomGap()<=NEAR_BOTTOM;}
/* RC-THREAD-SCROLL: the end of the pane is a moving target while the browser lays out messages it had only guessed the height of, so one jump can stop short of the real end.  After the jump the
   pane is checked again on each of the next frames and moved again while it is more than 1 px short, for about half a second.  A wheel turn, a touch, a click on the scroll bar or a key
   pressed in the pane ends the follow-up at once, so a person who starts reading is never pulled back down. */
let followFrames=0;
function scrollToBottom(){
  const box=threadEl();box.scrollTop=box.scrollHeight;
  if(typeof requestAnimationFrame!=='function')return;
  const idle=followFrames<=0;followFrames=FOLLOW_FRAMES;
  if(idle)requestAnimationFrame(followBottom);
}
function followBottom(){
  if(followFrames<=0)return;
  followFrames-=1;
  if(bottomGap()>1){const box=threadEl();box.scrollTop=box.scrollHeight;}
  if(followFrames>0)requestAnimationFrame(followBottom);
}
function stopFollowing(){followFrames=0;}
/* a bulk change (the first page, an earlier page) is not read out by a screen reader, so the live region is off while it is made; new messages are read out politely */
function quietly(change){
  const box=threadEl();box.setAttribute('aria-live','off');
  try{change();}finally{later(()=>box.setAttribute('aria-live','polite'),60);}
}
function drawThreadTop(){
  const earlier=$('thread-earlier');if(earlier)earlier.hidden=!P.hasOlder;
  const count=$('thread-items').children.length;
  setText('thread-note',P.hasOlder?'':(count?'This is the start of the conversation.':'No messages yet. Messages appear here after the controller records them (about five seconds after you send one).'));
  $('thread-note').hidden=P.hasOlder;
}
function showNew(show){$('new-messages').hidden=!show;if(!show){P.unread=0;P.firstNew=null;}}
function putMessages(list,where){
  const nodes=list.map(messageNode);const items=$('thread-items');
  if(!nodes.length)return nodes;
  if(where==='prepend')items.prepend(...nodes);else items.append(...nodes);
  return nodes;
}
async function openThread(){
  if(PV.message&&!P.linkDone){P.linkDone=true;if(await openAround(PV.message,true))return;}      /* FC-31.2: a link to one message opens the thread around it, once */
  const result=await readJson(projectBase()+'/messages?limit='+PAGE_FIRST);
  if(notController(result)){setText('project-status',result.body.message);return;}      /* (R22-READ-REFUSALS) */
  if(result.status===404){showMissing();return;}
  if(!result.ok||!result.body||!Array.isArray(result.body.messages))throw new Error('messages unusable');
  const list=usable(result.body.messages);
  quietly(()=>{
    $('thread-items').replaceChildren();
    putMessages(list,'append');
    P.first=list.length?list[0].seq:0;P.last=list.length?list[list.length-1].seq:0;
    P.latest=Number(result.body.latest_seq)||P.last;P.hasOlder=result.body.has_more===true;P.jumped=false;P.opened=true;
    $('thread-jump').hidden=true;drawThreadTop();showNew(false);scrollToBottom();
    if(P.choiceWant)showChoice();      /* the messages came after the card: it moved down, so it is brought into view again (only while it is still the new choice) */
  });
}
/* the page of the thread that holds one message (GET .../messages?around=<m-id>): the message is highlighted, focused and announced.  False when the controller does not know the message. */
async function openAround(id,fromLink){
  const result=await readJson(projectBase()+'/messages?around='+encodeURIComponent(id)+'&limit='+PAGE_FIRST);
  if(notController(result)){setText('project-status',result.body.message);return false;}      /* (R22-READ-REFUSALS) */
  if(result.status===404||result.status===400){
    setText('project-status',fromLink?'That message was not found in this project, so the newest messages are shown.':'That message could not be found in this project.');
    return false;
  }
  if(!result.ok||!result.body||!Array.isArray(result.body.messages))throw new Error('messages unusable');
  const list=usable(result.body.messages);
  const found=list.find(item=>item.message_id===id);
  if(!found){setText('project-status','That message was not found in this project, so the newest messages are shown.');return false;}
  quietly(()=>{
    $('thread-items').replaceChildren();
    const nodes=putMessages(list,'append');
    P.first=list[0].seq;P.last=list[list.length-1].seq;
    P.latest=Math.max(Number(result.body.latest_seq)||0,P.last);P.hasOlder=result.body.has_more_before===true||(result.body.has_more_before===undefined&&result.body.has_more===true);
    P.jumped=P.last<P.latest;P.opened=true;showNew(false);$('thread-jump').hidden=!P.jumped;drawThreadTop();
    const target=nodes.find(node=>node.dataset.seq===String(found.seq));
    if(P.targetNode)P.targetNode.className=P.targetNode.className.replace(' msg-target','');
    if(target){
      target.className+=' msg-target';P.targetNode=target;
      if(typeof target.scrollIntoView==='function')target.scrollIntoView({block:'center'});
      if(typeof target.focus==='function')target.focus();
    }
  });
  setText('thread-announce','Showing the message you linked to, from '+authorWords(found)+', '+stampWords(found.created_at,true)+'.');
  return true;
}
async function loadOlder(){
  if(!P.opened||!P.hasOlder||P.loadingOlder)return;
  P.loadingOlder=true;const button=$('thread-earlier');if(button)button.disabled=true;
  try{
    const result=await readJson(projectBase()+'/messages?before='+P.first+'&limit='+PAGE_OLDER);
    if(!result.ok||!result.body||!Array.isArray(result.body.messages))throw new Error('earlier unusable');
    const list=usable(result.body.messages).filter(item=>item.seq<P.first);
    const box=threadEl();const height=box.scrollHeight,top=box.scrollTop;
    quietly(()=>{
      putMessages(list,'prepend');
      if(list.length)P.first=list[0].seq;
      P.hasOlder=result.body.has_more===true&&list.length>0;
      box.scrollTop=top+(box.scrollHeight-height);      /* the view stays on the same message */
      drawThreadTop();
    });
  }catch(error){setText('thread-note','Earlier messages could not be loaded. The controller did not answer. Select Show earlier messages to try again.');$('thread-note').hidden=false;}
  finally{P.loadingOlder=false;if(button)button.disabled=false;}
}
async function readNewer(){
  if(!P.opened||P.jumped)return;
  for(let pass=0;pass<NEWER_PAGES&&P.latest>P.last;pass+=1){
    const result=await readJson(projectBase()+'/messages?after='+P.last+'&limit='+PAGE_NEWER);
    if(!result.ok||!result.body||!Array.isArray(result.body.messages))throw new Error('newer unusable');
    const list=usable(result.body.messages).filter(item=>item.seq>P.last);
    P.latest=Math.max(P.latest,Number(result.body.latest_seq)||0);
    if(!list.length)break;
    const follow=nearBottom();
    const loud=follow&&list.length<=MANY_NEW;      /* following: the log reads the new messages out itself; otherwise they are added quietly and announced once, as a count */
    const add=()=>{
      const nodes=putMessages(list,'append');P.last=list[list.length-1].seq;
      if(follow)scrollToBottom();
      else{P.unread+=nodes.length;if(!P.firstNew)P.firstNew=nodes[0];showNew(true);}
    };
    if(loud)add();else quietly(add);
    if(!loud)setText('thread-announce',list.length===1?'1 new message in this project.':list.length+' new messages in this project.');
    drawThreadTop();settleSteerNote(list);
    if(result.body.has_more!==true)break;
  }
}
function settleSteerNote(list){
  if(!P.steerWaiting)return;
  if(list.some(item=>item.refs&&item.refs.direction===P.steerWaiting)){P.steerWaiting='';const note=$('steer-note');note.hidden=true;note.textContent='';}
}
function jumpToNew(){
  const target=P.firstNew;showNew(false);
  if(target&&typeof target.scrollIntoView==='function'){target.scrollIntoView({block:'start'});if(typeof target.focus==='function')target.focus();}
  else scrollToBottom();
}
function onThreadScroll(){
  if(nearBottom())showNew(false);
  if(threadEl().scrollTop<=NEAR_TOP)loadOlder();
}
/* RC-THREAD-SCROLL: a scroll key pressed in the conversation at its top or bottom end does nothing, so it never moves the page behind it (the browser hands a keyboard scroll to the page
   at the end of a scroll area even where overscroll-behavior is set); the wheel and a touch drag are held by overscroll-behavior in the style sheet */
function holdThreadKeys(event){
  const box=threadEl();
  if(event.target!==box||event.ctrlKey||event.altKey||event.metaKey||box.scrollHeight<=box.clientHeight+1)return;
  const space=event.key===' ',down=event.key==='PageDown'||event.key==='End'||event.key==='ArrowDown'||(space&&!event.shiftKey),up=event.key==='PageUp'||event.key==='Home'||event.key==='ArrowUp'||(space&&event.shiftKey);
  if((down&&bottomGap()<=1)||(up&&box.scrollTop<=0))event.preventDefault();
}
async function backToNewest(){
  try{await openThread();$('thread-jump').hidden=true;}catch(error){setText('project-status','The newest messages could not be loaded. The controller did not answer. Try again.');}
}

/* ---- search ---- */
function resultNode(message){
  const item=el('li','');const open=el('button','result');open.type='button';
  open.append(el('span','msg-author',authorWords(message)),el('span','msg-time',stampWords(message.created_at)),el('span','result-body',String(message.body||'')));
  open.setAttribute('aria-label','Go to this message from '+authorWords(message)+', '+stampWords(message.created_at,true));
  open.addEventListener('click',()=>jumpTo(message.seq));
  item.append(open);return item;
}
async function runSearch(event){
  if(event)event.preventDefault();
  const query=$('search-text').value.trim();const box=$('search-results');
  if(!query){box.hidden=false;box.replaceChildren(el('p','empty','Type some words to look for, then select Search.'));return;}
  if(P.searchBusy)return;P.searchBusy=true;$('search-go').disabled=true;
  box.hidden=false;box.replaceChildren(el('p','quiet','Searching…'));
  try{
    const result=await readJson(projectBase()+'/messages/search?q='+encodeURIComponent(query)+'&limit='+SEARCH_LIMIT);
    if(result.status===404&&!notController(result)){showMissing();return;}
    if(!result.ok||!result.body||!Array.isArray(result.body.messages)){box.replaceChildren(el('p','error','The search did not work, so nothing is shown. '+(plainMessage(result,'')?plainMessage(result,'')+' ':'')+'Try again in a moment.'));return;}
    const found=usable(result.body.messages);
    const parts=[];
    if(!found.length)parts.push(el('p','empty','No message contains “'+query+'”.'));
    else{
      parts.push(el('p','quiet',(found.length===1?'1 message contains':found.length+' messages contain')+' “'+query+'”, newest first. Select one to see it in the conversation.'));
      const list=el('ul','plain results-list');found.forEach(message=>list.append(resultNode(message)));parts.push(list);
    }
    if(result.body.complete===false)parts.push(el('p','warning','Older messages were not searched. Only the newest 20,000 messages are looked at.'));
    box.replaceChildren(...parts);
  }catch(error){box.replaceChildren(el('p','error','The controller did not answer, so nothing was searched. Try again in a moment.'));}
  finally{P.searchBusy=false;$('search-go').disabled=false;}
}
async function jumpTo(seq){
  try{
    const result=await readJson(projectBase()+'/messages?before='+(Number(seq)+PAGE_FIRST/2+1)+'&limit='+PAGE_FIRST);
    if(!result.ok||!result.body||!Array.isArray(result.body.messages))throw new Error('window unusable');
    const list=usable(result.body.messages);
    quietly(()=>{
      $('thread-items').replaceChildren();
      const nodes=putMessages(list,'append');
      P.first=list.length?list[0].seq:0;P.last=list.length?list[list.length-1].seq:0;
      P.latest=Math.max(P.latest,Number(result.body.latest_seq)||0);P.hasOlder=result.body.has_more===true;
      P.jumped=P.last<P.latest;showNew(false);$('thread-jump').hidden=!P.jumped;drawThreadTop();
      const target=nodes.find(node=>node.dataset.seq===String(seq));
      if(target&&typeof target.scrollIntoView==='function'){target.scrollIntoView({block:'center'});if(typeof target.focus==='function')target.focus();}
    });
  }catch(error){setText('project-status','That message could not be loaded. The controller did not answer. Try again.');}
}

/* ---- the Queued box ---- */
function queuedItems(){return P.instructions.filter(item=>item.state==='QUEUED'||item.state==='STARTED').sort((a,b)=>(Number(a.position)||0)-(Number(b.position)||0));}
function canWithdraw(item){return item.state==='QUEUED'&&canSend()&&roleOf()!=='viewer'&&(isOwnerLike()||meMatches(String(item.author_id||'')));}
function longText(text){return text.length>QUEUE_CLAMP_CHARS||text.split('\n').length>3;}
function queuedRow(item){
  const row=el('li','queued-item');row.dataset.instruction=String(item.instruction_id);
  const text=String(item.text||'');
  const body=el('div','queued-main');
  const line=el('p','queued-text'+(longText(text)&&!P.expanded[item.instruction_id]?' clamped':''),text);body.append(line);
  if(longText(text)){
    const more=button(P.expanded[item.instruction_id]?'Show less':'Show all','secondary small',()=>{P.expanded[item.instruction_id]=!P.expanded[item.instruction_id];drawQueued();},(P.expanded[item.instruction_id]?'Show less of':'Show all of')+' queued message '+(item.position||''));
    body.append(more);
  }
  if(Array.isArray(item.attachments)&&item.attachments.length)body.append(attachmentList(item.attachments));
  if(item.state==='QUEUED'&&item.held_by)body.append(el('p','queued-problem quiet','Waiting: an earlier instruction could not be started. Answer the question in the thread.'));      /* (P12-04b: a refusal holds the later instructions until a person answers its question) */
  if(item.state==='QUEUED'&&item.start_problem&&item.start_problem.words)body.append(el('p','queued-problem quiet','Could not start yet: '+String(item.start_problem.words)+' ForgeCommand will try again.'));      /* (P12-04: a passing error; the controller retries with a back-off) */
  const who=meMatches(String(item.author_id||''))?'You':'A person';
  body.append(el('p','queued-meta quiet',(INSTRUCTION_STATE[item.state]||'State not recognized')+' · Added by '+who.toLowerCase()+(item.state==='STARTED'?' · a request is working on it':'')));
  row.append(el('span','queued-pos',String(item.position||'')),body);
  if(canWithdraw(item)){
    const withdraw=button('Withdraw','secondary small',trigger=>withdrawInstruction(item,trigger),'Withdraw queued message '+(item.position||''));
    row.append(withdraw);
  }
  return row;
}
function drawQueued(){
  const list=queuedItems();const toggle=$('queued-toggle'),box=$('queued-list');
  const open=list.length>0&&P.queuedOpen===true;      /* closed to its header until the person opens it (or sends a message, which opens it once so the new line is seen) */
  setText('queued-title',list.length?'Queued ('+list.length+')':'Nothing queued');
  setText('queued-sub',list.length?'They run after the current step.':'');
  toggle.disabled=!list.length;toggle.setAttribute('aria-expanded',open?'true':'false');
  box.hidden=!open;box.replaceChildren(...(open?list.map(queuedRow):[]));
}
function withdrawInstruction(item,trigger){
  openSheet({trigger:trigger,title:'Withdraw this queued message',
    intro:'It will not run, and nothing is started for it. Messages behind it move up one place. You can send the same words again as a new message.',
    facts:[['Position',String(item.position||'')],['Message',String(item.text||'')]],
    intent:'project.instruction.withdraw',target:String(item.instruction_id),params:{},confirmLabel:'Withdraw it',
    verify:facts=>facts&&facts.exists===false?'This message is no longer there, so nothing was changed.':(facts&&facts.state&&facts.state!=='QUEUED'?'This message already started or ended, so it cannot be withdrawn. To change course, use Steer. Nothing was changed.':null)});
}

/* ---- the composer ---- */
function composerState(){
  if(PV.mode==='start')return startState();
  const none={send:false,steer:false,reason:''};
  if(!P.project)return Object.assign(none,{reason:'Loading this project…'});
  if(!canSend())return Object.assign(none,{reason:'This sign-in can read this project but not send to it. Sign in with an account that may send work, or use a token with that permission.'});
  if(roleOf()==='viewer')return Object.assign(none,{reason:'Viewers can read this project but not send to it.'});
  if(P.project.state==='ARCHIVED')return Object.assign(none,{reason:'This project is archived. Unarchive it to continue.'});      /* FC-32.1a: read-only until the owner unarchives it */
  if(P.project.state!=='ACTIVE'){
    const known=PROJECT_STATE[P.project.state];
    return Object.assign(none,{reason:'This project is '+(known?known[0].toLowerCase():'not active')+', so it takes no new messages. Start a new project from the Work page.'});
  }
  const steer=!!P.activeId&&allowed('request.direction');
  return {send:true,steer:steer,reason:''};
}
function effectiveMode(state){return P.mode==='steer'&&state.steer?'steer':'queue';}
function enterWords(state,mode,unreadable){
  if(!state.steer)return 'Enter sends your message';      /* the Queue and Steer group is hidden, so there is no choice to name */
  let enter=mode==='steer'?'Enter steers your message':'Enter queues your message';
  if(unreadable)enter+=' (your Enter choice could not be read, so Enter queues)';
  return enter;
}
/* RC-COMPOSER: the one place that shows the chosen mode. The two buttons (wide screens) and the native select (phones) always agree; only one pair is displayed, by the stylesheet. */
function paintMode(state,mode){
  $('mode-queue').disabled=!state.send;$('mode-steer').disabled=!state.send||!state.steer;
  $('mode-queue').setAttribute('aria-pressed',mode==='queue'?'true':'false');$('mode-steer').setAttribute('aria-pressed',mode==='steer'?'true':'false');
  const pick=$('mode-select');pick.disabled=!state.send;pick.value=mode;
  const steer=pick.querySelector?pick.querySelector('option[value=steer]'):null;if(steer)steer.disabled=!state.send||!state.steer;
}
/* The Queue and Steer group and its information button show and hide together; when they hide, the open help closes with them. */
function drawModeWrap(show){
  const wrap=$('mode-wrap');if(!wrap)return;
  wrap.hidden=!show;
  const icon=$('mode-info');if(icon)icon.hidden=!show;      /* the icon sits above the count, outside the group, so it follows the group here */
  if(!show){const help=$('mode-help');if(help)help.hidden=true;const info=$('mode-info');if(info)info.setAttribute('aria-expanded','false');}
}
/* ---- FC-SHADOW-FOLLOWUP 11q-3a: before a request is queued, say when it will build on approved work that is not published yet. The controller's project read carries shadow_pending
   (null outside SHADOW mode); the line is set as text, the titles only when the person opens the details, and an unknown state is said, never shown as nothing. */
function drawPending(){
  const box=$('pending-box');if(!box)return;
  const pending=PV.mode==='start'||!P.project?null:P.project.shadow_pending;
  const line=pending&&typeof pending==='object'&&typeof pending.line==='string'?pending.line:'';
  box.hidden=!line;$('pending-line').textContent=line;
  const titles=pending&&Array.isArray(pending.titles)?pending.titles:[];
  $('pending-titles').replaceChildren(...titles.map(title=>el('li','',String(title))));
}
function drawComposer(){
  if(PV.mode==='start'){drawStartComposer();return;}
  drawPending();
  const state=composerState();const mode=effectiveMode(state);
  const text=$('msg-text');text.disabled=!state.send;
  paintMode(state,mode);
  const plan=drawAnswerStrip(state);
  $('msg-send').textContent=plan.how==='answer'?'Answer':plan.how==='need'?'Choose above':'Send';      /* (FC-33.4 R9: while a choice is needed, Enter and this button do the same thing: ask for it) */$('msg-send').disabled=!state.send||P.busy;
  const note=$('composer-note');note.hidden=state.send;note.textContent=state.send?'':state.reason;
  drawModeWrap(state.send&&state.steer);
  setText('msg-enter',enterWords(state,mode,!P.prefKnown));
  drawPlusButton(state);
}
function showSendError(message){const node=$('msg-error');node.textContent=message;node.hidden=false;}
function clearSendError(){const node=$('msg-error');node.textContent='';node.hidden=true;}
function toolPlanner(){const cloud=cloudInfo();return !!(cloud&&cloud.planner_tool);}      /* issue 202: the first usable planner is an agent tool, which reads at most TOOL_LIMIT characters */
function countDraft(){const length=$('msg-text').value.length;setText('msg-count',PV.mode==='start'&&toolPlanner()?length+' of 16,384 characters':length+' of '+(PV.mode==='start'?NEW_LIMIT_TEXT:'20,000')+' characters');}
function setMode(mode){
  if(mode==='steer'&&!composerState().steer)return;
  P.mode=mode;P.modeTouched=true;drawComposer();
}
async function readDigest(intent,target){
  const result=await readJson('/api/v1/intents/precondition?type='+encodeURIComponent(intent)+'&target='+encodeURIComponent(target));
  if(result.status===200&&result.body&&typeof result.body.precondition_digest==='string')return {digest:result.body.precondition_digest};
  if(notController(result))return {problem:result.body.message};      /* (R22-READ-REFUSALS) */
  if(result.status===401)return {problem:'This controller no longer accepts the saved access token. Enter a new one.',denied:true};
  if(result.status===403)return {problem:plainMessage(result,'You are not allowed to send to this project, so nothing was sent. Ask a project owner for the collaborator role.')};
  if(result.status===404)return {problem:'This project could not be found, so nothing was sent.'};
  return {problem:'The controller could not read the project\'s current state, so nothing was sent. Your message is still in the box. Try again in a moment.'};
}
function failureWords(status,body,mode){
  const given=(body&&body.error&&typeof body.error==='object'&&body.error.message)||(body&&body.message)||'';
  if(status===412)return 'This project changed while you were writing, so nothing was sent. Your message is still in the box. The project was read again; look at it, then select Send once more.';
  if(status===401&&!notController({body:body}))return 'This controller no longer accepts the saved access token, so nothing was sent. Your message is still in the box. Enter a new token above.';
  if(status===403)return given||'You are not allowed to send to this project, so nothing was sent. Your message is still in the box. Ask a project owner for the collaborator role.';
  if(status===404)return given||'This project or its running work could not be found, so nothing was sent. Your message is still in the box.';
  if(status===409)return (given||'The project could not take this message right now.')+' Nothing was sent, and your message is still in the box. Withdraw a waiting message in the Queued box or wait a moment, then try again.';
  if(status===413)return given||'This message is too long to send in one request, so nothing was sent. Shorten it and try again.';
  if(status===429)return given||'You are sending too quickly, so nothing was sent. Wait a minute and try again. Your message is still in the box.';
  if(status===422)return (given||'The controller refused this message.')+' Your message is still in the box.';
  return given||('The controller did not accept this (status '+status+'), so nothing was sent. Your message is still in the box.');
}
async function sendMessage(){
  if(P.busy)return;
  clearSendError();
  const state=composerState();
  if(!state.send){showSendError(state.reason);return;}
  const text=$('msg-text').value.trim();
  if(!text){showSendError('Write a message first. There is nothing to send yet.');$('msg-text').focus();return;}
  const mode=effectiveMode(state);
  if(P.answer.need){showSendError('Choose above whether your message answers the question or is a new instruction. Nothing was sent, and your message is still in the box.');const ask=$('answer-no');if(ask&&!ask.hidden)ask.focus();return;}
  const plan=answerPlan(state);
  if(askAboutFailedFiles(plan.how==='answer'&&liveItems().length>0))return;      /* FC-37.10: before the answer branch, so an answer asks too (files with an answer keep their own words) */
  if(plan.how==='answer'){await sendAnswer(text,plan.target);return;}      /* FC-33.4: this message answers the open question the strip names */
  const intent=mode==='steer'?'request.direction':'project.instruction.queue';
  const target=mode==='steer'?P.activeId:PV.id;
  const waiting=attachmentsProblem();
  if(waiting){showSendError(waiting);return;}
  const params=attachmentParams(mode==='steer'?{direction:text,interrupt:false}:{text:text});
  const sentFiles=readyFiles();
  const signature=intent+'|'+target+'|'+text+'|'+(params.document_ids||[]).join(',');
  P.busy=true;drawComposer();
  try{
    let again=P.pending&&P.pending.signature===signature&&P.pending.epoch===answeredNow()?P.pending:null;      /* (R1) a held key is dropped as soon as any other intent has been answered on this page */
    if(!again){
      let reading;
      try{reading=await readDigest(intent,target);}
      catch(error){showSendError('The controller did not answer, so nothing was sent. Your message is still in the box. Select Send to try again.');return;}
      if(reading.problem){if(reading.denied)askForToken(reading.problem);showSendError(reading.problem);return;}
      again=P.pending={signature:signature,key:randomKey(),digest:reading.digest,epoch:answeredNow()};
    }
    let result;
    try{result=await sendIntent(buildEnvelope(intent,target,params,again.digest,again.key));}
    catch(error){      /* not known whether it arrived: while this page stays open (15 minutes at most) the same key and the same words go out again as the same request; after a reload it may run again */
      showSendError(unknown(error,'The controller did not answer, so it is not known whether your message was sent. Your message is still in the box. Select Send again from this page (within 15 minutes, and until the page is reloaded) to send it as the same message; after a reload, in another tab or later it may be sent again, so look at the conversation first.')+(error&&error.outcomeUnknown?' Your message is still in the box.':''));
      return;
    }
    if(result.body&&result.body.idempotent_replay===true){P.pending=null;showSendError((result.body.message||REPLAY_WORDS)+' Your message is still in the box, and nothing new was sent.');load();return;}      /* (R1) */
    if(result.status===200&&result.body.outcome==='SUCCEEDED'){P.pending=null;clearAttachments();await sentOk(mode,text,result.body.result||{},sentFiles);return;}
    P.pending=null;      /* a definite answer: a new attempt starts again from the current state, never from this digest */
    if(result.status===401&&!notController(result))askForToken('This controller no longer accepts the saved access token. Enter a new one.');
    showSendError(failureWords(result.status,result.body,mode));
    if(result.status===412||result.status===404)load();      /* read the project again so the screen shows what changed; the message is kept and nothing is resent */
  }finally{P.busy=false;drawComposer();}
}
async function sentOk(mode,text,result,files){
  const box=$('msg-text');box.value='';countDraft();P.answer.choice='auto';P.answer.shown='';
  if(mode==='steer'){
    P.steerWaiting=typeof result.direction_id==='string'?result.direction_id:'';
    const note=$('steer-note');note.textContent='Direction sent; it reaches the agent at its next checkpoint. It appears in the conversation once the controller records it.';note.hidden=false;
    setText('project-status','Direction sent. It reaches the agent at its next checkpoint.');
  }else{
    const id=String(result.instruction_id||'');
    if(id){
      P.mine.add(id);P.queuedOpen=true;
      P.instructions=P.instructions.filter(item=>item.instruction_id!==id).concat([{instruction_id:id,position:Number(result.position)||(queuedItems().length+1),text:text,author_id:P.me||(ACT.session&&ACT.session.principal_id)||'',state:'QUEUED',attachments:(files||[]).map(file=>({document_id:file.id,name:file.name,size_bytes:file.size,parse_words:file.parse,removed:false,download:'/api/v1/documents/'+file.id}))}]);
      drawQueued();
    }
    setText('project-status','Queued. It runs after the current step.');
    try{await readInstructions();const mine=P.instructions.find(item=>item.instruction_id===id);if(mine&&mine.author_id)P.me=String(mine.author_id);drawQueued();}catch(error){}
  }
  box.focus();
}
/* ---- FC-33.4: answering an open question from the message box --------------------------------------------------------------------------------
   The controller's list says which questions of this project are open and, for each one a person may answer in words, `typed_answer` (the source is on the controller's closed list) and `text_answer`
   (whether THIS reader may, and why not).  A question that grants something (cloud use, a directory) is never settled by typing: the strip points at its card and the message goes as an instruction.
   An answer is `decision.answer` with choice `other`, bound to the decision and the digest the strip showed; it is never re-aimed at send time.  When the question changes, or the controller says the
   answer is stale or no longer allowed, nothing is sent, the words stay in the box and the person chooses again.  Question and answer text are set as text only. */
const STRIP_CHARS=160,ANSWER_MAX=8000;
function flat(value,limit){const one=String(value||'').split(/\s+/).filter(Boolean).join(' ');return one.length>limit?one.slice(0,limit-1).trimEnd()+'…':one;}
function openQuestions(){return Object.keys(P.decisions).map(key=>P.decisions[key]).filter(item=>item&&item.state==='PENDING').sort((a,b)=>String(a.created_at).localeCompare(String(b.created_at))||String(a.decision_id).localeCompare(String(b.decision_id)));}
function mayAnswerInWords(item){return !!item&&item.typed_answer===true&&!!item.text_answer&&item.text_answer.allowed===true;}
function answerPlan(state){
  const none={show:false,how:'none',target:null,can:[],blocked:[],cards:[]};
  if(!state||!state.send||!P.decisionsAsked)return none;
  const open=openQuestions();
  if(!open.length&&!P.answer.need)return none;
  const typed=open.filter(item=>item.typed_answer===true);
  const can=typed.filter(mayAnswerInWords);
  const blocked=typed.filter(item=>!mayAnswerInWords(item));
  const cards=open.filter(item=>item.typed_answer!==true);      /* (an unknown source is card-only too: only the closed list is typed) */
  const target=can.find(item=>item.decision_id===P.answer.pick)||can[0]||null;
  let how='none';
  if(P.answer.need)how='need';
  else if(target)how=P.answer.choice==='answer'?'answer':P.answer.choice==='instruction'?'instruction':effectiveMode(state)==='queue'?'answer':'steer';
  return {show:true,how:how,target:target,can:can,blocked:blocked,cards:cards};
}
function questionLine(item){return flat(item&&item.prompt,STRIP_CHARS);}
function answerCount(plan){return plan.can.length>1?' ('+(plan.can.indexOf(plan.target)+1)+' of '+plan.can.length+')':'';}
function fillPick(plan){
  const pick=$('answer-pick');if(!pick)return;
  pick.hidden=plan.can.length<2;
  if(plan.can.length<2){pick.replaceChildren();P.answer.pickKey='';return;}
  const key=plan.can.map(item=>item.decision_id+'|'+questionLine(item)).join('\n');
  if(key!==P.answer.pickKey){
    P.answer.pickKey=key;pick.replaceChildren();
    plan.can.forEach((item,index)=>{const option=el('option','',(index+1)+' of '+plan.can.length+': '+flat(item.prompt,60));option.value=item.decision_id;pick.append(option);});
  }
  pick.value=plan.target?plan.target.decision_id:'';
}
function drawAnswerStrip(state){
  const box=$('answer-strip');let plan=answerPlan(state);
  const draft=($('msg-text').value||'').trim();
  let target=plan.target?plan.target.decision_id:'';
  if(P.answer.shown&&P.answer.shown!==target&&draft&&!P.answer.need&&state&&state.send){      /* the question you were answering is gone or changed while you were writing: ask again, never re-aim the words */
    P.answer.need=true;P.answer.held='The question you were answering changed or was settled while you were writing, so nothing was sent. Your message is still in the box.';
    P.answer.shown='';P.answer.digest=null;P.answer.pending=null;plan=answerPlan(state);target='';
  }
  const id=plan.how==='answer'?target:'';
  P.answer.plan=plan;
  if(!box)return plan;
  if(!plan.show){box.hidden=true;P.answer.shown='';return plan;}
  box.hidden=false;
  P.answer.shown=id;
  if(id&&!(P.answer.digest&&P.answer.digest.id===id))holdDigest(id);
  const line=$('answer-line'),note=$('answer-note'),yes=$('answer-yes'),no=$('answer-no'),card=$('answer-card'),mode=effectiveMode(state);
  const asked=plan.target?questionLine(plan.target):'';
  let words='',aside='';
  if(plan.how==='need'){words=P.answer.held||'Your message is still in the box. Choose what it is for.';aside=plan.target?'Question'+answerCount(plan)+': '+asked:'';}
  else if(plan.how==='answer')words='This answers'+answerCount(plan)+': '+asked;
  else if(plan.how==='instruction')words='This message is not an answer. The question stays open'+answerCount(plan)+': '+asked;
  else if(plan.how==='steer')words='A question is open'+answerCount(plan)+': '+asked+' This message steers the work, unless you choose to answer.';
  else if(plan.blocked.length)words='You cannot answer this question in words: '+String(plan.blocked[0].text_answer&&plan.blocked[0].text_answer.why||'The controller did not say why.')+' Your message is sent as an instruction.';
  else if(plan.cards.length)words='This question needs a choice on its card: '+questionLine(plan.cards[0]);
  line.textContent=words;line.title=words;
  const extra=plan.target&&plan.cards.length?'Another question needs a choice on its card; a typed message cannot settle it.':'';
  note.textContent=[aside,extra].filter(Boolean).join(' ');note.hidden=!note.textContent;
  fillPick(plan);
  const wasFocused=document.activeElement;
  yes.hidden=!(plan.target&&(plan.how==='instruction'||plan.how==='steer'||plan.how==='need'));
  no.hidden=!(plan.how==='answer'||plan.how==='need');
  no.textContent=plan.how==='need'&&!plan.target?'Send as an instruction instead':mode==='steer'?'Steer instead':'Send as a new instruction instead';
  card.hidden=!plan.cards.length;
  if(plan.cards.length)card.textContent='Go to the question\'s card';
  if(wasFocused&&wasFocused.hidden&&typeof $('msg-text').focus==='function'){const next=!yes.hidden?yes:!no.hidden?no:$('msg-text');next.focus();}
  return plan;
}
async function holdDigest(id){
  P.answer.digest={id:id,value:''};      /* (a failed read leaves the marker, so it is not asked again on every redraw; a send then reads it for this same question) */
  try{const reading=await readDigest('decision.answer',id);if(reading.digest&&P.answer.digest&&P.answer.digest.id===id)P.answer.digest.value=reading.digest;}catch(error){}
}
function chooseAnswer(choice){
  clearSendError();P.answer.need=false;P.answer.held='';P.answer.choice=choice;P.answer.pending=null;
  if(choice==='answer'&&P.answer.plan&&P.answer.plan.target){P.answer.pick=P.answer.plan.target.decision_id;P.answer.shown='';P.answer.digest=null;}      /* the question shown now is the one the person chose */
  drawComposer();
}
function pickQuestion(){
  const pick=$('answer-pick');if(!pick)return;
  P.answer.pick=pick.value;P.answer.shown=pick.value;P.answer.digest=null;P.answer.pending=null;P.answer.need=false;P.answer.held='';drawComposer();
}
function showCard(){
  const plan=P.answer.plan;const item=plan&&plan.cards&&plan.cards[0];if(!item)return;
  const holder=P.cards.get(item.decision_id);
  const focusCard=node=>{const first=node.querySelector&&node.querySelector('input,button');if(first&&typeof first.focus==='function')first.focus();else if(typeof node.scrollIntoView==='function')node.scrollIntoView({block:'center'});};
  if(holder){if(typeof holder.scrollIntoView==='function')holder.scrollIntoView({block:'center'});focusCard(holder);return;}
  if(typeof item.message_id==='string'&&MESSAGE_ID.test(item.message_id))openAround(item.message_id,false).then(()=>{const found=P.cards.get(item.decision_id);if(found)focusCard(found);}).catch(()=>setText('project-status','That question could not be loaded. The controller did not answer. Try again.'));
}
function notifyProjectsChanged(){try{if(typeof document.dispatchEvent==='function'&&typeof CustomEvent==='function')document.dispatchEvent(new CustomEvent('forgecommand:projects-changed',{detail:{source:'work'}}));}catch(error){/* the sidebar reads again on its own schedule */}}
function answerRefused(message){      /* nothing was sent: keep the words, refresh what the strip shows, and make the person choose again.  The message is said once, in the error line; the strip only asks for the choice. */
  P.answer.need=true;P.answer.held='';P.answer.digest=null;P.answer.pending=null;P.answer.shown='';
  showSendError(message);notifyProjectsChanged();load();
}
async function sendAnswer(text,target){
  if(liveItems().length){showSendError('Files cannot go with an answer. Remove them, or choose "Send as a new instruction instead". Nothing was sent, and your message is still in the box.');return;}
  if(text.length>ANSWER_MAX){showSendError('An answer can be at most '+ANSWER_MAX.toLocaleString()+' characters; this one is '+text.length.toLocaleString()+'. Shorten it, or choose "Send as a new instruction instead". Nothing was sent.');return;}
  const id=target.decision_id;const signature='decision.answer|'+id+'|'+text;
  P.busy=true;drawComposer();
  try{
    let again=P.answer.pending&&P.answer.pending.signature===signature&&P.answer.pending.epoch===answeredNow()?P.answer.pending:null;      /* (R1) */
    if(!again){
      let digest=P.answer.digest&&P.answer.digest.id===id?P.answer.digest.value:'';
      if(!digest){      /* the strip had not finished reading it: read it for this same question now (the question is never re-chosen) */
        let reading;
        try{reading=await readDigest('decision.answer',id);}
        catch(error){showSendError('The controller did not answer, so nothing was sent. Your message is still in the box. Select Answer to try again.');return;}
        if(reading.problem){if(reading.denied)askForToken(reading.problem);showSendError(reading.problem);return;}
        digest=reading.digest;
      }
      again=P.answer.pending={signature:signature,key:randomKey(),digest:digest,epoch:answeredNow()};
    }
    let result;
    try{result=await sendIntent(buildEnvelope('decision.answer',id,{choice:'other',text:text},again.digest,again.key));}
    catch(error){      /* not known whether it arrived: while this page stays open (15 minutes at most) the same key and the same words go out again as the same request; after a reload it may be recorded again */
      showSendError(unknown(error,'The controller did not answer, so it is not known whether your answer was recorded. Your message is still in the box. Select Answer again from this page (within 15 minutes, and until the page is reloaded) to send it as the same answer; after a reload, in another tab or later it may be recorded again, so look at the question first.')+(error&&error.outcomeUnknown?' Your message is still in the box.':''));
      return;
    }
    if(result.body&&result.body.idempotent_replay===true){P.answer.pending=null;showSendError((result.body.message||REPLAY_WORDS)+' Your message is still in the box, and nothing new was sent.');await projectSync(true);return;}      /* (R1) */
    if(result.status===200&&result.body.outcome==='SUCCEEDED'){
      P.answer.pending=null;P.answer.choice='auto';P.answer.need=false;P.answer.held='';P.answer.shown='';P.answer.digest=null;
      const box=$('msg-text');box.value='';countDraft();
      setText('project-status','Answered. The controller recorded your answer once and passed it on; the conversation shows it.');
      notifyProjectsChanged();
      await projectSync(true);box.focus();return;
    }
    const given=(result.body&&result.body.error&&typeof result.body.error==='object'&&result.body.error.message)||(result.body&&result.body.message)||'';
    P.answer.pending=null;
    if(result.status===401&&!notController(result)){askForToken('This controller no longer accepts the saved access token. Enter a new one.');showSendError(failureWords(401,result.body,'queue'));return;}
    if(result.status===412)return answerRefused('This question changed while you were writing, so nothing was sent. Your message is still in the box. The question was read again; look at it, then choose again.');
    if(result.status===403||result.status===404)return answerRefused((given||'You may not answer this question in words, or it is no longer there.')+' Nothing was sent, and your message is still in the box. Choose again.');
    if(result.status===409)return showSendError((given||'The controller could not take this answer right now.')+' Nothing was sent, and your message is still in the box. Wait a moment, then select Answer again.');
    showSendError(failureWords(result.status,result.body,'queue').replace(/\bSend\b/g,'Answer'));
  }finally{P.busy=false;drawComposer();}
}
function composerKey(event){
  if(event.key!=='Enter'||event.shiftKey||event.isComposing||event.keyCode===229)return;
  event.preventDefault();submitComposer();
}

/* ---- FC-31.5 (D-108): the start view is the "New project" chat screen -------------------------------------------------------------------------
   /work is a new project's first message, written in the same message box a project has (the script moves that one form into the dock at the bottom of this view, so its + menu, its attachments, its Enter
   preference and its keyboard rules are the project's own).  Sending is work.submit with the parameters the old Ask or request form sent; nothing starts until the person confirms the plan.  The answer names
   the new project (work_project_id) and the page opens it; when the answer names none, or the page cannot move, the page stays and says what it said before.  An idea (chip) only fills the box.  The words in
   the box are kept in this browser (this browser's storage, the text only, for this account, never on the server) so a refresh, a new tab or a trip to another page does not lose them; a refused, stale or unanswered send leaves them where they are, and only a send that was
   answered clears them.  Repository, group, risk, cloud and the per-project cloud access are one closed "Options" line under the box; Your requests and User attention required are two collapsed lines with a count. */
/* FC-37.13c3: the person's own folder on the new-request form: the check they ran (and for which path), a counter that drops a late answer, and whether a check is running */
const FOLD={check:null,for:'',seq:0,busy:false};
const NEW={mounted:false,restored:false,chips:false,prefAsked:false,prefDone:false,leaving:false,measure:null,who:null,locked:false,openTimer:null,needsPinned:false};
const OPEN_WAIT_MS=10000;      /* how long a page waits for the project to open before it gives the box back */
const UNKNOWN_WORDS='It is not known whether your request was sent, because no answer came. Look at Your requests first. If you select Send again, it goes as the same request only within 15 minutes, with no reload of this page, and only if nothing else on this page has been answered in the meantime; otherwise it may be sent again. Your text is still in the box.';      /* (FC-37.1 R1: an answered intent drops every held key, on purpose) */
const NOT_OPENED_WORDS='Sent. The project did not open. It is in Your requests.';
const DRAFT_KEY='forgecommand.new-project-draft';
const NEW_LIMIT=100000;
const NEW_LIMIT_TEXT='100,000';      /* (written out, like 16,384: no page formats a number by locale) */
const TOOL_LIMIT=16384;
const IDEAS=['Add a search box to the help page','Why is the nightly export slow?','Tidy up the settings page'];
const NEW_SUB='';      /* RC-START-WORDS: the start screen has no permanent subtitle; the plan rule is in the information text */
const NO_SUBMIT_WORDS='This sign-in can read the Work page but cannot start work, so there is no message box here. To send work, ask an administrator for that permission, or sign in with an account that has it.';
const SENT_WORDS='Sent. The controller is deciding whether this is a question or work. Nothing starts until you confirm a plan.';
const SENT_GROUP_WORDS='Sent. The controller is planning the steps for each repository in the group. Nothing starts until you confirm the plan.';
const NEW_PROJECT_ID=/^pj-[0-9a-f]{16}$/;
const SENDING_WORDS='Sending your request…';
function startCan(){return PV.mode==='start'&&canSend();}
function startState(){
  if(!canSend())return {send:false,steer:false,reason:NO_SUBMIT_WORDS};
  return {send:true,steer:false,reason:''};      /* a new project has nothing running, so the Queue and Steer group stays hidden */
}
function openCard(key){const cards=window.ForgeCards;const card=cards&&typeof cards.get==='function'?cards.get(key):null;if(card&&!card.isOpen())card.set(true);}
function openNeedsCard(){NEW.needsPinned=true;drawCounts();openCard('needs');}      /* arriving by the link shows the line even when nothing needs you */
/* FC-31.5a: a change of person, the lock while a send is in flight, and the wait for the project to open */
function noticePerson(){
  if(PV.mode!=='start')return;
  const who=draftWho();if(!who)return;      /* a refused credential (no session yet) clears nothing: the same person who signs in again keeps their words */
  if(NEW.who===null){NEW.who=who;return;}
  if(NEW.who===who)return;
  NEW.who=who;
  const box=$('msg-text');if(box)box.value='';      /* another person is on this page: the words, the files and the options of the first are not carried to them */
  MSG.items.forEach(item=>{item.state='gone';});MSG.items=[];drawFiles();
  ACT.riskChosen=false;$('work-risk').value=ACT.defaultRisk||'LOW';$('work-group').value='';$('work-repository').value='';
  const select=$('work-repository');while(select.children.length>1)select.children[select.children.length-1].remove();ACT.repositoriesLoaded=false;ACT.repositoryRows=[];drawRepositoryPause();
  clearFolder();resetCloudConsent();ACT.consentTarget=null;
  ACT.cards={};ACT.signature='';ACT.lastState={};ACT.requests=[];ACT.requestsReady=false;ACT.cleared=null;ACT.items=[];ACT.itemsState='';
  NEW.restored=false;countDraft();clearSendError();drawChips();drawOptionsNow();      /* (their own stored draft, if there is one, is read again by drawStart) */
  /* Nothing of the first person may stay in the page (the menu's project titles, the name, a hidden value): the new credential is already stored, so the page loads again for them.  A fresh load has no previous person, so this cannot repeat;
     where the page cannot reload (a fake location) the clearing above is what there is. */
  try{if(window.location&&typeof window.location.reload==='function')window.location.reload();}catch(error){}
}
const LOCK_IDS=['work-folder','work-folder-check','work-repository','work-group','work-risk','cloud-choice-cloud','cloud-choice-local','cloud-use-cloud','plus-button','msg-file-input','msg-image-input'];
function lockInside(node,on){
  if(!node)return;
  Array.from(node.children||[]).forEach(kid=>{
    const name=String(kid.tagName||kid.tag||'').toLowerCase();
    if(name==='button'||name==='select'||name==='input')kid.disabled=on;
    lockInside(kid,on);
  });
}
function setLocked(on){
  NEW.locked=on;
  LOCK_IDS.forEach(id=>{const node=$(id);if(node)node.disabled=on;});
  const box=$('msg-text');if(box)box.readOnly=on;
  lockInside($('cloud-project-list'),on);lockInside($('msg-files'),on);
  if(on)closePlus(false);
  else{const repository=$('work-repository');if(repository)repository.disabled=!!$('work-group').value||!!folderPath();const group=$('work-group');if(group)group.disabled=!!folderPath();if(FOLD.busy)$('work-folder-check').disabled=true;}      /* (a group choice still replaces the repository choice) */
}
function applyLock(){if(PV.mode==='start'&&NEW.locked)setLocked(true);}
function watchOpening(){
  if(NEW.openTimer)return;
  NEW.openTimer=later(()=>{NEW.openTimer=null;if(NEW.leaving)releaseAfterStall();},OPEN_WAIT_MS);
  try{if(typeof window.addEventListener==='function')window.addEventListener('pagehide',()=>{if(NEW.openTimer){clearTimeout(NEW.openTimer);NEW.openTimer=null;}});}catch(error){}      /* a page that has gone has nothing to release */
}
function releaseAfterStall(){
  NEW.leaving=false;setLocked(false);
  said(NOT_OPENED_WORDS);notifyProjectsChanged();openCard('requests');drawComposer();      /* the box stays empty: the controller has the words */
  refreshRequests(true).then(schedulePoll,()=>{});
}
function needsTargeted(){try{const target=document.querySelector(':target');return !!target&&target.id==='needs-heading';}catch(error){return false;}}
function lineBusy(node){
  if(!node)return false;
  const toggle=$(node.id+'-toggle');if(toggle&&typeof toggle.getAttribute==='function'&&toggle.getAttribute('aria-expanded')==='true')return true;
  const at=typeof document!=='undefined'?document.activeElement:null;
  return !!(at&&typeof node.contains==='function'&&node.contains(at));
}
/* FC-31.5a: whether anything is cleared, asked with the existing /api/v1/requests?cleared=1 read (the route takes no limit).  It is asked on the start view only, when the ordinary list came back empty and Show cleared is off, and not
   again while that stays true: once per page load, and again only after the answer may have changed, which is (a) the next time the ordinary list is empty after it held a request (a request cleared, Clear all finished,
   a send, anything that arrived), (b) after Show cleared is switched, and (c) after the person changes.  A failed read is not retried until then.  The answer only decides whether the Your requests line is drawn. */
async function askCleared(){
  ACT.cleared='failed';
  try{const response=await apiGet('/api/v1/requests?cleared=1');if(!response.ok)return;const body=await response.json();if(body&&Array.isArray(body.requests))ACT.cleared=body.requests.length?'some':'none';}catch(error){ACT.cleared='failed';}
}
/* PX-1h-1b (contract H2, fail closed): with no approved location and no approved Git host for this reader, say where an administrator sets one up.  When either exists nothing shows yet
   (the Add a project button is a later step).  Access-token and unreadable sessions show nothing; the answer carries only two yes/no facts, never a path, a host or an account. */
function drawAddProject(){
  const note=$('start-add-project');if(!note)return;
  const session=ACT.session,add=session&&session.project_add,kind=session&&session.sign_in&&session.sign_in.kind;
  const none=!!(add&&add.folders===false&&add.web_addresses===false&&kind&&kind!=='token');
  const open=$('start-add-project-open');if(open)open.hidden=!(add&&add.folders===true&&kind&&kind!=='token');      /* PX1h-2c: the button only where the controller says this person has an approved folder location */
  note.hidden=!none;note.replaceChildren();
  if(!none)return;
  const admin=!!(session.account&&session.account.role==='admin');
  const info=infoToggle('adding a project from the app','Adding a project from the app needs an approved location or Git host, which an administrator sets up in Admin > Settings. ');
  const line=el('span','info-line');line.append(el('span','','No place to add a project from here yet'));
  if(info.button)line.append(info.button);
  note.append(line,info.text);
  if(admin){const link=el('a','','Open Admin > Settings');link.setAttribute('href','/admin#card-settings');info.text.append(link);}
  else info.text.append('Ask an administrator.');
}
function drawStart(){
  if(PV.mode!=='start')return;
  const can=startCan();
  $('start-dock').hidden=!can;$('start-lead-line').hidden=!can;$('start-cannot').hidden=can;
  drawAddProject();
  HEAD.sub=can?NEW_SUB:'';
  setTitle(can?'New project':'Work',can?'New project':'Work');
  drawGreeting();drawCounts();
  if(!can)return;
  const here=$('nav-new-project'),work=$('tab-work');      /* the menu marks the screen you are on: this one is New project (a plain read of the Work page keeps Work marked) */
  if(here&&work&&typeof work.removeAttribute==='function'){here.setAttribute('aria-current','page');work.removeAttribute('aria-current');}
  mountComposer();wireComposer();restoreDraft();drawChips();drawOptionsNow();
  if(!NEW.prefAsked||!P.prefKnown){NEW.prefAsked=true;readPreference().then(()=>{NEW.prefDone=true;drawComposer();});}      /* the same read a project makes: it only words the Enter hint here */
  if(capsDue())readCapabilities();
  drawComposer();
}
function mountComposer(){
  if(NEW.mounted)return;
  const slot=$('start-composer-slot'),form=$('composer');if(!slot||!form)return;
  NEW.mounted=true;slot.append(form);
  form.setAttribute('aria-label','Start a new project');
  setText('msg-label','What would you like to ask or have done');
  const box=$('msg-text');box.maxLength=NEW_LIMIT;box.placeholder='Describe the work or ask a question…';
  countDraft();
  NEW.measure=trackDock('start-dock','start-view');
}
function drawStartComposer(){
  const state=startState();
  $('msg-text').disabled=!state.send;
  paintMode({send:state.send,steer:false},'queue');      /* the group is hidden on the start page */
  $('msg-send').textContent='Send';$('msg-send').disabled=!state.send||P.busy||NEW.leaving;
  const note=$('composer-note');note.hidden=state.send;note.textContent=state.send?'':state.reason;
  drawModeWrap(false);
  setText('msg-enter',enterWords(state,'queue',NEW.prefDone&&!P.prefKnown));
  drawPlusButton(state);
  if(NEW.measure)NEW.measure();
}
/* ideas: three plain suggestions.  One fills the box and puts the cursor in it; it never sends.  They are shown only while the box is empty. */
function drawChips(){
  const group=$('start-chips');if(!group)return;
  if(!NEW.chips){
    NEW.chips=true;
    IDEAS.forEach(words=>{const chip=el('button','secondary',words);chip.type='button';chip.addEventListener('click',()=>useIdea(words));group.append(chip);});
  }
  group.hidden=!startCan()||String($('msg-text').value||'').trim()!=='';
}
function useIdea(words){
  const box=$('msg-text');if(!box||box.disabled||NEW.locked)return;
  box.value=words;countDraft();clearSendError();saveDraft();drawChips();
  box.focus();try{if(typeof box.setSelectionRange==='function')box.setSelectionRange(words.length,words.length);}catch(error){}
}
/* the draft: text only, kept in this browser (this browser's storage, never sent to the controller) for this account, so a new or reopened tab has it too; nothing else about the request is kept.  An explicit sign-out clears it (sidebar.js forget(), same key); an expired or refused sign-in keeps it for that person; another account never sees it */
function draftWho(){return ACT.session&&typeof ACT.session.principal_id==='string'?ACT.session.principal_id:'';}
function saveDraft(){
  const who=draftWho();if(!who)return;
  const value=String($('msg-text').value||'');
  try{window.localStorage.setItem(DRAFT_KEY,value.trim()?JSON.stringify({who:who,text:value}):'');}catch(error){}
}
function clearDraft(){try{window.localStorage.setItem(DRAFT_KEY,'');}catch(error){}}
function restoreDraft(){
  if(NEW.restored)return;
  const who=draftWho();if(!who)return;
  NEW.restored=true;
  const box=$('msg-text');if(!box||String(box.value||'').trim())return;
  try{
    const saved=window.localStorage.getItem(DRAFT_KEY);if(!saved)return;
    const found=JSON.parse(saved);
    if(found&&found.who===who&&typeof found.text==='string'&&found.text.trim()&&found.text.length<=NEW_LIMIT){box.value=found.text;countDraft();}
  }catch(error){}
}
/* what the closed Options line says is chosen, so a choice that is not the default is never hidden behind it */
function drawOptionsNow(){
  const node=$('start-options-now');if(!node)return;
  const parts=[];
  const group=$('work-group').value;
  if(folderPath())parts.push('folder '+folderPath());
  else if(group){const found=(ACT.groups||[]).find(item=>String(item.group_id)===group);parts.push('group '+(found&&found.label?found.label:group));}
  else if($('work-repository').value)parts.push('repository '+$('work-repository').value);
  const risk=$('work-risk').value;if(risk&&risk!==(ACT.defaultRisk||'LOW'))parts.push((RISK_WORDS[risk]||String(risk).toLowerCase())+' risk');
  if(cloudChoiceApplies())parts.push($('cloud-choice-cloud').checked?'Cloud planning: on':'Local only (not chosen)');
  else if(cloudOffered()&&nothingPicked())parts.push('Local: the controller picks the project');
  node.textContent=parts.length?'· '+parts.join(', '):'';
  drawLocalWarning();drawUnnamedNote();
}
/* the two collapsed lines: each says how many and, for what needs the person, shows it by its count and an amber mark without opening anything */
function needsPerson(view){return !!view&&!view.cleared&&(view.state==='NEEDS_CHOICE'||view.state==='PLAN_READY'||(Array.isArray(view.agent_questions)&&view.agent_questions.length>0)||!!(view.cloud_fix&&view.cloud_fix.offer==='allow'));}
function setCardSummary(key,words,level){const node=$('card-'+key+'-summary');if(!node)return;node.textContent=words;node.setAttribute('data-level',words&&level?level:'none');}
function drawCounts(){try{drawCountsNow();}catch(error){}}      /* (what the lines say can never end a refresh: a page does not call the controller unreachable because of its own drawing) */
function drawCountsNow(){
  if(PV.mode!=='start')return;
  const list=Array.isArray(ACT.requests)?ACT.requests:[];
  if(ACT.problem&&ACT.problem.kind==='absent')setCardSummary('requests','Not available on this connection','');
  else if(!ACT.requestsReady)setCardSummary('requests',ACT.problem?'Could not be loaded':'Loading…',ACT.problem?'amber':'');
  else{
    const waiting=list.filter(needsPerson).length;
    const base=list.length?plural(list.length,'request','requests')+(ACT.showCleared?' cleared':''):(ACT.showCleared?'None cleared':(ACT.cleared==='some'?'None open':'None yet'));
    setCardSummary('requests',base+(waiting?' · '+waiting+' waiting for you':''),waiting?'amber':'');
  }
  const state=ACT.itemsState||'';
  if(state==='ok'){
    const rows=(Array.isArray(ACT.items)?ACT.items:[]).filter(item=>item&&item.kind!=='WORK_PLAN').length;
    setCardSummary('needs',rows?plural(rows,'item needs you','items need you'):'Nothing needs you right now',rows?'amber':'ok');
  }else if(state==='missing')setCardSummary('needs','Not available on this connection','');
  else if(state==='failed')setCardSummary('needs','Could not be loaded','amber');
  else setCardSummary('needs','Loading…','');
  /* FC-31.5a: a line whose read succeeded with nothing in it is not drawn (the screen then looks like the approved one); one that could not be loaded, is still loading or has something in it always is.
     Your requests is also not drawn when the list is empty and askCleared found nothing cleared (Show cleared is inside it, so it stays whenever something is cleared or that read failed).  Neither line is hidden while open or holding focus; the attention line is also drawn when the address names it. */
  const asked=$('card-requests');
  if(asked){const none=ACT.requestsReady&&!ACT.problem&&!ACT.showCleared&&list.length===0&&ACT.cleared==='none';asked.hidden=none&&!lineBusy(asked);}
  const needs=$('card-needs');
  if(needs){const empty=state==='ok'&&!(Array.isArray(ACT.items)?ACT.items:[]).some(item=>item&&item.kind!=='WORK_PLAN');needs.hidden=empty&&!NEW.needsPinned&&!needsTargeted()&&!lineBusy(needs);}
}
/* sending: the old form's parameters, one by one, then work.submit as it always was */
function newFailureWords(status,body){
  const given=(body&&body.error&&typeof body.error==='object'&&body.error.message)||(body&&body.message)||'';
  const kept=' Your text is still in the box.';
  if(status===401&&!notController({body:body}))return 'This controller no longer accepts the saved access token, so nothing was sent.'+kept+' Enter a new token above.';
  if(status===412)return 'The controller changed while you were writing, so nothing was sent.'+kept+' Select Send once more.';
  if(status===422)return 'The controller refused: '+(given||'it could not take this request.')+kept;
  if(status===429)return (given||'You are sending too quickly, so nothing was sent. Wait a minute and try again.')+kept;
  return (given||('The request was not accepted (status '+status+'). Nothing was done.'))+kept;
}
function openProject(id){
  try{const here=window.location;if(here&&typeof here.assign==='function'){here.assign('/work/'+id);return true;}}catch(error){}
  return false;
}
async function sentNew(result,grouped){
  const box=$('msg-text');box.value='';countDraft();clearDraft();clearAttachments();clearFolder();resetCloudConsent();folderChosen();clearSendError();drawChips();drawOptionsNow();
  ACT.failures=0;
  const id=result&&typeof result.work_project_id==='string'&&NEW_PROJECT_ID.test(result.work_project_id)?result.work_project_id:'';
  if(id){NEW.leaving=true;said('Sent. Opening your new project. Nothing starts until you confirm the plan.');if(openProject(id)){watchOpening();return;}NEW.leaving=false;}      /* no id, or the page could not move: stay, and say what was said before */
  said(grouped?SENT_GROUP_WORDS:SENT_WORDS);
  notifyProjectsChanged();openCard('requests');
  await refreshRequests(true);schedulePoll();
}
async function sendNew(){
  if(P.busy||NEW.leaving)return;
  clearSendError();
  const state=startState();
  if(!state.send){showSendError(state.reason);return;}
  const box=$('msg-text');const request=box.value.trim();
  if(!request){showSendError('Type a question or describe the work first. There is nothing to send yet.');box.focus();return;}
  if(toolPlanner()&&request.length>TOOL_LIMIT){showSendError('This request is '+request.length.toLocaleString('en-US')+' characters, and the planner tool reads at most 16,384. Split it into smaller requests. A local model planner takes up to 100,000. Nothing was sent, and your request is still in the box.');box.focus();return;}
  const waiting=attachmentsProblem();if(waiting){showSendError(waiting);return;}
  if(askAboutFailedFiles())return;      /* FC-37.10 */
  const params=attachmentParams({request:request,risk:$('work-risk').value,kind:'AUTO'});if($('work-repository').value)params.repository_id=$('work-repository').value;
  const folder=folderPath();
  if(folder){delete params.repository_id;params.folder=folder;params.kind='WORK';}      /* FC-37.13c3: a folder is planned as work, and a repository or group is never sent with it */
  else if($('work-group').value){params.group_id=$('work-group').value;params.kind='WORK';delete params.repository_id;const selected=(ACT.groups||[]).find(group=>String(group.group_id)===$('work-group').value);if(selected)params.group_snapshot={group_id:selected.group_id,created_event:selected.created_event,members:selected.members.slice().sort()};}   /* work across a group is planned as work, never sorted */
  if(cloudChoiceApplies()&&$('cloud-choice-cloud').checked){params.allow_cloud=true;if(folder)params.folder_digest=FOLD.check.digest;}   /* the person's recorded choice; the controller checks who may grant (for a folder, only with the digest of the check on screen) */
  P.busy=true;setLocked(true);drawComposer();said(SENDING_WORDS);      /* what is on the screen is what goes: the options, the + menu and the words stay as they are until this ends */
  try{
    let reading;
    try{reading=await readPrecondition('work.submit','work');}
    catch(error){showSendError((error&&error.message||'The controller could not be reached, so nothing was sent.')+' Your text is still in the box. Select Send to try again.');return;}
    let result;
    try{result=await sendIntent(buildEnvelope('work.submit','work',params,reading.precondition_digest,randomKey()));}
    catch(error){      /* not known whether it arrived: while this page stays open (15 minutes at most) the same words go out again under the same key as the same request */
      showSendError(UNKNOWN_WORDS);      /* one message for a timeout and for a dropped connection (the shell's own timeout words repeat "look first", so the start view says it once itself) */
      return;
    }
    if(result.body&&result.body.idempotent_replay===true){showSendError((result.body.message||REPLAY_WORDS)+' Your text is still in the box, and nothing new was sent. Look at Your requests before you send it again.');load();return;}      /* (R1) */
    if(result.status===200&&result.body.outcome==='SUCCEEDED'){await sentNew(result.body.result||{},!!params.group_id);return;}
    if(result.status===401&&!notController(result))askForToken('This controller no longer accepts the saved access token. Enter a new one.');
    showSendError(newFailureWords(result.status,result.body));
  }finally{P.busy=false;if(!NEW.leaving)setLocked(false);if(statusNode().textContent===SENDING_WORDS)said('');drawComposer();}      /* (the line under the page says Sending while it waits, and nothing once the answer is in the box's own error line) */
}
function submitComposer(){return PV.mode==='start'?sendNew():sendMessage();}

/* ---- FC-32.3: files and pictures in a message ----------------------------------------------------------------------------------
   The + menu's Files and Images (enabled by the capability registry) open the browser's file picker.  Each chosen file is uploaded at once to POST /api/v1/documents (the raw body is the file, its name is the
   percent-encoded header X-ForgeCommand-Document-Name), with a status line naming the file being sent ("file 1 of 3"; the page shows no bars or timers, and a fetch cannot count bytes), and the controller answers in words (what it found, whether its text was read).  A chip under the message box shows each file; Remove
   takes it away before sending.  Sending names the files in document_ids (and send_anyway for a file with possible secrets that the person checked) of project.instruction.queue or request.direction; the controller judges
   them again.  Nothing here reads a file's content: only its name, size and type are used, and every text is set as text.  A download is a file save through the signed-in request, never shown in the page. */
const MSG={items:[],busy:0,seq:0};
const UPLOAD_ERRORS={401:'This controller no longer accepts the saved access token. Enter a new one.',
  403:'Your sign-in cannot attach files here. Sign in with an account that may send work, then try again.',
  413:'This file is larger than 10 MB. Split it into smaller files, or attach only the part that matters.',
  429:'You are uploading too quickly. Wait a few minutes, then attach the file again.'};
function chooseFiles(inputId){
  closePlus(false);
  const input=$(inputId);
  if(input&&typeof input.click==='function')input.click();
}
function pickFiles(inputId){
  const input=$(inputId);const files=Array.from(input.files||[]);
  try{input.value='';}catch(error){}
  if(PV.mode==='start'&&NEW.locked)return;      /* FC-31.5a: nothing is added while a new project's send is in flight */
  if(files.length)addFiles(files);
}
function fileKind(file){return /^image\//.test(String(file.type||''))?'image':'file';}
function liveItems(){return MSG.items.filter(item=>item.state!=='refused'&&item.state!=='gone');}
function uploadingNow(){return MSG.items.some(item=>item.state==='uploading'||item.state==='waiting');}
function readyFiles(){return MSG.items.filter(item=>item.state==='ready'&&item.id);}
function totalBytes(){return liveItems().reduce((sum,item)=>sum+item.size,0);}
function parseWords(item){
  if(item.kind==='image')return 'Picture: not read here. It is shown to a model that reads pictures only if cloud use is allowed for the request.';
  if(item.text&&item.text.status==='extracted')return 'Text read locally.';
  if(item.text)return 'Could not be read as text ('+String(item.text.reason||item.text.status)+'). It is still attached.';
  return 'Text: read as it is.';
}
function uploadFailure(status,body){
  const given=body&&typeof body.message==='string'?body.message:'';
  if(status===401&&!notController({body:body}))return UPLOAD_ERRORS[401];
  if(status===400||status===413||status===429||status===403)return given||UPLOAD_ERRORS[status];
  return given||('The controller did not accept this file (status '+status+'). It was not attached.');
}
function attachSection(){const all=C.data&&C.data.attachments;if(!all||typeof all!=='object')return null;const part=PV.mode==='start'?all.start_view:all.work_messages;return part&&typeof part==='object'?part:null;}      /* (FC-31.5: the start view's upload is the registry's start_view; a project's message uses work_messages) */
async function addFiles(files){
  const section=attachSection();const limits=section&&section.available===true?section:{};
  const each=Number(limits.max_file_bytes)||MAX_DOCUMENT_BYTES,count=Number(limits.max_files)||MAX_DOCUMENTS,all=Number(limits.max_total_bytes)||MAX_REQUEST_DOCUMENT_BYTES;
  const queue=[];
  for(const file of files){      /* every chosen file gets its chip at once; the uploads then go one after another (the controller takes two at a time for one person) */
    const item={key:++MSG.seq,name:String(file.name||'file'),size:Number(file.size)||0,state:'waiting',id:null,scan:null,text:null,kind:fileKind(file),error:'',sendAnyway:false};
    MSG.items.push(item);
    if(liveItems().length>count){item.state='refused';item.error='A message can have at most '+count+' files. Remove one, or combine some of them.';}
    else if(item.size>each){item.state='refused';item.error='This file is larger than '+sizeWords(each)+'. Split it into smaller files, or attach only the part that matters.';}
    else if(item.size<1){item.state='refused';item.error='This file is empty, so there is nothing to attach.';}
    else if(totalBytes()>all){item.state='refused';item.error='The files for one message can be at most '+sizeWords(all)+' in total. Leave some out, or attach smaller files.';}
    else queue.push([file,item]);
  }
  drawFiles();
  for(const [file,item] of queue){
    if(item.state==='gone')continue;
    item.state='uploading';drawFiles();
    MSG.busy+=1;drawComposer();
    try{
      let result;
      try{result=await postDocument(file,item.name);}catch(error){result={error:true};}
      if(item.state==='gone')continue;      /* removed while it was uploading: the answer is ignored (the controller deletes an unattached upload within a day) */
      if(result.error){item.state='refused';item.error='The controller could not be reached, so this file was not uploaded. Choose it again when the connection is back.';}
      else if(result.status===200&&result.body&&typeof result.body.document_id==='string'){
        item.state='ready';item.id=result.body.document_id;item.scan=result.body.scan||null;item.text=result.body.text||null;
        if(typeof result.body.media_type==='string'&&/^image\//.test(result.body.media_type))item.kind='image';
      }else{item.state='refused';item.error=uploadFailure(result.status,result.body);if(result.status===401&&!notController(result))askForToken(UPLOAD_ERRORS[401]);}
    }finally{MSG.busy-=1;drawComposer();}
    drawFiles();
  }
}
function removeFile(item){if(PV.mode==='start'&&NEW.locked)return;item.state='gone';MSG.items=MSG.items.filter(other=>other!==item);drawFiles();const box=$('msg-text');if(box&&typeof box.focus==='function')box.focus();}
function askAboutFailedFiles(answerWithFiles){      /* FC-37.10: a file that could not be attached is asked about, never dropped silently; the other checks keep their own words and stop first */
  if(answerWithFiles||attachmentsProblem())return false;
  const failed=MSG.items.filter(item=>item.state==='refused');if(!failed.length)return false;
  const keys=failed.map(item=>item.key),mode=PV.mode,id=PV.id,many=failed.length>1;
  openSheet({title:many?'Send without these files?':'Send without this file?',
    intro:(many?'These files could not be attached, so they would not go with the message.':'This file could not be attached, so it would not go with the message.')+' Nothing has been sent yet. To include '+(many?'them':'it')+', cancel, remove '+(many?'them':'it')+' and choose '+(many?'them':'it')+' again.',
    lists:[['Not attached',failed.map(item=>item.name+': '+item.error)]],confirmLabel:many?'Send without them':'Send without it',digest:'local',trigger:$('msg-text'),
    local:()=>{
      if(PV.mode!==mode||PV.id!==id){said('You are in a different place now, so nothing was sent. Your message is still in its box.');return;}      /* (the question belonged to the box it was asked in) */
      MSG.items=MSG.items.filter(item=>{const gone=keys.includes(item.key);if(gone)item.state='gone';return !gone;});drawFiles();
      submitComposer();      /* every check runs again on what is then on the screen */
    }});
  return true;
}
function attachmentsProblem(){
  if(uploadingNow())return 'Wait for the files to finish uploading first. Your message is still in the box.';
  const waiting=MSG.items.find(item=>item.state==='ready'&&item.scan&&item.scan.status==='findings'&&!item.sendAnyway);
  if(waiting)return 'The file '+waiting.name+' may contain secrets. Remove it, or check "Send anyway" for it if you are sure it is safe to share. Nothing was sent.';
  return '';
}
function attachmentParams(params){
  const ready=readyFiles();
  if(ready.length){params.document_ids=ready.map(item=>item.id);const anyway=ready.filter(item=>item.scan&&item.scan.status==='findings'&&item.sendAnyway).map(item=>item.id);if(anyway.length)params.send_anyway=anyway;}
  return params;
}
function clearAttachments(){
  MSG.items=MSG.items.filter(item=>item.state==='uploading'||item.state==='waiting');      /* (a file still uploading belongs to the next message) */
  drawFiles();
}
function drawFiles(){
  const list=$('msg-files');if(!list)return;
  list.hidden=MSG.items.length===0;
  list.replaceChildren(...MSG.items.map(item=>{
    const row=el('li','msg-file msg-file-'+item.state);row.dataset.file=String(item.key);
    row.append(el('strong','',item.name+' ('+sizeWords(item.size)+')'));
    if(item.state==='waiting')row.append(el('span','quiet','Waiting to upload…'));
    else if(item.state==='uploading'){
      row.append(el('span','quiet','Uploading and checking… file '+(MSG.items.filter(other=>other.state!=='refused'&&other.state!=='gone').indexOf(item)+1)+' of '+MSG.items.filter(other=>other.state!=='refused'&&other.state!=='gone').length));
    }else if(item.state==='refused')row.append(el('span','warning','Not attached: '+item.error));
    else{
      row.append(el('span',item.scan&&item.scan.status==='findings'?'doc-findings':'quiet',scanWords(item.scan)),el('span','quiet',parseWords(item)));
      if(item.scan&&item.scan.status==='findings'){
        const label=el('label','radio');const box=el('input');box.type='checkbox';box.id='msg-anyway-'+item.key;label.htmlFor=box.id;box.checked=!!item.sendAnyway;
        box.addEventListener('change',()=>{if(PV.mode==='start'&&NEW.locked){box.checked=!!item.sendAnyway;return;}item.sendAnyway=box.checked;clearSendError();});
        label.append(box,document.createTextNode(' Send anyway (I have checked this file is safe to share)'));row.append(label);
      }
    }
    const actions=el('div','buttons');
    actions.append(button('Remove','secondary small',()=>removeFile(item),'Remove '+item.name));
    row.append(actions);
    return row;
  }));
  applyLock();
}
function attachmentList(items){
  const list=el('ul','msg-files plain');
  items.forEach(file=>{
    if(!file||typeof file!=='object')return;
    const row=el('li','msg-file');row.append(el('strong','',String(file.name||'file')+' ('+sizeWords(file.size_bytes)+')'));
    row.append(el('span','quiet',file.removed?'This file was removed.':String(file.parse_words||'')));
    if(!file.removed&&typeof file.download==='string'&&/^\/api\/v1\/documents\/doc-[0-9a-f]{16}$/.test(file.download))
      row.append(button('Download','secondary small',b=>downloadAttachment(file,b),'Download '+String(file.name||'file')));
    list.append(row);
  });
  return list;
}
async function downloadAttachment(file,trigger){
  try{
    const response=await apiGet(file.download);
    if(response.notController)throw new Error((await response.json()).message);      /* (R22-READ-REFUSALS) */
    if(!response.ok)throw new Error(response.status===404?'This file is not available to you any more, so it was not downloaded.':'The controller did not send this file.');
    const blob=await response.blob();
    if(typeof URL==='undefined'||typeof URL.createObjectURL!=='function'||typeof document.createElement!=='function')return;
    const url=URL.createObjectURL(blob);const link=document.createElement('a');link.href=url;link.download=String(file.name||'file');link.rel='noopener';
    if(document.body&&typeof document.body.append==='function')document.body.append(link);link.click();
    if(typeof link.remove==='function')link.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
  }catch(error){setText('project-status',error.message||'The file could not be downloaded.');}
}

/* ---- FC-31.3 (D-091): the activity pill and the + menu ---------------------------------------------------------------------
   The pill sits above the Queued box and works like it: a header that stays put, and a click (or Enter or Space) opens the detail below it. It is drawn from GET /api/v1/work-projects/pj-.../activity, read
   inside projectSync on the page's own schedule (there is no new timer); the detailed read (?detail=1) is made only while the pill is open. The + menu is drawn from GET /api/v1/capabilities/deployment (the
   capability registry), read when the project opens and again after five minutes at most. Neither grants anything: an activity sentence and a skill name are set as text, and choosing a skill only types a
   sentence into the message. */
const CAPS_FRESH_MS=5*60*1000,CAPS_RETRY_MS=30*1000;
const A={project:'',data:null,failed:false,open:false,filter:'',labels:{},options:'',serial:0};
const C={data:null,failed:false,at:0,retryAt:0,asked:false,open:false,skillsOpen:false,items:[],sig:'',count:0,canSend:true};
const ACTIVITY_WORDS={working:'Working',waiting:'Waiting',blocked:'Blocked'};
const ACTIVITY_TONE={working:'ok',waiting:'neutral',blocked:'warn'};
const CAPS_FAILED='Capabilities could not be read; try again shortly';
const CAPS_LOADING='Reading what this deployment can do…';
const NO_SKILLS='No skills are available to you';
const CANNOT_SEND='You cannot send messages in this project.';
function count0(value){return Math.max(0,Math.floor(Number(value)||0));}
function plural(count,one,many){return count+' '+(count===1?one:many);}
async function readActivity(){
  if(A.project!==PV.id){A.project=PV.id;A.data=null;A.failed=false;A.filter='';A.labels={};A.options='';}
  const asked=A.project,serial=++A.serial;
  try{
    const result=await readJson(projectBase()+'/activity'+(A.open?'?detail=1':''));
    if(serial!==A.serial||asked!==PV.id)return;      /* a newer read, or another project, has taken over */
    const body=result.body;
    if(result.ok&&body&&Array.isArray(body.agents)&&body.summary&&typeof body.summary==='object'){A.data=body;A.failed=false;}
    else A.failed=true;
  }catch(error){if(serial===A.serial)A.failed=true;}
  drawActivity();
}
function activityAgents(){return A.data&&Array.isArray(A.data.agents)?A.data.agents.filter(item=>item&&typeof item==='object'&&typeof item.agent_key==='string'):[];}
function activityOption(value,label){const node=el('option','',label);node.value=value;return node;}
function drawAgentFilter(agents){
  const select=$('activity-filter');if(!select)return;
  agents.forEach(item=>{A.labels[item.agent_key]=String(item.label||item.agent_key);});
  const keys=agents.map(item=>item.agent_key);
  if(A.filter&&keys.indexOf(A.filter)<0)keys.push(A.filter);      /* the choice survives a refresh even when that agent is not working just now */
  const signature=JSON.stringify(keys.map(key=>[key,A.labels[key]||key]));
  if(signature!==A.options){A.options=signature;select.replaceChildren(activityOption('','All agents'),...keys.map(key=>activityOption(key,A.labels[key]||key)));}
  select.value=A.filter;
}
function activityTaskRows(agent){
  const rows=[];
  (Array.isArray(agent.tasks)?agent.tasks:[]).forEach(task=>{
    if(!task||typeof task!=='object')return;
    const line=el('p','activity-task',String(task.title||'A step'));
    if(task.state&&task.state!==agent.state&&ACTIVITY_WORDS[task.state])line.append(el('span','quiet','This step is '+ACTIVITY_WORDS[task.state].toLowerCase()));
    if(task.started_at)line.append(el('span','quiet','Started '+stampWords(task.started_at)));
    const latest=task.latest&&typeof task.latest==='object'?task.latest:null;
    line.append(el('span','quiet',latest&&latest.summary?'Latest: '+String(latest.summary)+(latest.at?' ('+stampWords(latest.at,true)+')':''):'Nothing recorded yet'));
    rows.push(line);
    const events=A.data&&A.data.detail&&typeof A.data.detail==='object'?A.data.detail[task.attempt_id]:null;
    if(Array.isArray(events)&&events.length){
      const list=el('ol','activity-events');
      events.slice(0,10).forEach(event=>{if(event&&typeof event==='object')list.append(el('li','',stampWords(event.at)+': '+String(event.summary||'')));});
      rows.push(list);
    }
  });
  return rows;
}
function activityRow(agent){
  const item=el('li','activity-agent');
  const head=el('h3');head.append(el('span','',String(agent.label||agent.agent_key)),pill(ACTIVITY_WORDS[agent.state]||'State not recognized',ACTIVITY_TONE[agent.state]||'neutral'));
  item.append(head,...activityTaskRows(agent));
  return item;
}
function newestActivityLine(){
  let best='',bestAt='';
  activityAgents().forEach(agent=>(Array.isArray(agent.tasks)?agent.tasks:[]).forEach(task=>{
    if(!task||typeof task!=='object')return;
    const latest=task.latest&&typeof task.latest==='object'?task.latest:null;
    const text=latest&&typeof latest.summary==='string'&&latest.summary?latest.summary:(typeof task.title==='string'?task.title:'');
    const at=String((latest&&latest.at)||task.started_at||'');
    if(text&&(!best||at>bestAt)){best=text;bestAt=at;}
  }));
  return best;
}
function drawActivity(){
  const toggle=$('activity-toggle');if(!toggle)return;
  const title=$('activity-title'),sub=$('activity-sub'),detail=$('activity-detail');
  if(A.failed||!A.data){
    title.replaceChildren(document.createTextNode(A.failed?'Agent activity could not be read just now':'Reading agent activity…'));
    sub.textContent=A.failed?'It is tried again automatically.':'';
    if($('activity-waiting'))$('activity-waiting').replaceChildren();
  }else{
    const summary=A.data.summary,agents=count0(summary.agents),blocked=count0(summary.blocked),hidden=count0(summary.hidden_tasks);
    const waiting=count0(summary.waiting),wait=$('activity-waiting');
    if(wait)wait.replaceChildren(...(agents>0&&waiting>0?[pill(waiting+' waiting','warn')]:[]));      /* FC-31.7d: the waiting pill sits at the right end and is absent at 0 */
    if(agents===0)title.replaceChildren(document.createTextNode('No agents working'));
    else{
      const newest=newestActivityLine();
      const nodes=[el('span','activity-icon'),document.createTextNode(plural(count0(summary.working),'agent','agents')+' working'+(newest?' · ':''))];
      nodes[0].setAttribute('aria-hidden','true');
      if(newest)nodes.push(el('span','activity-newest quiet',newest));      /* text only, never markup */
      nodes.push(document.createTextNode(' · '));
      nodes.push(blocked?el('span','activity-blocked',blocked+' blocked'):document.createTextNode('0 blocked'));
      title.replaceChildren(...nodes);
    }
    const parts=[];
    if(hidden)parts.push('and '+plural(hidden,'task','tasks')+' not shared with you');
    if(A.data.truncated===true)parts.push('the list is not complete');
    sub.textContent=parts.join(' · ');
  }
  toggle.setAttribute('aria-expanded',A.open?'true':'false');
  detail.hidden=!A.open;
  if(A.open){
    const agents=activityAgents();
    drawAgentFilter(agents);
    const shown=A.filter?agents.filter(item=>item.agent_key===A.filter):agents;
    const list=$('activity-list');
    list.replaceChildren(...(A.failed||!A.data?[el('li','activity-empty quiet','The activity could not be read just now.')]:
      shown.length?shown.map(activityRow):[el('li','activity-empty quiet',A.filter?'This agent is not working on this project right now.':'No agents are working on this project right now.')]));
  }
  if(P.measureDock)P.measureDock();
}

/* ---- the capability registry and the + menu ---- */
function capsDue(){const now=Date.now();return !C.asked||(C.failed?now>=C.retryAt:now-C.at>=CAPS_FRESH_MS);}
async function readCapabilities(){
  const now=Date.now();C.asked=true;
  try{
    const result=await readJson('/api/v1/capabilities/deployment');
    const body=result.body;
    if(result.ok&&body&&typeof body==='object'&&body.attachments&&typeof body.attachments==='object'){C.data=body;C.failed=false;C.at=now;}
    else{C.failed=true;C.retryAt=now+CAPS_RETRY_MS;}
  }catch(error){C.failed=true;C.retryAt=now+CAPS_RETRY_MS;}
  let signature='';try{signature=C.failed?'failed':JSON.stringify(C.data);}catch(error){signature='';}
  try{drawFolderField();}catch(error){}      /* FC-37.13c3 */
  if(signature!==C.sig){C.sig=signature;drawPlus();}      /* (an open menu is not redrawn when nothing changed, so focus stays where it is) */
}
function capsReason(section){const value=section&&typeof section==='object'&&section.available!==true&&section.reason;return typeof value==='string'?value:'';}
function plusEntries(){
  if(C.failed)return {files:CAPS_FAILED,images:CAPS_FAILED,filesOn:false,imagesOn:false,skills:CAPS_FAILED,list:[]};
  if(!C.data)return {files:CAPS_LOADING,images:CAPS_LOADING,filesOn:false,imagesOn:false,skills:CAPS_LOADING,list:[]};
  const work=attachSection();
  const on=!!(work&&work.available===true);
  const analysis=C.data.image_analysis&&typeof C.data.image_analysis==='object'?C.data.image_analysis:null;
  const analysisWords=analysis&&typeof analysis.reason==='string'?analysis.reason:'';
  /* FC-32.3: Files and Images are enabled when the registry says this reader can attach; otherwise the registry's own reason is shown.  The limits are the registry's, read as numbers only. */
  const files=on?FILES_HINT(work):(capsReason(work)||'Files cannot be attached to messages here.');
  const images=on?(analysisWords?analysisWords+' You can still attach a picture: you will be asked before anything is read in the cloud.':'A picture can be read here.'):(capsReason(work)||'Pictures cannot be attached to messages here.');
  const skills=C.data.skills&&typeof C.data.skills==='object'?C.data.skills:null;
  const list=skills&&skills.available===true&&Array.isArray(skills.items)?skills.items.filter(item=>item&&typeof item==='object'&&typeof item.name==='string'&&item.name):[];
  if(!C.canSend)return {files:on?CANNOT_SEND:files,images:on?CANNOT_SEND:images,filesOn:false,imagesOn:false,skills:CANNOT_SEND,list:[]};      /* the message box is not usable by this reader, so nothing can be added to it */
  return {files:files,images:images,filesOn:on,imagesOn:on,skills:list.length?'':(capsReason(skills)||NO_SKILLS),list:list};
}
function FILES_HINT(work){
  const each=Number(work&&work.max_file_bytes)||MAX_DOCUMENT_BYTES,count=Number(work&&work.max_files)||MAX_DOCUMENTS,total=Number(work&&work.max_total_bytes)||MAX_REQUEST_DOCUMENT_BYTES;
  return 'Text, Markdown, CSV, JSON, PDF and Word (.docx) files, up to '+sizeWords(each)+' each, '+count+' files and '+sizeWords(total)+' in all.';
}
function plusItem(label,reason,enabled,onChoose,extra){
  const wrap=el('div','plus-item');
  const choice=el('button','',label);choice.type='button';choice.setAttribute('role','menuitem');choice.tabIndex=-1;
  if(!enabled)choice.setAttribute('aria-disabled','true');
  if(extra)Object.keys(extra).forEach(name=>choice.setAttribute(name,extra[name]));
  choice.addEventListener('click',()=>{if(enabled)onChoose();});
  wrap.append(choice);C.items.push(choice);
  if(reason){const why=el('p','quiet plus-reason',reason);C.count+=1;why.id='plus-reason-'+C.count;why.setAttribute('id','plus-reason-'+C.count);choice.setAttribute('aria-describedby','plus-reason-'+C.count);wrap.append(why);}
  return wrap;
}
function toggleSkills(){
  C.skillsOpen=!C.skillsOpen;drawPlus();
  const target=C.skillsOpen?C.items.find(node=>node.getAttribute('data-skill')==='1'):C.items[2];      /* (the menu is drawn again, so focus is put back: on the first skill, or on Skills) */
  if(target)target.focus();
}
function drawPlus(){
  const menu=$('plus-menu');if(!menu)return;
  C.items=[];
  if(!C.open){return;}
  const entries=plusEntries();
  const nodes=[plusItem('Files',entries.files,!!entries.filesOn,()=>chooseFiles('msg-file-input')),plusItem('Images',entries.images,!!entries.imagesOn,()=>chooseFiles('msg-image-input'))];
  const skillsOn=!entries.skills&&entries.list.length>0;
  nodes.push(plusItem('Skills',entries.skills,skillsOn,toggleSkills,
    skillsOn?{'aria-haspopup':'menu','aria-expanded':C.skillsOpen?'true':'false'}:null));
  if(skillsOn&&C.skillsOpen){
    const group=el('div','plus-skills');group.setAttribute('role','group');group.setAttribute('aria-label','Skills');
    entries.list.forEach(skill=>{
      const item=plusItem(String(skill.name),typeof skill.description==='string'?skill.description:'',true,()=>insertSkill(String(skill.name)),{'data-skill':'1'});
      group.append(item);
    });
    nodes.push(group);
  }
  menu.replaceChildren(...nodes);
}
function insertSkill(name){
  const box=$('msg-text');if(!box||box.disabled){closePlus(false);return;}
  const sentence='Use the skill "'+name+'".';
  const value=String(box.value||'');
  if(value.length+sentence.length>20000){closePlus(true);showSendError('This message is too long to add a skill sentence. Shorten it first.');return;}
  let start=Number(box.selectionStart),end=Number(box.selectionEnd);
  if(!Number.isFinite(start)||start<0||start>value.length)start=value.length;
  if(!Number.isFinite(end)||end<start||end>value.length)end=start;
  box.value=value.slice(0,start)+sentence+value.slice(end);
  const at=start+sentence.length;
  try{if(typeof box.setSelectionRange==='function')box.setSelectionRange(at,at);}catch(error){}
  countDraft();clearSendError();closePlus(false);
  box.focus();
  said('Added a sentence about the skill "'+name+'" to your message. It grants nothing; the skill rules are unchanged.');
}
function openPlus(focusFirst){
  const button=$('plus-button'),menu=$('plus-menu');if(!button||!menu)return;
  if(PV.mode==='start'&&NEW.locked)return;
  C.open=true;C.skillsOpen=false;drawPlus();
  menu.hidden=false;button.setAttribute('aria-expanded','true');
  if(focusFirst&&C.items.length)C.items[0].focus();
}
function closePlus(returnFocus){
  const button=$('plus-button'),menu=$('plus-menu');
  C.open=false;C.skillsOpen=false;C.items=[];
  if(menu){menu.hidden=true;menu.replaceChildren();}
  if(button){button.setAttribute('aria-expanded','false');if(returnFocus)button.focus();}
}
function plusKey(event){
  if(!C.open)return;
  const items=C.items;
  const at=items.indexOf(document.activeElement);
  if(event.key==='Escape'){event.preventDefault();closePlus(true);}
  else if(event.key==='Tab')closePlus(false);
  else if(!items.length)return;
  else if(event.key==='ArrowDown'){event.preventDefault();items[(at+1)%items.length].focus();}
  else if(event.key==='ArrowUp'){event.preventDefault();items[(at<=0?items.length:at)-1].focus();}
  else if(event.key==='Home'){event.preventDefault();items[0].focus();}
  else if(event.key==='End'){event.preventDefault();items[items.length-1].focus();}
}
function insidePlus(node){
  const button=$('plus-button'),menu=$('plus-menu');
  for(let at=node,steps=0;at&&steps<50;at=at.parentNode||at.parent,steps+=1)if(at===button||at===menu)return true;
  return false;
}
/* issue row 99: the Skills entry draws the menu again while its own click is still travelling, so by the time the document hears it the clicked node has no parent.  The path the
   browser recorded when the click was sent still holds the menu. */
function clickedInPlus(event){
  const path=typeof event.composedPath==='function'?event.composedPath():null;
  return path?path.indexOf($('plus-menu'))>=0||path.indexOf($('plus-button'))>=0:insidePlus(event.target);
}
function plusButtonKey(event){
  if(event.key==='ArrowDown'||event.key==='ArrowUp'){event.preventDefault();if(!C.open)openPlus(true);else plusKey(event);}
  else if(C.open)plusKey(event);
}
function drawPlusButton(state){
  const button=$('plus-button');if(!button)return;
  button.disabled=PV.mode==='start'&&NEW.locked;      /* always reachable, so the reasons for Files and Images can be read even by a reader who cannot send (FC-31.5a: except while a new project's send is in flight) */
  if(C.canSend!==state.send){C.canSend=state.send;if(C.open)drawPlus();}
}

/* ---- the whole project view, on the page's own schedule ---- */
/* UI-06: the sentence a failed sync wrote stays until the next sync that answers; then it goes (and only it: another sentence in the same place is left) */
function clearSyncNote(){
  if(!P.syncNote)return;
  const node=$('project-status');if(node&&node.textContent===P.syncNote)node.textContent='';
  P.syncNote='';
}
async function projectSync(full){
  if(PV.mode!=='project'||P.gone||P.syncing)return;
  wireProject();
  P.syncing=true;
  try{
    if(!(await readProject()))return;
    clearSyncNote();
    const count=Number(P.project.queued_instructions)||0;
    const open=P.instructions.some(item=>item.state==='QUEUED'||item.state==='STARTED');
    if(full||!P.instructionsAsked||count!==P.queuedCount||open)await readInstructions();
    P.queuedCount=count;
    if(full||!P.decisionsAsked||(Number(P.project.pending_decisions)||0)!==P.decisionsPending||P.decisionsPending>0)await readDecisions();
    if(full||!P.grantsAsked)await readGrants();      /* FC-32.2: never throws; the list is simply not shown when the controller does not answer */      /* FC-31.2: the cards and the header link follow the controller's list */
    if(full||!P.prefKnown)await readPreference();
    if(!P.opened)await openThread();
    else if(full&&P.jumped)drawThreadTop();
    else{P.latest=Math.max(P.latest,Number(P.project.latest_seq)||0);await readNewer();}
    await readActivity();      /* FC-31.3: never throws; the pill says so itself when the controller does not answer */
    if(capsDue())await readCapabilities();
    drawQueued();drawComposer();if(P.measureDock)P.measureDock();      /* (the dock may have changed height: measured again now as well as by the observer) */
  }catch(error){
    ACT.failures+=1;shellFailed();
    if(!P.opened){setText('thread-note','The conversation could not be loaded. The controller did not answer. It is tried again automatically; select Refresh to try now.');$('thread-note').hidden=false;}
    else{P.syncNote='The controller did not answer just now. This page keeps trying.';setText('project-status',P.syncNote);}
  }finally{P.syncing=false;}
}
/* FC-31.2: the dock (Queued box and message box) is sticky at the bottom of the screen.  Its real height is kept in --dock-height on the project view (through the style object, never an inline
   attribute), so the page and the thread leave room for it and nothing that can be acted on stays hidden beneath it. */
function trackDock(dockId,viewId){
  const dock=$(dockId),view=$(viewId);
  if(!dock||!view||!view.style||typeof view.style.setProperty!=='function')return null;
  const measure=()=>{let height=0;try{height=Math.ceil(dock.getBoundingClientRect().height);}catch(error){height=0;}view.style.setProperty('--dock-height',(height>0?height:0)+'px');};
  measure();
  const Observer=window.ResizeObserver;
  if(typeof Observer==='function'){try{new Observer(measure).observe(dock);return measure;}catch(error){}}
  if(typeof window.addEventListener==='function')window.addEventListener('resize',measure);
  return measure;
}
/* the message box's own wiring, shared by a project and the start view (FC-31.5): the + menu, the file pickers, the two send modes, the text, Enter and the form */
function wireComposer(){
  if(wireComposer.done)return;wireComposer.done=true;
  $('plus-button').addEventListener('click',()=>{if(C.open)closePlus(false);else openPlus(true);});
  $('plus-button').addEventListener('keydown',plusButtonKey);
  $('plus-menu').addEventListener('keydown',plusKey);
  if(typeof document.addEventListener==='function')document.addEventListener('click',event=>{if(C.open&&!clickedInPlus(event))closePlus(false);});
  $('msg-file-input').addEventListener('change',()=>pickFiles('msg-file-input'));      /* FC-32.3 */
  $('msg-image-input').addEventListener('change',()=>pickFiles('msg-image-input'));
  $('mode-queue').addEventListener('click',()=>setMode('queue'));
  $('mode-steer').addEventListener('click',()=>setMode('steer'));
  $('mode-select').addEventListener('change',()=>setMode($('mode-select').value==='steer'?'steer':'queue'));
  $('msg-text').addEventListener('input',()=>{countDraft();clearSendError();if(PV.mode==='start'){saveDraft();drawChips();}});
  $('msg-text').addEventListener('keydown',composerKey);
  $('composer').addEventListener('submit',event=>{event.preventDefault();submitComposer();});
}
function wireProject(){
  if(P.wired)return;P.wired=true;P.measureDock=trackDock('compose-area','project-view');
  const thread=threadEl();
  thread.addEventListener('scroll',onThreadScroll);
  thread.addEventListener('keydown',holdThreadKeys);
  ['wheel','touchstart','pointerdown','keydown'].forEach(name=>thread.addEventListener(name,stopFollowing,{passive:true}));
  $('thread-earlier').addEventListener('click',loadOlder);
  $('new-messages-button').addEventListener('click',jumpToNew);
  $('thread-latest').addEventListener('click',backToNewest);
  $('search-form').addEventListener('submit',runSearch);
  $('queued-toggle').addEventListener('click',()=>{const open=$('queued-toggle').getAttribute('aria-expanded')==='true';P.queuedOpen=!open;drawQueued();});
  $('activity-toggle').addEventListener('click',()=>{A.open=!A.open;drawActivity();if(A.open)readActivity();});      /* FC-31.3: opening asks for the detail at once; closing stops asking for it */
  $('activity-filter').addEventListener('change',()=>{A.filter=$('activity-filter').value||'';drawActivity();});
  wireComposer();
  $('answer-yes').addEventListener('click',()=>{chooseAnswer('answer');const next=!$('answer-no').hidden?$('answer-no'):$('msg-text');next.focus();});
  $('answer-no').addEventListener('click',()=>{chooseAnswer('instruction');const next=!$('answer-yes').hidden?$('answer-yes'):$('msg-text');next.focus();});
  $('answer-pick').addEventListener('change',pickQuestion);
  $('answer-card').addEventListener('click',showCard);
  const dirsToggle=$('dirs-toggle');if(dirsToggle)dirsToggle.addEventListener('click',()=>{P.dirsOpen=!P.dirsOpen;drawDirectories();});
  const dirsAsk=$('dirs-ask');if(dirsAsk)dirsAsk.addEventListener('click',()=>openAskDirectory(dirsAsk));
  [['ctl-pause','pause'],['ctl-resume','resume'],['ctl-end','end'],['ctl-continue','continue'],['ctl-unarchive','unarchive'],['ctl-share','share']].forEach(([id,kind])=>{const node=$(id);if(node)node.addEventListener('click',()=>openControl(kind,node));});
  if(typeof document.addEventListener==='function')document.addEventListener('forgecommand:projects-changed',event=>{if(event&&event.detail&&event.detail.source==='work')return;if(!P.syncing)load();});      /* FC-32.1a: the sidebar changed a project (shared, renamed, archived...): read it again */
  const decisions=$('project-decisions');
  if(decisions)decisions.addEventListener('click',event=>{if(!P.newestPending)return;event.preventDefault();openAround(P.newestPending,false).catch(()=>setText('project-status','That message could not be loaded. The controller did not answer. Try again.'));});      /* in the page when the message is known; the link itself is the same path */
}
applyView();
