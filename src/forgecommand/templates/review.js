'use strict';
/* Stage 16b (D-023): the review page for one request. It holds no data of its own: everything comes from the controller's records through
   the authenticated API. The token stays in this tab (sessionStorage) and travels only in the Authorization header. A decision is made in
   the confirmation sheet, bound to the state shown here, and the controller re-checks it. Nothing on this page publishes anything. */
const $=id=>document.getElementById(id);
const REVIEW={lastRead:false,reading:false,session:null,data:null,sheet:null,diffs:{},folderSaid:null,folderSaidNode:null,listGen:0,listIds:[],cards:{},failedCards:{},decided:null};      /* (UI-17: cards holds the last good review read of each listed request; decided is the one request whose card is read again after a decision) */      /* (folderSaid: the controller's words about a refused folder act, held with the step whose block shows them) */
const DIFF_PAGE=200;
const DONE_WORDS={
  'task.approve':'Approved. Your decision is recorded. ForgeCommand never pushes or publishes; publishing stays a manual step.',
  'task.reject':'Rejected. The task goes back for rework: a new attempt is queued with your direction, or it waits for you when its attempts are spent. The candidate and its evidence are kept.',
  'task.retry':'A new attempt is queued for the task. Nothing already produced was deleted.',
  'task.cancel':'Cancel requested. The worktree and any result already produced are kept.',
  'task.retry_with_directions':'Your directions are recorded and the work is being retried.',
  'runtime.declare_ended':'The run is recorded as ended and its capacity is released. The task has moved on.',
  'runtime.acknowledge_failure':'Acknowledged. The failed worker and its preserved result were not changed.',
  'folder.write':'The write finished. The folder block of the step says what was done.',
  'folder.restore':'The restore finished. The folder block of the step says what was put back and what was left as it is.',
  'changeset.approve':'Approved: every repository\'s change was approved together. In SHADOW mode nothing was merged; each repository\'s branch waits for you to take it.',
  'changeset.reject':'Rejected: every step that changed files goes back for another attempt with your directions, and the set is decided again when they have all finished.'
};
function el(tag,className,value){const result=document.createElement(tag);if(className)result.className=className;if(value!==undefined&&value!==null)result.textContent=String(value);return result;}
function clear(target){target.replaceChildren();}
/* a person sees a step by its name; the raw id stays in element ids, request targets and Technical details */
function taskName(task){const said=task&&typeof task.title==='string'?task.title.trim():'';return said||'this step';}
function empty(target,message){clear(target);target.append(el('p','empty',message));}
function words(value){if(typeof value!=='string'||!value)return 'unknown';const said=value.replaceAll('_',' ').toLowerCase();return said==='cancelled'?'canceled':said==='cancelling'?'canceling':said;}      /* R20: a stored two-L state is worded in American English; the value itself is unchanged */
function savedToken(){try{const value=window.sessionStorage.getItem('forgecommand.token');if(value)return value;}catch(error){}try{return window.localStorage.getItem('forgecommand.token')||'';}catch(error){return '';}}   /* this tab first; a remembered sign-in (Stage 17a.4) lives in this browser */
function authHeaders(extra){const headers=Object.assign({},extra||{});const token=savedToken();if(token)headers.Authorization='Bearer '+token;return headers;}
let serverOffset=0;
function noteServerTime(response){const stamp=Date.parse(response.headers.get('Date')||'');if(!Number.isNaN(stamp))serverOffset=stamp-Date.now();}
/* FC-37.1 (U9, S5): when the shared shell script is there (it always is in a browser: every page loads it first), reads, the envelope clock and intents go through it, so each has the shared deadline and an unknown outcome
   keeps its idempotency key.  The copies below are the same calls without it, used only where this script runs alone (a test). */
function shellDoor(){const door=window.ForgeShell;return door&&door.act&&door.net&&typeof door.get==='function'?door:null;}
/* R22: a post made without the shell is read through the same reader (theme.js), so a refusal from a proxy in front reads as that; notController says it was one, and then no password or code is asked for again */
function answerOf(path,init,response){const reader=window.ForgeAnswer&&window.ForgeAnswer.read;return reader?reader(path,init,response):response;}
function notController(result){return !!(window.ForgeAnswer&&window.ForgeAnswer.notController(result));}
const REPLAY_WORDS='The controller already had this exact request on record, so it answered from that record and did nothing new. It was done earlier, and this answer says nothing about the state now. The page was refreshed: look at the current state before you decide anything.';      /* the same words as shell.js: an answer that came from the record of an earlier request is never shown as the result of this one */
function unknown(error,fallback){return error&&error.outcomeUnknown&&error.message?error.message:fallback;}      /* a send that ended without an answer: the outcome is unknown, in the shell's words */
async function apiGet(path){const door=shellDoor();if(door)return door.get(path);const response=await fetch(path,{credentials:'omit',cache:'no-store',headers:authHeaders({})});noteServerTime(response);return answerOf(path,{},response);}
function randomKey(){const bytes=new Uint8Array(16);window.crypto.getRandomValues(bytes);return 'ui-'+Array.from(bytes,byte=>byte.toString(16).padStart(2,'0')).join('');}
function sentenceWords(words,field){const door=window.ForgeShell;return door&&typeof door.sentenceTime==='function'?door.sentenceTime(words,field):words;}      /* FC-31.6g3 (D-129): the UTC time inside a controller sentence, in the viewer's zone; a missing shell keeps the words */
function markedWords(tag,className,value){const door=window.ForgeShell;return door&&typeof door.codeText==='function'?door.codeText(tag,className,value):el(tag,className,value);}      /* R24-CANNOT-START-SHORT: `marked` commands in a controller sentence are drawn as code */
function clockWords(value){const door=window.ForgeShell;const read=door&&typeof door.when==='function'?door.when(value,{exact:true}):null;return read===null?text(value):read;}      /* FC-31.6g2 (D-129): a time inside a sentence, in the viewer's time zone (exact form); unreadable keeps its own words */
function stamp(seconds){return new Date(seconds*1000).toISOString().replace('.000Z','Z');}
function buildEnvelope(intent,target,params,digest,key){const door=shellDoor();if(door)return door.act.buildEnvelope(intent,target,params,digest,key);const issued=Math.floor((Date.now()+serverOffset)/1000)-2;const envelope={schema_version:'1.0',intent_type:intent,target:target,params:params,idempotency_key:key,issued_at:stamp(issued),expires_at:stamp(issued+300)};if(digest)envelope.precondition_digest=digest;return envelope;}
async function sendIntent(envelope){const payload=JSON.stringify(envelope);if(new TextEncoder().encode(payload).length>16000)return {status:413,body:{message:'This is too long to send in one request. Shorten the text and try again.'}};const door=shellDoor();if(door)return door.act.sendIntent(envelope);const init={method:'POST',credentials:'omit',cache:'no-store',headers:authHeaders({'Content-Type':'application/json'}),body:payload};const response=await answerOf('/api/v1/intents',init,await fetch('/api/v1/intents',init));noteServerTime(response);let body={};try{body=await response.json();}catch(error){body={};}if(response.status===200&&body&&body.idempotent_replay===true)body={outcome:'ALREADY_DONE',idempotent_replay:true,message:REPLAY_WORDS};return {status:response.status,body:body};}
async function readPrecondition(intent,target){const response=await apiGet('/api/v1/intents/precondition?type='+encodeURIComponent(intent)+'&target='+encodeURIComponent(target));if(response.notController)throw new Error((await response.json()).message);if(response.status===401||response.status===403)throw new Error('Your sign-in is not allowed to do that. Ask an administrator to change what it may do.');if(!response.ok)throw new Error('The controller could not read the current state, so nothing was done.');return response.json();}
function said(message,body){const node=$('action-status');node.textContent=message;refusalNote(node,body);}
function allowed(intent){return !!(REVIEW.session&&REVIEW.session.actions&&REVIEW.session.actions.includes(intent));}
function button(label,className,handler,aria){const b=el('button',className||'',label);b.type='button';if(aria)b.setAttribute('aria-label',aria);b.addEventListener('click',()=>handler(b));return b;}
function listLines(target,label,lines){if(!lines||!lines.length)return;const block=el('div','item');block.append(el('span','item-label',label));const list=el('ul','plain');lines.forEach(line=>list.append(el('li','',line)));block.append(list);target.append(block);}
function factRows(target,rows){rows.forEach(([label,value])=>{const row=el('div','item');row.append(el('span','item-label',label),el('strong','',value));target.append(row);});}
function requestId(){try{const match=/^\/review\/(rq-[0-9a-f]{16})$/.exec(window.location.pathname);return match?match[1]:null;}catch(error){return null;}}
function askForToken(reason){const panel=$('token-panel');panel.hidden=false;$('token-help').textContent=reason;$('token-input').focus();return reason;}
function githubLink(value){return typeof value==='string'&&/^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/tree\/[A-Za-z0-9._\/-]+$/.test(value)?value:null;}

/* ---- loading ---- */
/* FC-31.6e2c (D-170): a read that fails or is refused says its sentence once (in #state), shows "Not shown" where the review would be, and tells the shell (markFailed) so the header never says "Updated" over it; the shell's ticker reads again only while the last read failed */
const NOT_SHOWN='Not shown: the review could not be read.';
function notRead(){
  empty($('summary'),NOT_SHOWN);empty($('steps'),NOT_SHOWN);clear($('summary-pills'));REVIEW.lastRead=false;
  if(window.ForgeShell&&typeof window.ForgeShell.markFailed==='function')window.ForgeShell.markFailed();
  return false;
}
/* UX-09: a review that does not exist (decided or removed by someone else, or in a project this person is not in) is said once, with the way on, and the page stops reading it until Refresh is pressed */
const NOT_FOUND_WORDS='This review was not found. It may already have been decided or removed, or it may belong to a project you are not a member of.';
function notFound(){
  REVIEW.gone=true;REVIEW.lastRead=false;REVIEW.data=null;
  ['summary-panel','tasks','steps-panel','request-quiet','back-buttons','token-panel'].forEach(id=>{$(id).hidden=true;});
  clear($('summary-pills'));
  $('page-title').textContent='Review not found';
  try{document.title='ForgeCommand: Review not found';}catch(error){}
  const old=$('review-gone');if(old)old.remove();
  const panel=el('section','panel');panel.id='review-gone';panel.append(el('p','',NOT_FOUND_WORDS));
  const links=el('div','buttons');const back=el('a','button-link','Back to Review');back.setAttribute('href','/review');links.append(back);panel.append(links);
  $('main').insertBefore(panel,$('summary-panel'));
  if(window.ForgeShell&&typeof window.ForgeShell.markUpdated==='function')window.ForgeShell.markUpdated();
  return false;
}
function notGone(){      /* a later read found the review: put the page back */
  const panel=$('review-gone');if(!panel)return;panel.remove();
  ['summary-panel','tasks','steps-panel','request-quiet','back-buttons'].forEach(id=>{$(id).hidden=false;});
  $('page-title').textContent='Review';try{document.title='ForgeCommand: Review';}catch(error){}
}
async function load(){
  if(window.ForgeShell&&typeof window.ForgeShell.refreshNow==='function')window.ForgeShell.refreshNow();
  return read();
}
async function read(){
  if(listPage())return readList();
  const status=$('state');const id=requestId();
  if(!id){status.textContent='This address is not a request review page. Go back to the Work page.';return notRead();}
  status.textContent='';REVIEW.reading=true;REVIEW.gone=false;
  try{
    try{const response=await apiGet('/api/v1/session');if(!response.notController)REVIEW.session=response.ok?await response.json():null;}catch(error){REVIEW.session=null;}
    const response=await apiGet('/api/v1/requests/'+id+'/review');
    if(response.notController){status.textContent=(await response.json()).message;return notRead();}      /* (R22-READ-REFUSALS) */
    if(response.status===401){status.textContent=askForToken(savedToken()?'This controller refused the saved access token (it may be expired or revoked). Enter a new token with the read scope.':'This page needs an access token with the read scope. It is kept only for this browser tab and sent in a header, never in a cookie.');return notRead();}
    if(response.status===403){status.textContent=askForToken('This access token is valid but does not have the read scope. Enter a token that does.');return notRead();}
    $('token-panel').hidden=true;
    let body={};try{body=await response.json();}catch(error){body={};}
    if(response.status===404){return notFound();}
    if(!response.ok){status.textContent=body.message||('The controller could not show this review (status '+response.status+'). Nothing was changed.');return notRead();}
    notGone();REVIEW.data=body;render(body);status.textContent='';REVIEW.lastRead=true;if(window.ForgeShell&&typeof window.ForgeShell.markUpdated==='function')window.ForgeShell.markUpdated();
    return true;
  }catch(error){status.textContent='The controller did not answer. It may be stopped or the network may be down. Select Refresh to try again.';return notRead();}
  finally{REVIEW.reading=false;}
}

/* ---- FC-31.8b: the list of requests waiting for review (/review). Read only: one card each, the full review one link away. Text only through textContent. ---- */
function listPage(){try{return window.location.pathname==='/review';}catch(error){return false;}}
function safeReviewPath(value){return typeof value==='string'&&/^\/review\/rq-[0-9a-f]{16}$/.test(value)?value:null;}
const LIST_REQUEST_ONLY=['request-quiet','back-buttons','summary-panel','tasks','steps-panel','action-sheet'];      /* (FC-31.8c: action-status stays: the list says what a decision did there) */
const LIST_TITLE_MAX=90;
function enterList(){LIST_REQUEST_ONLY.forEach(id=>{if(id==='action-sheet'&&REVIEW.sheet)return;$(id).hidden=true;});      /* (FC-31.8c: a read of the list never closes a sheet that is open, e.g. one showing the controller's refusal) */
  $('list-quiet').hidden=false;$('review-list').hidden=false;}
/* issue 192: a title made from the request's first line leaves out the Markdown marks in front of it (heading, quote, list, rule) and its bold marks */
/* Trim from the end with a loop: a regex anchored at $ over a repeated class backtracks in quadratic time on a long run of spaces. */
function trimEndOf(text,marks){let end=text.length;while(end>0&&(marks.indexOf(text[end-1])>=0||/\s/.test(text[end-1])))end-=1;return text.slice(0,end);}
function plainLine(part){return trimEndOf(part.replace(/^[\s#>*+\-=_~\x60|]+/,'').replace(/\*\*/g,''),'#*\x60');}
function firstLine(value){const line=String(value===undefined||value===null?'':value).split(/\r?\n/).map(plainLine).find(part=>part)||'';return line;}
function listTitle(view){const line=firstLine(view.text);return {full:line,short:line.length>LIST_TITLE_MAX?line.slice(0,LIST_TITLE_MAX-1).trimEnd()+'…':line};}
function listProject(view){const named=view.new_project;const name=named&&typeof named==='object'?named.name:named;if(typeof name==='string'&&name)return 'New project: '+name;return typeof view.repository_id==='string'&&view.repository_id?view.repository_id:'';}
function listCard(view,pending){
  const card=el('article','panel review-card');const title=listTitle(view);const headId='card-title-'+String(view.request_id||'');
  const head=el('div','review-card-head');const titles=el('div','review-card-titles');
  const h=el('h2','review-card-title',title.short||'A request with no text');h.id=headId;if(title.full)h.title=title.full;card.setAttribute('aria-labelledby',headId);
  titles.append(h);const project=listProject(view);if(project)titles.append(el('p','quiet review-card-project',project));
  const pills=el('div','pills');pills.append(...orderedPills(drawPill('warn',READY_WORDS),Object.prototype.hasOwnProperty.call(RISK_PILL,view.risk)?riskPill(view.risk):null));      /* DES-02: the same helper, order and words as the detail page */
  head.append(titles,pills);card.append(head);
  const asked=el('div','review-section');asked.append(el('span','review-label','What was asked'),el('p','review-text',String(view.text===undefined||view.text===null?'':view.text)));
  const came=el('div','review-section');const headline=view.result&&typeof view.result.headline==='string'&&view.result.headline?view.result.headline:'No result summary was recorded.';came.append(el('span','review-label','What came back'),el('p','review-text',headline));
  const actions=el('div','review-actions');card.append(asked,came,actions);if(pending){actions.append(el('p','quiet','Reading the decisions…'));pending.push({view:view,slot:actions});}
  const tech=el('details','review-tech');tech.append(el('summary','','Technical details'));
  const rows=el('div','collection');
  const idRow=el('div','item');idRow.append(el('span','item-label','Request'),el('strong','',String(view.request_id||'')));rows.append(idRow);
  const tasks=(Array.isArray(view.tasks)?view.tasks:[]).filter(task=>task&&typeof task.task_id==='string'&&task.task_id).map((task,index)=>typeof task.title==='string'&&task.title.trim()?task.title:'Step '+(index+1));
  if(tasks.length){const row=el('div','item');row.append(el('span','item-label',tasks.length===1?'Step':'Steps'),el('strong','',tasks.join(', ')));rows.append(row);}
  const verdicts=view.result&&Array.isArray(view.result.reviewer)?view.result.reviewer.filter(line=>typeof line==='string'&&line):[];
  if(verdicts.length)listLines(rows,'Independent review',verdicts);
  const path=view.review&&view.review.available?safeReviewPath(view.review.url):null;
  if(path){const link=el('a','button-link','Open the full review');link.setAttribute('href',path);const holder=el('div','buttons');holder.append(link);rows.append(holder);}
  tech.append(rows);card.append(tech);return card;
}
function listFailure(message){
  const box=$('review-cards');clear(box);const retry=button('Retry','secondary',()=>load());
  const note=el('p','error',message);note.setAttribute('role','alert');box.append(note,retry);$('list-more').hidden=true;
  REVIEW.lastRead=false;if(window.ForgeShell&&typeof window.ForgeShell.markFailed==='function')window.ForgeShell.markFailed();return false;
}
function listDraw(body){
  const box=$('review-cards');clear(box);const list=Array.isArray(body.requests)?body.requests:[];
  const pending=[];REVIEW.listGen+=1;REVIEW.listIds=list.map(view=>view&&view.request_id);
  Object.keys(REVIEW.cards).forEach(key=>{if(!REVIEW.listIds.includes(key))delete REVIEW.cards[key];});
  if(!list.length){const none=el('div','panel review-empty');none.append(el('p','empty','Nothing is waiting for your review.'));const link=el('a','button-link','Go to Work');link.setAttribute('href','/work');none.append(link);box.append(none);}
  else list.forEach(view=>box.append(listCard(view,pending)));
  const more=$('list-more');more.hidden=body.more!==true;more.textContent=body.more===true?'Showing the newest '+list.length+'. Approve or reject some to see the rest.':'';
  listActions(pending,REVIEW.listGen).catch(()=>{});
}
/* FC-31.8c (C3): each card reads its own review (at most four at a time) and shows the decisions of the one step that has them; the same sheet as the request's own page, judged again by the controller.
   Several steps with choices, a set, a stopped step or nothing to decide: a link to the review. A read that fails leaves the card as it was. */
const LIST_READ_AT_ONCE=4;
const LIST_GONE_WORDS='That request is no longer waiting for your review, so it is not on this list any more.';
const APPROVAL_INTENTS=['task.approve','task.reject'];
function listRefresher(requestId){
  return async()=>{
    const said_=$('action-status').textContent;REVIEW.decided=requestId;let read=false;try{read=await load();}finally{REVIEW.decided=null;}      /* UI-17: the other cards keep the choices they already read; only this one is read again */
    try{if(read&&typeof document.dispatchEvent==='function'&&typeof CustomEvent==='function')document.dispatchEvent(new CustomEvent('forgecommand:review-changed'));}catch(error){/* the sidebar count is read again on the next page load */}      /* FC-31.8d: the list was read again, so the sidebar's waiting count is too */
    if(read&&!(REVIEW.listIds||[]).includes(requestId)){said(said_?said_+' '+LIST_GONE_WORDS:LIST_GONE_WORDS);}
    if(read&&!REVIEW.sheet)$('action-status').focus();      /* (a sheet still open, e.g. with a 422 refusal, keeps the focus) */
    return read;
  };
}
const READ_FAILED_WORDS='The decisions for this request could not be read.';
function fillActions(view,slot,data,retry){
  const path=safeReviewPath('/review/'+String(view.request_id));
  const open=()=>{if(!path)return;const link=el('a','button-link','Open the review');link.setAttribute('href',path);slot.append(link);};
  if(!data||typeof data!=='object'||!Array.isArray(data.tasks)){      /* UI-02: a read that failed says so, with the link to the review and a Retry for this card alone */
    const note=el('p','error',READ_FAILED_WORDS+' Nothing was changed.');note.setAttribute('role','alert');slot.append(note);open();
    if(typeof retry==='function')slot.append(button('Retry','secondary',()=>retry()));
    return;
  }
  const waiting=data.tasks.filter(task=>task&&Array.isArray(task.choices)&&task.choices.length);
  const only=!data.set&&waiting.length===1&&!waiting[0].stopped&&!waiting[0].folder&&waiting[0].choices.every(choice=>choice&&APPROVAL_INTENTS.includes(choice.intent))?waiting[0]:null;
  if(!only){open();return;}
  const card={refresh:listRefresher(String(view.request_id))};
  const box=taskButtons(only,only.summary,card);
  if(box.children.length){slot.append(box);return;}
  slot.append(el('p','quiet',NOT_DECIDING));open();
}
async function readCard(item,generation){
  const id=String(item.view&&item.view.request_id);let data=null;
  if(/^rq-[0-9a-f]{16}$/.test(id)){try{const response=await apiGet('/api/v1/requests/'+id+'/review');if(response.ok)data=await response.json();}catch(error){data=null;}}
  if(generation!==REVIEW.listGen)return;
  if(data)REVIEW.cards[id]=data;else delete REVIEW.cards[id];
  /* UI-02: a card whose read failed counts toward the shell's note (never "Updated" over it); once every such card reads, the page is stamped again */
  const door=window.ForgeShell;
  if(!data){REVIEW.failedCards[id]=true;if(door&&typeof door.markFailed==='function')door.markFailed();}
  else if(REVIEW.failedCards[id]){delete REVIEW.failedCards[id];if(!Object.keys(REVIEW.failedCards).length&&door&&typeof door.markUpdated==='function')door.markUpdated();}
  clear(item.slot);
  fillActions(item.view,item.slot,data,retryOf(item,generation));
}
function retryOf(item,generation){return()=>{clear(item.slot);item.slot.append(el('p','quiet','Reading the decisions…'));return readCard(item,generation);};}
async function listActions(all,generation){
  const keep=REVIEW.decided;
  const pending=all.filter(item=>{const id=String(item.view&&item.view.request_id);const known=REVIEW.cards[id];if(keep!==null&&id!==keep&&known){clear(item.slot);fillActions(item.view,item.slot,known,retryOf(item,generation));return false;}return true;});
  let next=0;
  const work=async()=>{
    while(next<pending.length){
      const item=pending[next];next+=1;await readCard(item,generation);
    }
  };
  await Promise.all(Array.from({length:Math.min(LIST_READ_AT_ONCE,pending.length)},work));
}
async function readList(){
  enterList();const status=$('state');status.textContent='';REVIEW.reading=true;
  try{
    try{const response=await apiGet('/api/v1/session');if(!response.notController)REVIEW.session=response.ok?await response.json():null;}catch(error){REVIEW.session=null;}
    const response=await apiGet('/api/v1/requests?waiting=review');
    if(response.notController)return listFailure((await response.json()).message);      /* (R22-READ-REFUSALS) */
    if(response.status===401){status.textContent=askForToken(savedToken()?'This controller refused the saved access token (it may be expired or revoked). Enter a new token with the read scope.':'This page needs an access token with the read scope. It is kept only for this browser tab and sent in a header, never in a cookie.');return listFailure('Not shown: the requests could not be read.');}
    if(response.status===403){status.textContent=askForToken('This access token is valid but does not have the read scope. Enter a token that does.');return listFailure('Not shown: the requests could not be read.');}
    $('token-panel').hidden=true;
    let body={};try{body=await response.json();}catch(error){body={};}
    if(!response.ok||!body||!Array.isArray(body.requests))return listFailure((body&&body.message)||'The requests waiting for review could not be read (status '+response.status+'). Nothing was changed. Select Retry to try again.');
    REVIEW.failedCards={};listDraw(body);REVIEW.lastRead=true;if(window.ForgeShell&&typeof window.ForgeShell.markUpdated==='function')window.ForgeShell.markUpdated();return true;
  }catch(error){return listFailure('The controller did not answer. It may be stopped or the network may be down. Select Retry to try again.');}
  finally{REVIEW.reading=false;}
}

/* ---- drawing the page ---- */
/* FC-31.6e3b (D-125): risk and state are pills, by exact match; anything else is neutral. A state's word is the record's own label; its tone comes from the stored state (never from the label). */
const RISK_PILL={LOW:['ok','Low risk'],MEDIUM:['warn','Medium risk'],HIGH:['err','High risk'],CRITICAL:['err','Critical risk']};
const REQUEST_TONE={APPROVED:'ok',PUBLISHED:'ok',ANSWERED:'ok',NEEDS_CHOICE:'warn',NEEDS_ANALYSIS_CHOICE:'warn',PLAN_READY:'warn',READY_FOR_REVIEW:'warn',REJECTED:'warn',EXPIRED:'warn',FAILED:'err',
  SORTING:'info',ANSWERING:'info',PLANNING:'info',CONFIRMED:'info',WORKING:'info',CHECKING:'info'};
const TASK_TONE={ACCEPTED:'ok',READY_FOR_MANUAL_PUBLICATION:'ok',HUMAN_APPROVAL_REQUIRED:'warn',PUBLICATION_REVIEW_REQUIRED:'warn',REWORK:'warn',STALLED:'warn',BLOCKED:'warn',BLOCKED_REMOTE_CONNECTIVITY:'warn',POLICY_BLOCKED:'warn',
  REMOTE_DIVERGENCE:'warn',RECONCILE_PENDING:'warn',FAILED:'err',QUEUED:'info',READY:'info',LEASED:'info',RUNNING:'info',RESULT_PENDING:'info',VERIFYING_CODE:'info',CODE_VALID:'info',DOC_IMPACT_CHECK:'info',
  DOCUMENTING:'info',VERIFYING_DOCS:'info',READY_FOR_INTEGRATION:'info',AUTOMATED_REVIEW:'info',INTEGRATING:'info'};
/* the shared helper draws the pill; a page loaded without the shell (it always has it) would still show the word */
function drawPill(tone,word){const door=window.ForgeShell;if(door&&typeof door.pill==='function')return door.pill(tone,word);return el('span','pill',typeof word==='string'&&word.trim()!==''?word:'Not recorded');}
/* FC-31.6f1 (D-126): ids and digests behind Technical details, below a rule.  Without the helper the rule is empty (FC-31.6f4), as on Admin. */
function techBlock(key,rows){
  const wrap=el('div','tech-rule'),door=window.ForgeShell;
  if(door&&typeof door.techDetails==='function')wrap.append(door.techDetails(key,rows));
  return wrap;
}
function toneOf(table,state){return typeof state==='string'&&Object.prototype.hasOwnProperty.call(table,state)?table[state]:'';}
/* DES-02: state first, then risk, on the list card, the summary and the step block alike; the state's words are the server's (STATE_WORDS) */
const READY_WORDS='Ready for your review';
function orderedPills(state,risk){return risk?[state,risk]:[state];}
function riskPill(risk){const found=typeof risk==='string'&&Object.prototype.hasOwnProperty.call(RISK_PILL,risk)?RISK_PILL[risk]:['','Risk not recorded'];return drawPill(found[0],found[1]);}
function requestPill(request){return drawPill(request.state_attention===true?'warn':toneOf(REQUEST_TONE,request.state),request.state_label);}
function taskPill(task){return drawPill(task.approved===true?'ok':toneOf(TASK_TONE,task.state),task.state_label);}
function render(data){
  renderSummary(data);
  const target=$('tasks');clear(target);
  if(data.set){
    /* Stage 17b.3b (D-041): work across a group. One decision for every repository's change, then each repository's steps side by side. */
    target.append(renderSet(data));
    const byId={};(data.tasks||[]).forEach(task=>{byId[task.task_id]=task;});
    const grid=el('div','group-work');
    (data.set.members||[]).forEach(member=>{
      const column=el('section','group-member');column.setAttribute('aria-label','Repository '+member.repository_id);column.append(el('h2','','Repository '+member.repository_id));
      const ids=((data.members||[]).find(entry=>entry.repository_id===member.repository_id)||{}).task_ids||[];
      if(!ids.length)column.append(el('p','quiet','Nothing to change in this repository.'));
      ids.forEach(id=>{if(byId[id])column.append(renderTask(byId[id],true));});
      grid.append(column);});
    target.append(grid);
  }else (data.tasks||[]).forEach(task=>target.append(renderTask(task)));
  const steps=$('steps');clear(steps);
  if((data.next_steps||[]).length){const list=el('ul','plain');data.next_steps.forEach(step=>list.append(el('li','',step)));steps.append(list);}
  else steps.append(el('p','empty','Nothing more is needed from you right now.'));
}
function renderSet(data){
  const set=data.set;const section=el('section','panel set-decision');section.setAttribute('aria-labelledby','set-heading');
  const heading=el('h2','','The whole set: '+set.state_label);heading.id='set-heading';section.append(heading);
  const facts=el('div','collection');factRows(facts,[['Group',text(set.group_id)]]);section.append(facts);
  section.append(el('p','',set.words));
  (set.blocked||[]).forEach(step=>section.append(el('p','warning','A step needs you: '+taskName(step)+' in '+text(step.repository_id)+' is '+words(step.state)+'.')));
  const decided=(set.decisions||[]).map(item=>'Round '+item.round+': '+words(item.decision)+' by '+text(item.actor)+' at '+clockWords(item.occurred_at));
  listLines(section,'Decisions so far',decided);
  const repositories=(set.members||[]).map(member=>member.repository_id+': '+((member.steps||[]).length?(member.steps||[]).map(step=>text(step.title)+' ('+words(step.state)+')').join('; '):'nothing to change'));
  const box=el('div','buttons');
  (set.choices||[]).forEach(choice=>{
    if(!choice.intent||!allowed(choice.intent))return;
    box.append(button(choice.label,choice.human_only?'':'secondary',b=>openSheet({trigger:b,title:choice.label,intro:choice.effect,facts:[['Set',text(set.set_id)],['Group',text(set.group_id)]],
      lists:[['Every repository\'s steps',repositories]],intent:choice.intent,target:choice.target,params:choice.params||{},digest:choice.precondition_digest,confirmLabel:choice.label,
      needsDirections:!!choice.needs_directions,directionsRequired:choice.with_direction?'Please say in plain words what the rest of the work should do. A direction is required for this choice, and nothing is approved without it. To approve without one, use Approve.':undefined}),choice.label));});
  if(!box.children.length)section.append(el('p','quiet',(set.choices||[]).length?'Your sign-in can read but not decide. Ask an administrator for a sign-in that may approve or reject the whole set.':
    (set.state==='READY'?'You can look at this set but not decide it: deciding needs approve access on every repository in the group to approve, and review access on every one to reject.':
    set.state==='BLOCKED'?'A step has stopped, so the set cannot be approved. Open the stopped step to retry it, plan it again with directions or cancel it; someone with review access on every repository in the group can also reject the whole set.':'There is nothing to decide yet.')));
  else section.append(box);
  section.append(techBlock('review:set:'+set.set_id+':'+set.round,[['Set',set.set_id],['Round',set.round],['Set digest',set.set_digest]]));      /* FC-31.6f1: the sheets keep their own titles, facts and digest */
  return section;
}
/* issue 183: the request is a person's own words, often written in Markdown. The same small subset the thread draws for an answer (paragraphs, "-" and numbered
   lists, fenced code, inline code), plus headings and bold, is built with createElement and textContent; nothing is ever parsed as markup. A long request shows
   its first blocks and folds the rest. The regexes write the backtick as \x60. */
const REQUEST_SHOWN_BLOCKS=6;
function requestInline(target,line){
  const textOf=String(line),pattern=/\x60([^\x60]+)\x60|\*\*([^*]+)\*\*/g;let from=0,found;
  while((found=pattern.exec(textOf))!==null){
    if(found.index>from)target.append(document.createTextNode(textOf.slice(from,found.index)));
    target.append(found[1]!==undefined?el('code','',found[1]):el('strong','',found[2]));from=found.index+found[0].length;
  }
  if(from<textOf.length)target.append(document.createTextNode(textOf.slice(from)));
}
function requestBlocks(value){
  const blocks=[],lines=String(value===undefined||value===null?'':value).replace(/\r\n?/g,'\n').split('\n');
  let paragraph=[],list=null,fence=null;
  const endParagraph=()=>{if(paragraph.length){const node=el('p','request-p');requestInline(node,paragraph.join(' '));blocks.push(node);}paragraph=[];};
  const endFence=()=>{const pre=el('pre','diff request-code');pre.append(el('code','',fence.join('\n')));blocks.push(pre);fence=null;};
  lines.forEach(line=>{
    if(fence){if(/^\s*\x60{3}\s*$/.test(line))endFence();else fence.push(line);return;}
    if(/^\s*\x60{3}/.test(line)){endParagraph();list=null;fence=[];return;}
    const heading=/^\s{0,3}#{1,6}\s+(.*)$/.exec(line);
    if(heading){endParagraph();list=null;const node=el('p','request-heading');node.append(el('strong','',trimEndOf(heading[1],'#').replace(/\*\*/g,'')));blocks.push(node);return;}
    if(/^\s{0,3}([-*_])(\s*\1){2,}\s*$/.test(line)){endParagraph();list=null;return;}      /* a rule line ends a block and draws nothing */
    const bullet=/^\s*[-*+]\s+(.*)$/.exec(line),number=/^\s*\d{1,9}[.)]\s+(.*)$/.exec(line);
    if(bullet||number){
      endParagraph();const tag=bullet?'ul':'ol';
      if(!list||list.tag!==tag){const node=el(tag,'plain');blocks.push(node);list={tag:tag,node:node};}
      const item=el('li');requestInline(item,(bullet||number)[1]);list.node.append(item);return;
    }
    if(!line.trim()){endParagraph();list=null;return;}
    list=null;paragraph.push(line.trim());
  });
  if(fence)endFence();      /* an unclosed fence runs to the end */
  endParagraph();
  return blocks;
}
function requestBody(value){
  const box=el('div','request-body'),blocks=requestBlocks(value);
  if(!blocks.length){box.append(el('p','request-p','unknown'));return box;}
  box.append(...blocks.slice(0,REQUEST_SHOWN_BLOCKS));
  if(blocks.length>REQUEST_SHOWN_BLOCKS){
    const fold=el('details','request-fold');fold.append(el('summary','','Show the rest of the request'),...blocks.slice(REQUEST_SHOWN_BLOCKS));box.append(fold);
  }
  return box;
}
function renderSummary(data){
  const target=$('summary');clear(target);const request=data.request||{};
  $('summary-pills').replaceChildren(...orderedPills(requestPill(request),riskPill(request.effective_risk||request.risk)));
  const asked=el('div','item request-asked');asked.append(el('span','item-label','You asked for'),requestBody(request.text));target.append(asked);
  const rows=[[request.group?'Group':'Repository',request.group?(request.group.group_id+' ('+(request.group.members||[]).join(', ')+')'):request.new_project?('new project '+request.new_project):request.repository_id||'unknown']];
  if(request.effective_risk&&request.risk&&request.effective_risk!==request.risk&&RISK_PILL[request.effective_risk]&&RISK_PILL[request.risk])
    rows.push(['Risk',RISK_PILL[request.effective_risk][1].replace(' risk','')+' (you chose '+RISK_PILL[request.risk][1].replace(' risk','')+')']);
  if(request.asked_by_name)rows.push(['Asked by',text(request.asked_by_name)+(request.asked_from?' from '+text(request.asked_from):'')]);
  if(request.access&&request.access.shared)rows.push(['Shared with you','You can '+({read:'see it',edit:'edit it (cancel, clear, retry, change plans)',review:'review it (record findings, ask for changes)',approve:'approve it (confirm plans, approve changed work)'})[request.access.level]]);
  factRows(target,rows);
  const result=data.result;
  if(result){
    const block=el('div','item');block.append(el('span','item-label','What was done (from the controller\'s records)'),el('strong','',result.headline));target.append(block);
    listLines(target,'Independent review (the reviewer\'s verdict)',result.reviewer||[]);
    (result.claims||[]).forEach(claim=>{const of=(data.tasks||[]).find(task=>task&&task.task_id===claim.task_id);const row=el('div','item');row.append(el('span','item-label',claim.label+(of?': '+taskName(of):'')),el('span','quiet',claim.text));target.append(row);});
  }
}
function approvalLines(summary){
  const files=(summary.files||[]).map(file=>file.path+(file.added!==null&&file.added!==undefined?' (+'+file.added+' -'+file.removed+')':''));
  const checks=(summary.checks||[]).map(check=>(check.passed?'Passed: ':'FAILED: ')+check.command);
  const review=summary.review;
  return {rows:[['Files changed',String(summary.files_total||0)+(summary.lines_available?' (+'+summary.lines_added+' lines, -'+summary.lines_removed+' lines)':'')],
    ['Reviewer',review?('independent review '+words(review.decision)):'no independent review recorded']],
    lists:[['Changed files',files],['Checks the controller ran',checks.length?checks:['none recorded']],['Reviewer\'s reasons (the reviewer\'s words)',review&&review.reasons||[]]]};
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
  const more=!!(action&&action.key==='r');const idea=more&&action&&typeof action.suggested_direction==='string'?action.suggested_direction:'';
  openSheet({trigger:trigger,title:label+': '+taskName(task),intro:(more&&action.effect)||stopped.retry.words||'',prefill:idea,
    facts:[['Task',taskName(task)],['What happened',stopped.what]],intent:'task.retry_with_directions',target:String(task.task_id),params:more?{extra_round:true}:{},
    confirmLabel:label,needsDirections:true,factsFrom:facts=>[['State',words(facts.state)],['Attempt',text(facts.current_attempt)+' of '+text(facts.attempt_limit)]]});
}
function stoppedBlock(task,withActions){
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
    if(!allowed(action.intent))return;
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
function renderTask(task,inSet){
  const section=el('section','panel review-task');const headingId='task-heading-'+task.task_id;section.setAttribute('aria-labelledby',headingId);
  const named=typeof task.title==='string'&&task.title.trim()!=='';
  const heading=el(inSet?'h3':'h2','',named?task.title:'This step');      /* FC-33.2 named the task first; FC-31.6f1 (D-126) moves the raw id to Technical details */
  heading.id=headingId;
  const top=el('div','pill-head'),marks=el('span','pills');marks.append(...orderedPills(taskPill(task),task.summary?riskPill(task.summary.effective_risk||task.summary.risk):null));top.append(heading,marks);section.append(top);
  if(task.summary&&typeof task.summary.risk_words==='string'&&task.summary.risk_words)section.append(el('p','warning',task.summary.risk_words));
  if(task.repository_id){const facts=el('div','collection');factRows(facts,[['Repository',text(task.repository_id)]]);section.append(facts);}
  if(task.built_on_words)section.append(el('p','quiet',task.built_on_words));   /* D-042: the step builds on earlier steps' approved change; the review shows only its own */
  if(task.stopped)section.append(stoppedBlock(task,false));
  else if(task.waiting){const box=el('div','item');box.append(markedWords('span',task.waiting.forever?'warning':'',sentenceWords(task.waiting.words,task.waiting.sentence_time)));
    if(task.waiting.evidence)box.append(el('span','quiet','The controller\'s recorded reason: '+task.waiting.evidence));section.append(box);}
  const summary=task.summary;
  if(summary){
    const detail=el('div','collection');
    factRows(detail,[['Goal',summary.goal],['Attempt',String(summary.attempt===null||summary.attempt===undefined?0:summary.attempt)+' of '+String(summary.attempts_allowed)]]);
    detail.append(el('p','quiet attempt-after','After the last attempt the step stops here and you choose: another round of attempts with directions on the same plan, a new plan with directions, or cancel.'));
    section.append(detail);
    section.append(filesTable(summary));
    const checks=el('div','collection');
    listLines(checks,'Checks the controller ran ('+(summary.checks||[]).length+' of '+summary.checks_total+' shown)',(summary.checks||[]).map(check=>(check.passed?'Passed: ':'FAILED: ')+check.command));
    if(!(summary.checks||[]).length){
      const failed=task.stopped&&task.stopped.details&&task.stopped.details.failing;      /* the failing check, when the stopped card already names one */
      if(failed){checks.append(el('p','warning','FAILED: '+failed));
        if(task.stopped.details.check_output)checks.append(el('p','quiet','The end of its output: '+task.stopped.details.check_output));}
      else checks.append(el('p','quiet','No check results are shown for this task.'));}
    section.append(checks);
    const review=summary.review;const verdict=el('div','collection');
    verdict.append(el('p','',review?('Independent review '+words(review.decision)+(review.independence?' ('+words(review.independence)+')':'')+'.'):'No independent review was recorded for this task.'));
    listLines(verdict,'Reviewer\'s reasons (the reviewer\'s words, not verified)',review&&review.reasons||[]);
    if(summary.execution&&summary.execution.lower_trust)verdict.append(el('p','warning','Lower trust: no user namespace. This step ran on '+text(summary.execution.machine_id)+' in a pod without a user namespace of its own, so its agent ran without the worker\'s sandbox. Read the change with extra care.'));
    if(summary.worker_claim)verdict.append(el('p','quiet','The worker\'s own summary (the worker\'s claim, not verified): '+summary.worker_claim));
    if(summary.worker_claim&&summary.worker_claim_full&&summary.worker_claim_full.length>summary.worker_claim.length){
      const fold=el('details','claim-full');fold.append(el('summary','','Show the whole summary'));fold.append(el('p','quiet',summary.worker_claim_full));verdict.append(fold);}
    if(summary.worker_claim_length>4000)verdict.append(el('p','quiet','The worker\'s summary is '+summary.worker_claim_length.toLocaleString('en-US')+' characters long. The page shows the first 4,000 characters.'));
    (summary.notes||[]).forEach(note=>verdict.append(el('p','quiet',note)));
    section.append(verdict);
    const advised=adviceBlock(summary.advice);if(advised)section.append(advised);
    if(summary.diff_available)section.append(diffBlock(task));
  }
  const where=whereBlock(task);if(where)section.append(where);
  section.append(decisionButtons(task,summary));
  const publication=publicationBlock(task);if(publication)section.append(publication);
  const folder=folderBlock(task);if(folder)section.append(folder);
  const written=task.folder&&task.folder.write;
  section.append(techBlock('review:task:'+task.task_id,[['Task',task.task_id]].concat(summary?[['Branch',summary.branch]]:[]).concat(written?[['Write',written.write_id],['Commit',typeof written.candidate_sha==='string'?written.candidate_sha.slice(0,12):null]]:[])));
  return section;
}
function whereBlock(task){
  const where=task.where;if(!where)return null;
  const box=el('div','collection where-files');box.append(el('h4','','Where the files are'));
  if(where.hidden){box.append(el('p','quiet','The folders are on the controller\'s machine. A person signed in on that machine sees where they are.'));return box;}
  factRows(box,[['The project\'s folder',where.folder],['The worker\'s copy',where.copy],['Branch',where.branch]].filter(row=>row[1]));
  return box;
}
function adviceBlock(advice){
  // The approval recommender's advice (Stage 17b.1): text from a model, shown as text under its label; it never changes or hides Approve and Reject.
  if(!advice||typeof advice!=='object')return null;
  const box=el('div','collection');box.setAttribute('role','group');box.setAttribute('aria-label',String(advice.label||'Advice'));
  box.append(el('p','item-label',String(advice.label||'Advice: a person decides')));
  if(advice.status!=='ADVICE'){box.append(el('p','quiet',String(advice.words||'')));return box;}
  box.append(el('p','',String(advice.recommendation_words||'')+', suggested by '+String(advice.route||'unknown')+(advice.cloud_route?' (a cloud connection)':' (a local model)')+' at '+String(advice.at||'')+'.'));
  listLines(box,'Why',(advice.reasons||[]).map(String));
  if((advice.risks_checked||[]).length)listLines(box,'What it checked',advice.risks_checked.map(String));
  return box;
}
function filesTable(summary){
  const wrap=el('div','table-wrap');const files=summary.files||[];
  if(!files.length){wrap.append(el('p','empty','No changed files are recorded for this task.'));return wrap;}
  const table=el('table');table.append(el('caption','item-label','Files changed ('+summary.files_total+(summary.files_truncated?', first '+files.length+' shown':'')+')'));
  const head=el('thead');const row=el('tr');['File','Lines added','Lines removed'].forEach(label=>{const cell=el('th','',label);cell.scope='col';row.append(cell);});head.append(row);
  const body=el('tbody');
  files.forEach(file=>{const line=el('tr');line.append(el('td','',file.path),el('td','',file.added===null||file.added===undefined?'binary or unknown':'+'+file.added),el('td','',file.removed===null||file.removed===undefined?'binary or unknown':'-'+file.removed));body.append(line);});
  table.append(head,body);wrap.append(table);return wrap;
}
function diffBlock(task){
  const box=el('div','collection');const area=el('div');const toggle=button('Show diff','secondary',b=>showDiff(task,area,b,more),'Show the diff of '+taskName(task));
  const more=button('Show more','secondary',b=>loadDiff(task,area,b,more),'Show more of the diff of '+taskName(task));more.hidden=true;
  const buttons=el('div','buttons');buttons.append(toggle,more);box.append(buttons,area);return box;
}
async function showDiff(task,area,toggle,more){
  const state=REVIEW.diffs[task.task_id];
  if(state&&state.open){clear(area);state.open=false;state.next=0;more.hidden=true;toggle.textContent='Show diff';return;}
  REVIEW.diffs[task.task_id]={open:true,next:0,pre:null};toggle.textContent='Hide diff';
  await loadDiff(task,area,toggle,more);
}
async function loadDiff(task,area,trigger,more){
  const state=REVIEW.diffs[task.task_id];if(!state)return;const id=requestId();
  const note=el('p','quiet','Reading the diff…');area.append(note);
  try{
    const response=await apiGet('/api/v1/requests/'+id+'/diff?task='+encodeURIComponent(task.task_id)+'&offset='+state.next+'&limit='+DIFF_PAGE);
    if(response.notController)throw new Error((await response.json()).message);      /* (R22-READ-REFUSALS) */
    if(!response.ok)throw new Error('The controller has no diff to show for this task.');
    const body=await response.json();note.remove();
    if(body.hidden_characters&&!state.hiddenSaid){state.hiddenSaid=el('p','notice','This change holds characters you cannot see or that change how the text around them is shown (for example a right-to-left override). Each one is shown as a mark like <U+202E>. Code with such characters can run differently from how it reads, so check those lines before you approve.');area.insertBefore(state.hiddenSaid,state.pre||null);}
    if(!state.pre){state.pre=el('pre','diff');state.pre.tabIndex=0;state.pre.setAttribute('aria-label','Diff of the candidate change for '+taskName(task));area.append(state.pre);}
    state.pre.textContent+=(state.pre.textContent?'\n':'')+body.diff;
    const shown=body.next_offset!==null&&body.next_offset!==undefined?body.next_offset:body.offset+body.lines_shown;
    state.next=body.next_offset;more.hidden=body.next_offset===null||body.next_offset===undefined;
    if(state.status)state.status.remove();
    state.status=el('p','quiet',more.hidden?'The whole diff is shown ('+body.lines_total+' lines).':'Showing '+shown+' of '+body.lines_total+' lines.');area.append(state.status);
  }catch(error){note.remove();area.append(el('p','error',error.message||'The diff could not be read.'));}
}
/* FC-31.8c (S4): the sheet of one decision of a task (one of the controller's choices, or Cancel) is built here and nowhere else, for the request's own page and for the cards of the Review list.  `card` is null on the request's own page; on the list it holds the refresh that follows an outcome. */
const REJECT_INTRO='The step goes back for another attempt with your direction. Nothing is merged or canceled.';
function choiceSheet(task,summary,choice){
  const detail=summary?approvalLines(summary):null;
  return {title:choice.label+': '+taskName(task),intro:choice.intent==='task.reject'?REJECT_INTRO:choice.effect,fold:true,
    facts:[['Task',taskName(task)],['Goal',summary?summary.goal:task.title]].concat(detail?detail.rows:[]),lists:detail?detail.lists:[],
    intent:choice.intent,target:choice.target,params:(choice.key==='r'&&choice.intent==='task.retry_with_directions')?Object.assign({},choice.params||{},{extra_round:true}):(choice.params||{}),prefill:typeof choice.suggested_direction==='string'?choice.suggested_direction:(choice.key==='r'&&choice.intent==='task.retry_with_directions'&&task.stopped&&task.stopped.retry&&typeof task.stopped.retry.suggested_direction==='string'?task.stopped.retry.suggested_direction:undefined),
    digest:choice.precondition_digest,confirmLabel:choice.label,
    needsReason:!!choice.needs_reason,defaultReason:choice.intent==='task.reject'||choice.intent==='task.cancel'?'':(choice.default_reason||''),needsDirections:!!choice.needs_directions,directionsRequired:choice.with_direction?'Please say in plain words what the rest of the work should do. A direction is required for this choice, and nothing is approved without it. To approve without one, use Approve.':undefined,
    inputLabel:choice.intent==='task.reject'?'Your direction for the next attempt (kept in the audit record). The step goes back with it; nothing is canceled.':undefined,
    inputRequired:choice.intent==='task.reject'?'Please say what the next attempt should do differently. A direction is required, and nothing is sent without it.':undefined};
}
function cancelSheet(task){
  return {title:'Cancel the task: '+taskName(task),intro:'Cancels the task. Its worktree and any result already produced are kept; nothing is deleted.',
    facts:[['Task',taskName(task)]],intent:'task.cancel',target:task.task_id,params:{},confirmLabel:'Cancel the task',danger:true,dismissLabel:'Keep the task',needsReason:true,defaultReason:'',inputLabel:'Why are you canceling it? (shown in the Status log with your name, and kept in the audit record)',inputRequired:'Please say why you are canceling this task.'};
}
function declareEndedSheet(task){
  return {title:'Declare the run ended: '+taskName(task),intro:'Use this only when the program that runs this agent was killed (for example it ran out of memory) and the task still holds its slot. The controller checks again, when you confirm, that the program is gone on this boot. If it is still running, use Cancel instead.',
    facts:[['Task',taskName(task)]],willHappen:true,intent:'runtime.declare_ended',target:task.declare_ended_runner,params:{},confirmLabel:'Declare the run ended',danger:true,dismissLabel:'Do not declare it',needsReason:true,defaultReason:'',
    inputLabel:'Why are you declaring it ended? (kept in the audit record, with your name)',inputRequired:'Please say why you are declaring this run ended. It is kept in the audit record.',verify:facts=>facts.eligible?null:(facts.refusal||'The controller could not confirm that the run ended. Nothing was changed.')};
}
function taskButtons(task,summary,card){
  const box=el('div','buttons');const aria=label=>label+(card?' step: ':': ')+taskName(task);
  const opened=(b,spec)=>openSheet(Object.assign({trigger:b,refresh:card?card.refresh:undefined},spec));
  (task.choices||[]).forEach(choice=>{
    if(!choice.intent)return;
    if(!allowed(choice.intent)){return;}
    const lead=choice.intent==='task.approve'&&!choice.with_direction?'':'secondary';      /* DES-02: the same on the list and the detail page; only plain Approve is primary */
    box.append(button(choice.label,lead,b=>opened(b,choiceSheet(task,summary,choice)),aria(choice.label)));});
  if(task.can_cancel&&allowed('task.cancel'))box.append(button('Cancel the task','danger',b=>opened(b,cancelSheet(task)),'Cancel the task: '+taskName(task)));
  if(task.declare_ended_runner&&allowed('runtime.declare_ended'))box.append(button('Declare the run ended','danger',b=>opened(b,declareEndedSheet(task)),'Declare the run ended: '+taskName(task)));
  return box;
}
const NOT_DECIDING='Your sign-in can read but not decide. Ask an administrator for a sign-in that may approve, reject or retry.';
function decisionButtons(task,summary){
  const box=taskButtons(task,summary,null);
  if(!box.children.length&&(task.choices||[]).length)box.append(el('p','quiet',NOT_DECIDING));
  return box;
}
/* PX-1b: the same steps as `forgecommand publication publish`: the commands (the person runs them), "I have run them" (publication.attest), then the controller checks the remote (publication.verify).
   The keys are the ones the command line derives, so a repeat from either replays instead of recording twice. Nothing on this page pushes. */
const PUBLICATION_WORDS={
  VERIFIED:'Verified: the controller observed the expected branch at the approved commit. The publication is recorded as done.',
  DIVERGED:'Not verified: the remote branch shows a different commit than the one approved. Do not treat this as published.',
  UNKNOWN:'Not verified: the controller could not confirm the remote state (the remote may be unreachable, or the branch may not exist yet).',
  RECORDED:'Your confirmation is recorded, but it has not been independently verified.',
  PENDING:'Nothing has been recorded yet.'
};
function publicationKeys(publication,chain){const base=(String(publication.intent_id)+'-'+String(publication.commit||'').slice(0,12)).replace(/[^A-Za-z0-9._-]/g,'-').slice(0,100);return {attest:'guided-attest-'+base,verify:'guided-verify-'+base+'-'+chain};}
function verifyWords(result,attested){
  const body=result.body||{};const lead=attested?'Your confirmation is recorded. ':'';
  if(result.status===200&&body.outcome==='SUCCEEDED'){const receipt=body.result&&body.result.receipt_state;return lead+(PUBLICATION_WORDS[receipt]||('Receipt state '+words(receipt)+'.'));}
  if(result.status===200&&body.idempotent_replay===true)return body.message||REPLAY_WORDS;
  return (attested?'Your confirmation is recorded, but it was not verified: ':'')+((body.error&&body.error.message)||body.message||('the request was not accepted (status '+result.status+'). Nothing more was recorded.'));
}
function verifyParams(publication,chain){const keys=publicationKeys(publication,chain);return {params:{reason:'Published manually; confirmed in the app',idempotency_key:keys.verify},key:('verify:'+keys.verify).slice(0,128)};}
async function publicationVerify(publication,chain){      /* straight after the attest: the digest is read now, so it describes the state the controller has now */
  const send=verifyParams(publication,chain);
  try{
    const reading=await readPrecondition('publication.verify',publication.intent_id);
    said(verifyWords(await sendIntent(buildEnvelope('publication.verify',publication.intent_id,send.params,reading.precondition_digest,send.key)),true));
  }catch(error){said('Your confirmation is recorded, but it was not verified: '+unknown(error,error.message||'the controller did not answer.'));}
  load();
}
function verifySheet(task,publication){
  const send=verifyParams(publication,publication.chain_length||1);
  openSheet({trigger:null,title:'Verify the publication',intro:'You already confirmed this publication; it has not been verified yet. Verifying asks the controller to check the remote branch. Nothing is pushed.',
    facts:[['Branch',text(publication.remote)+' '+text(publication.remote_branch)],['Commit',String(publication.commit||'').slice(0,12)]],intent:'publication.verify',target:publication.intent_id,params:send.params,key:send.key,confirmLabel:'Verify now',
    then:body=>{said(verifyWords({status:200,body:body},false));load();}});
}
function publicationSheet(task,publication){
  const chain=publication.chain_length||1;const keys=publicationKeys(publication,1);const short=String(publication.commit||'').slice(0,12);
  openSheet({trigger:null,title:'Record that you ran the commands',intro:'This records that you ran the commands shown for this publication. ForgeCommand does not run them. It then asks the controller to check the remote branch, which pushes nothing.',
    facts:[['Branch',text(publication.remote)+' '+text(publication.remote_branch)],['Commit',short]],intent:'publication.attest',target:publication.intent_id,
    params:{reason:'Published manually; confirmed in the app',attestation:'Operator confirmed in the app that the commands shown for publication '+publication.intent_id+' (commit '+short+') were run.',idempotency_key:keys.attest},
    key:('attest:'+keys.attest).slice(0,128),confirmLabel:'I have run them: record and verify',then:()=>publicationVerify(publication,chain+1)});
}
/* PX-1g-2: a signed-in person with the project approve right prepares local publication from here.  Steps: the sheet (branch, expected remote commit, reason) -> the controller's plan read -> a summary the
   person checks -> a fresh step-up (password or code, sent once in a request body, never in an address) bound to the plan digest -> the approval.  One idempotency key is made when the proof is earned and
   reused for a resend; the buttons are off while a request is on its way.  The page decides nothing: the controller judges the plan and the proof again. */
const WORKSTATION_APPROVE='forgecommand environment approve-local';
const PUBLISH={state:null};
function prepareBlock(task){
  const offer=task.prepare_publication;if(!offer||task.publication||!allowed('publication.approve_local'))return null;
  const box=el('div','collection');
  box.append(el('p','','Not published, and not yet approved for publishing. Approving here only records that the change may be published: ForgeCommand never pushes. You will check a plan first, then confirm that it is you.'));
  const buttons=el('div','buttons');buttons.append(button('Prepare for publishing','',b=>publishSheet(task,offer,b),'Prepare '+taskName(task)+' for publishing'));box.append(buttons);
  return box;
}
/* a refused proof names only the factor the account has; both (or an account not read) is the words for both */
function refusedProofWords(f,nothing){const once=' (an authenticator code works once, so wait for the next one). Make sure your authenticator shows the code for ForgeCommand and this device\'s clock is right';return f.password&&!f.code?'That password was not accepted. '+nothing+', and you are still signed in. Check it and try again.':f.code&&!f.password?'That code was not accepted. '+nothing+', and you are still signed in. Check it and try again'+once+'.':'That password or code was not accepted. '+nothing+', and you are still signed in. Check them and try again'+once+'.';}
function psError(message){const node=$('ps-error');node.textContent=message||'';node.hidden=!message;}
function psClearSecrets(){$('ps-password').value='';$('ps-code').value='';}
function psBusy(flag){const state=PUBLISH.state;if(state)state.busy=flag;$('ps-next').disabled=flag;$('ps-confirm').disabled=flag;}
function closePublishSheet(restore){
  const previous=PUBLISH.state;PUBLISH.state=null;psClearSecrets();$('publish-sheet').hidden=true;modalOff($('publish-sheet'));
  if(!previous)return;
  if(restore&&previous.trigger&&document.body&&document.body.contains(previous.trigger))previous.trigger.focus();else if(restore)$('action-status').focus();
}
function publishSheet(task,offer,trigger){
  closeSheet(false);closePublishSheet(false);
  PUBLISH.state={task:task,offer:offer,trigger:trigger,busy:false,plan:null,digest:null,reason:'',proof:null,key:null,factors:{password:false,code:false}};
  $('ps-title').textContent='Prepare for publishing';
  $('ps-intro').textContent='Task: '+taskName(task)+'. You will see exactly what would be approved before you confirm. Nothing is pushed.';
  $('ps-branch').value='';$('ps-expected').value='';$('ps-reason').value='';psClearSecrets();
  $('ps-branch-hint').textContent='A new branch name, not '+text(offer.default_branch?'refs/heads/'+offer.default_branch:'the default branch')+' (the controller refuses the default branch).';
  $('ps-form').hidden=false;$('ps-summary').hidden=true;clear($('ps-summary'));$('ps-stepup').hidden=true;psError('');
  $('ps-next').hidden=false;$('ps-confirm').hidden=true;$('ps-next').disabled=false;$('ps-confirm').disabled=false;
  $('publish-sheet').hidden=false;modalOn($('publish-sheet'),restore=>closePublishSheet(restore));$('ps-title').focus();
}
function planErrorWords(result,fallback){const body=result.body||{};return (body.error&&body.error.message)||body.message||fallback;}
async function publishPlan(){
  const state=PUBLISH.state;if(!state||state.busy)return;
  const ref=$('ps-branch').value.trim(),expected=$('ps-expected').value.trim(),reason=$('ps-reason').value.trim();
  if(!ref||ref.indexOf('refs/')!==0){psError('Enter the target branch as a full name, for example refs/heads/my-change.');$('ps-branch').focus();return;}
  if(!/^([0-9a-f]{40}|[0-9a-f]{64}|ABSENT)$/.test(expected)){psError('Enter the commit the remote branch is at now (40 or 64 hexadecimal characters), or ABSENT for a branch that does not exist yet. git ls-remote shows it.');$('ps-expected').focus();return;}
  if(!reason||reason.length>300){psError('Give a short reason, 1 to 300 characters. It is kept in the audit record.');$('ps-reason').focus();return;}
  psError('');psBusy(true);
  try{
    const response=await apiGet('/api/v1/tasks/'+encodeURIComponent(state.task.task_id)+'/publication-plan?ref='+encodeURIComponent(ref)+'&expected_ref_sha='+encodeURIComponent(expected));
    let body={};try{body=await response.json();}catch(error){body={};}
    if(PUBLISH.state!==state)return;
    if(response.status!==200||!body.plan){psError(planErrorWords({body:body},'The controller could not prepare this publication, so nothing was prepared. Try again in a moment.'));return;}
    state.plan=body.plan;state.digest=body.precondition_digest;state.reason=reason;state.fits=body.fits_web_approval!==false;
    let account=null;try{const read=await apiGet('/api/v1/account');if(read.status===200)account=await read.json();}catch(error){account=null;}
    state.factors={password:!!(account&&account.password&&account.password.set),code:!!(account&&account.authenticator==='active')};
    showPlan(state);
  }catch(error){if(PUBLISH.state===state)psError('The controller did not answer, so nothing was prepared. Try again in a moment.');}
  finally{if(PUBLISH.state===state)psBusy(false);}
}
function showPlan(state){
  const plan=state.plan,short=value=>String(value||'').slice(0,12),checks=(plan.required_checks||[]).length+(plan.integration_checks||[]).length;
  $('ps-title').textContent='Check the plan';
  $('ps-intro').textContent='This is what you would approve. Approving records that this change may be published to the branch below; you still run the commands yourself.';
  $('ps-form').hidden=true;$('ps-next').hidden=true;
  const box=$('ps-summary');clear(box);box.hidden=false;
  factRows(box,[['Remote',text(plan.remote)],['Target branch',text(plan.target_ref)],['Remote commit now',plan.expected_ref_sha==='ABSENT'?'ABSENT (a new branch)':short(plan.expected_ref_sha)],
    ['Candidate commit',short(plan.candidate_sha)],['Integration commit',short(plan.integration_sha)],['Checks passed',String(checks)],['Plan expires',clockWords(plan.expires_at)],['Plan digest',short(plan.plan_digest)]]);
  if(state.fits===false){
    box.append(el('p','warning','This plan is too large to approve from a web page. Approve it at the workstation command line instead ('+WORKSTATION_APPROVE+'). Nothing was approved.'));
    return;
  }
  if(!state.factors.password&&!state.factors.code){psError('Your account has no password or authenticator that this page can ask for. Approve at the workstation command line ('+WORKSTATION_APPROVE+'), or turn on an authenticator on your account page.');return;}
  $('ps-stepup').hidden=false;
  $('ps-password').hidden=!state.factors.password;$('ps-password-label').hidden=!state.factors.password;
  $('ps-code').hidden=!state.factors.code;$('ps-code-label').hidden=!state.factors.code;
  const wrap=$('ps-password').parentNode;if(wrap&&wrap.className==='pw')wrap.hidden=!state.factors.password;
  $('ps-confirm').hidden=false;$('ps-confirm').textContent=state.proof?'Send again':confirmWords(state.factors);
}
/* The confirm button names only the factors the account has; both, or none known, keeps the words the page loads with. */
function confirmWords(factors){return factors.password&&!factors.code?'Confirm with your password':factors.code&&!factors.password?'Confirm with your code':'Confirm with your password or code';}
async function postStepUp(payload){
  const door=shellDoor();
  const options={method:'POST',credentials:'omit',cache:'no-store',body:JSON.stringify(payload)};
  let response;
  if(door){response=await door.net.request('credential','/api/v1/step-up',Object.assign(options,{headers:door.headers({'Content-Type':'application/json'})}));door.act.noteServerTime(response);}
  else{const init=Object.assign(options,{headers:authHeaders({'Content-Type':'application/json'})});response=await answerOf('/api/v1/step-up',init,await fetch('/api/v1/step-up',init));noteServerTime(response);}      /* (the same call without the shell, used only where this script runs alone) */
  let body={};try{body=await response.json();}catch(error){body={};}
  return {status:response.status,body:body};
}
async function publishConfirm(){
  const state=PUBLISH.state;if(!state||state.busy||!state.plan)return;
  psError('');psBusy(true);
  try{
    if(!state.proof){
      const payload={purpose:'publication.approve_local',target:state.plan.plan_digest};
      if(state.factors.password)payload.password=$('ps-password').value;
      if(state.factors.code)payload.code=$('ps-code').value.trim();
      const proved=await postStepUp(payload);
      psClearSecrets();      /* the password and the code are gone from the page as soon as they are sent */
      if(PUBLISH.state!==state)return;
      if(proved.status===401&&!notController(proved)){psError(refusedProofWords(state.factors,'Nothing was approved'));return;}
      if(proved.status!==200||!proved.body.step_up||!proved.body.step_up.proof){psError(planErrorWords(proved,'The confirmation was not accepted, so nothing was approved.'));return;}
      state.proof=proved.body.step_up.proof;state.key=randomKey();      /* one key from the moment the proof is earned; a resend reuses both */
    }
    const params={plan:state.plan,confirm:state.plan.plan_digest,reason:state.reason,step_up:state.proof};
    let result;
    try{result=await sendIntent(buildEnvelope('publication.approve_local',state.plan.plan_digest,params,state.digest,state.key));}
    catch(error){if(PUBLISH.state===state){psError(unknown(error,'The controller did not answer, so it is not known whether this was approved. Select Send again: the same request is treated as the same request, so it cannot be approved twice.'));$('ps-confirm').textContent='Send again';}return;}
    if(PUBLISH.state!==state)return;
    const body=result.body||{};
    if(result.status===200&&(body.outcome==='SUCCEEDED'||body.idempotent_replay===true||body.outcome==='ALREADY_DONE')){closePublishSheet(true);said('Approved for publishing. Your confirmation is recorded. The commands for you to run are shown below; ForgeCommand never pushes.');load();return;}
    state.proof=null;state.key=null;      /* any answer but success: the proof may be spent, so the next try asks again */
    const wordsOf=planErrorWords(result,'The request was not accepted (status '+result.status+'). Nothing was approved.');
    psError(result.status===412?'This changed while you were looking, so nothing was approved. Close this and prepare it again.':wordsOf);
    $('ps-confirm').textContent=confirmWords(state.factors);
  }catch(error){if(PUBLISH.state===state)psError(error&&error.message?error.message:'The controller could not be reached, so nothing was approved.');}
  finally{if(PUBLISH.state===state)psBusy(false);}
}
function publicationBlock(task){
  const publication=task.publication;if(!publication)return prepareBlock(task);
  const box=el('div','collection');
  if(publication.published){
    box.append(el('p','','Published and verified: remote '+text(publication.remote)+', branch '+text(publication.remote_branch)+'.'));
    const link=githubLink(publication.remote_link);
    if(link){const anchor=el('a','button-link','Open the branch on GitHub');anchor.href=link;anchor.rel='noopener noreferrer';anchor.target='_blank';box.append(anchor);}
  }else{
    const state=publication.state;
    const posix=Array.isArray(publication.posix)?publication.posix:[];
    box.append(el('p','','Not published. Publishing is a manual step: ForgeCommand never pushes. The commands below are for you to read and run yourself; this page does not run them.'));
    if(state==='PENDING'&&posix.length){const pre=el('pre','commands',posix.join('\n'));pre.tabIndex=0;pre.setAttribute('aria-label','Commands for you to run yourself for '+taskName(task));box.append(pre);}
    else if(state==='PENDING'&&publication.commands_unavailable)box.append(el('p','warning',publication.commands_unavailable));
    else if(state&&state!=='PENDING'&&PUBLICATION_WORDS[state])box.append(el('p','',PUBLICATION_WORDS[state]));
    const buttons=el('div','buttons');
    if(state==='PENDING'&&posix.length&&allowed('publication.attest')&&allowed('publication.verify'))buttons.append(button('I have run them','',b=>publicationSheet(task,publication),'I have run the publication commands for '+taskName(task)));
    if((state==='RECORDED'||state==='UNKNOWN')&&publication.verify_locked&&publication.verify_command){box.append(el('p','quiet','This controller is locked off the network (or its settings cannot be read), so it will not contact the remote for a browser or a device. To verify, run this at the workstation:'));const lock=el('pre','commands',text(publication.verify_command));lock.tabIndex=0;lock.setAttribute('aria-label','Workstation command that verifies the publication of '+taskName(task));box.append(lock);}
    else if((state==='RECORDED'||state==='UNKNOWN')&&allowed('publication.verify')){box.append(el('p','quiet','Verifying makes the controller contact the remote repository now.'));buttons.append(button('Verify now','',b=>verifySheet(task,publication),'Verify the publication of '+taskName(task)+' now'));}
    if(buttons.children.length)box.append(buttons);
    if((publication.commands||[]).length&&!((state==='RECORDED'||state==='UNKNOWN')&&publication.verify_locked&&publication.verify_command)){box.append(el('p','quiet',posix.length&&buttons.children.length?'Or, from a terminal:':'From a terminal:'));const pre=el('pre','commands',publication.commands.join('\n'));pre.tabIndex=0;pre.setAttribute('aria-label','Command for you to run yourself for '+taskName(task));box.append(pre);}
  }
  return box;
}
/* FC-37.13f1 (D-148): the step's own folder: what was written, in the controller's words, and the two choices. The page opens nothing in the folder; the commands of a hand-over are the person's to run. */
function folderState(write){
  if(!write)return 'Nothing has been written to this folder for this step.';
  const bundle=write.route==='BUNDLE',running=write.running;
  const cut=(what)=>running===true?what+' is running now.':running===false?what+' was cut short, so the folder may be partly changed. The report below says what is there.':what+' started and whether it is still running could not be told, so the folder may be partly changed. Nothing below is a finished result.';
  switch(write.state){
    case 'DONE':return bundle?'Handed over to your folder as a Git bundle. Done here means handed over, not merged: the merge is yours.':'Written to your folder.';
    case 'FAILED':return 'The write stopped before it finished, so the folder may hold part of the result. The report below says which.';
    case 'RESTORE_DONE':return bundle?'The bundle was removed from your folder.':'The folder was put back as it was before the write.';
    case 'RESTORE_FAILED':return 'The restore stopped before it finished, so the folder may be only partly put back. The report below says which.';
    case 'STARTED':return cut(bundle?'The hand-over':'The write');
    case 'RESTORE_STARTED':return cut(bundle?'The removal of the bundle':'The restore');
    default:return 'The state of the last write is not recorded.';}
}
function folderBlock(task){
  const folder=task.folder;if(!folder||typeof folder!=='object')return null;
  const box=el('div','collection folder-write');box.setAttribute('role','group');box.setAttribute('aria-label','Your folder for '+taskName(task));
  box.append(el('p','item-label','Your folder'));
  factRows(box,[['Folder',text(folder.path)]]);
  const write=folder.write;
  box.append(el('p','',folderState(write)));
  REVIEW.folderSaidNode=null;const said_=REVIEW.folderSaid;if(said_&&said_.task===task.task_id){const alert=el('p','warning',said_.words);alert.id='folder-said';alert.setAttribute('role','alert');alert.tabIndex=-1;REVIEW.folderSaidNode=alert;box.append(alert);}      /* FC-37.13f3c: text only */
  if(write&&typeof write.text==='string'&&write.text){const pre=el('pre','commands',write.text+(write.text_cut?'\n(the rest of the report is not shown here)':''));pre.tabIndex=0;pre.setAttribute('aria-label','Report of the last write for '+taskName(task));box.append(pre);}
  if(write&&(write.left||[]).length)listLines(box,'Left as it is ('+((write.left||[]).length+(write.left_more||0))+')',write.left.map(String).concat(write.left_more?['and '+write.left_more+' more']:[]));
  if(write&&write.state==='DONE'&&write.route==='BUNDLE'){
    if((write.commands||[]).length){box.append(el('p','','These commands are for you to read and run yourself; this page does not run them.'));const pre=el('pre','commands',write.commands.join('\n'));pre.tabIndex=0;pre.setAttribute('aria-label','Commands for you to run yourself for '+taskName(task));box.append(pre);}
    if(write.branch)factRows(box,[['Branch it makes',text(write.branch)]]);}
  const other=folder.blocking;
  if(other)box.append(el('p','warning','An earlier write to this folder, from '+(other.title?'the step '+other.title:'another step')+', '+(other.running===true?'is running now.':other.running===false?'was cut short.':'started, and whether it is still running could not be told.')));
  if(folder.why_not)box.append(el('p','quiet',folder.why_not));
  const buttons=el('div','buttons');
  (folder.choices||[]).forEach(choice=>{
    if(!choice.intent||!choice.precondition_digest||!allowed(choice.intent))return;
    const stepName=choice.target_title||taskName(task);
    const facts=[['Folder',text(folder.path)],['Step',text(stepName)]];
    if(choice.params&&choice.params.write_id)facts.push(['Write',text(choice.params.write_id)]);
    buttons.append(button(choice.label,choice.key==='F'?'':'secondary',b=>openSheet({trigger:b,blockTask:task.task_id,title:choice.label+': '+stepName,intro:choice.effect,
      facts:facts,intent:choice.intent,target:choice.target,params:choice.params||{},digest:choice.precondition_digest,confirmLabel:choice.label}),choice.label+': '+stepName));});
  if(buttons.children.length)box.append(buttons);
  else if((folder.choices||[]).length)box.append(el('p','quiet','Your sign-in can read but not write to your folder. Ask an administrator for a sign-in that may do that.'));
  return box;
}
function text(value){return value===null||value===undefined||value===''?'unknown':String(value);}

/* ---- the confirmation sheet ---- */
/* FC-37.6a (D-111): the shell's modal helper makes it modal (the page behind is inert, Tab stays inside); without it the sheet works as it always did */
function modalOn(box,close){const door=window.ForgeShell&&window.ForgeShell.modal;if(door)door.open(box,close);}
function modalOff(box){const door=window.ForgeShell&&window.ForgeShell.modal;if(door)door.close(box);}
function focusField(spec){const field=spec.needsDirections?$('sheet-directions'):spec.needsReason?$('sheet-reason'):null;if(field)field.focus();return !!field;}
async function openSheet(spec){
  closeSheet(false);
  REVIEW.sheet={spec:spec,key:spec.key||randomKey(),digest:spec.digest||null,busy:false,trigger:spec.trigger||document.activeElement,refresh:spec.refresh||load};      /* (FC-31.8c: what reads the page again after an outcome: this page's own load, or the list's) */
  $('sheet-title').textContent=spec.title;$('sheet-intro').textContent=spec.intro||'';
  const body=$('sheet-body');clear(body);
  $('sheet-error').hidden=true;$('sheet-error').textContent='';
  $('sheet-reason-label').textContent=spec.inputLabel||'Reason (kept in the audit record)';
  $('sheet-reason-wrap').hidden=!spec.needsReason;$('sheet-reason').value=spec.defaultReason||'';
  $('sheet-directions-wrap').hidden=!spec.needsDirections;$('sheet-directions').value=spec.needsDirections&&typeof spec.prefill==='string'?spec.prefill:'';
  $('sheet-confirm').textContent=spec.confirmLabel||'Confirm';$('sheet-confirm').className=spec.danger?'danger':'';$('sheet-cancel').textContent=spec.dismissLabel||'Cancel';$('sheet-confirm').disabled=true;
  body.append(el('p','quiet','Reading the current state from the controller…'));
  $('action-sheet').hidden=false;modalOn($('action-sheet'),restore=>closeSheet(restore));if(!focusField(spec))$('sheet-title').focus();      /* UX-14: the text field when there is one, else Confirm once it can be pressed */
  try{
    let facts=null;
    if(!REVIEW.sheet.digest||spec.verify||spec.willHappen){const reading=await readPrecondition(spec.intent,spec.target);REVIEW.sheet.digest=REVIEW.sheet.digest||reading.precondition_digest;facts=reading.facts||{};
      if(spec.verify){const problem=spec.verify(facts);if(problem){clear(body);sheetError(problem);return;}}}
    clear(body);
    /* UX-14: a decision window shows the task and the size of the change, and keeps the rest (goal, reviewer, file list, checks) in a closed "What you are deciding on" fold */
    const keep=spec.fold?(spec.facts||[]).filter(([label])=>label==='Task'||label==='Files changed'):(spec.facts||[]);
    const rest=spec.fold?(spec.facts||[]).filter(([label])=>label!=='Task'&&label!=='Files changed'):[];
    factRows(body,keep);
    const more=spec.fold&&(rest.length||(spec.lists||[]).length)?el('details','sheet-more'):null;
    if(more){more.append(el('summary','','What you are deciding on'));const inner=el('div','collection');factRows(inner,rest);more.append(inner);body.append(more);}
    const into=more?more.lastChild:body;
    (spec.lists||[]).forEach(([label,lines])=>listLines(into,label,lines));
    if(spec.willHappen&&facts&&Array.isArray(facts.will_happen))listLines(body,'What will happen',facts.will_happen.map(String));      /* the lines the precondition digest was computed from, never fixed text */
    $('sheet-confirm').disabled=false;
    if(REVIEW.sheet&&!focusField(spec))$('sheet-confirm').focus();
  }catch(error){clear(body);sheetError(error.message||'The controller could not be reached, so nothing was done.');}
}
function refusalNote(target,body){const door=window.ForgeShell;if(door&&typeof door.drawRefusal==='function')door.drawRefusal(target,body);}      /* R24-TASK-LINKS: the fix line and the task link of an administrator's refusal, drawn by the shell */
function sheetError(message,body){const target=$('sheet-error');target.textContent=message;target.hidden=false;refusalNote(target,body);}
function closeSheet(restore){
  const previous=REVIEW.sheet;REVIEW.sheet=null;$('action-sheet').hidden=true;modalOff($('action-sheet'));
  if(!previous)return;      /* (nothing was open: a send that finishes after its sheet closed has no focus to return) */
  if(restore&&previous.trigger&&document.body&&document.body.contains(previous.trigger))previous.trigger.focus();else if(restore)$('action-status').focus();
}
async function confirmSheet(){
  const state=REVIEW.sheet;if(!state||state.busy)return;const spec=state.spec;
  const params=Object.assign({},spec.params||{});
  if(spec.needsReason){const reason=$('sheet-reason').value.trim();if(!reason){sheetError(spec.inputRequired||'Please give a short reason. It is kept in the audit record.');$('sheet-reason').focus();return;}params.reason=reason;}
  if(spec.needsDirections){const directions=$('sheet-directions').value.trim();if(!directions){sheetError(spec.directionsRequired||'Please say in plain words what the next attempt should do differently. The controller will not guess.');$('sheet-directions').focus();return;}params.directions=directions;}
  state.busy=true;$('sheet-confirm').disabled=true;$('sheet-error').hidden=true;
  if(spec.blockTask)REVIEW.folderSaid=null;      /* (the next folder act clears the held words) */
  try{
    const result=await sendIntent(buildEnvelope(spec.intent,spec.target,params,state.digest,state.key));
    handleOutcome(result.status,result.body,state);
  }catch(error){
    const message=unknown(error,'The controller did not answer, so it is not known whether this was done. Look first: Cancel and refresh the page, then do it again. From this page, within 15 minutes and until the page is reloaded, the same request is treated as the same request; after a reload, in another tab or later it may run again.');
    if(REVIEW.sheet===state){sheetError(message);$('sheet-confirm').disabled=false;}else said(message);      /* (FC-37.6a) */
  }finally{state.busy=false;}
}
function doneWords(spec){
  if(spec&&spec.intent==='task.approve'){const tasks=(REVIEW.data&&REVIEW.data.tasks)||[];const task=tasks.find(t=>t&&t.task_id===spec.target);
    if(task&&task.folder)return 'Approved. Your decision is recorded. Nothing was written to your folder yet: the step\'s card has the button to write it when you are ready. ForgeCommand never pushes or publishes.';}
  return DONE_WORDS[spec&&spec.intent]||'Done.';
}
function handleOutcome(status,body,state){
  const spec=state?state.spec:(REVIEW.sheet?REVIEW.sheet.spec:null);
  const live=()=>!state||REVIEW.sheet===state;      /* (FC-37.6a: the sheet may have been closed, by a bar switch, while the request was on its way: its result is then said on the page, and nothing in a newer sheet is touched) */
  const report=message=>{if(live())sheetError(message,body);else said(message,body);};
  const refresh=(state||REVIEW.sheet||{}).refresh||load;      /* (FC-31.8c: the caller's refresh; the request's own page reads itself again) */
  if(body&&body.idempotent_replay===true){if(live())closeSheet(true);said(body.message||REPLAY_WORDS);refresh();return;}      /* (R1) an answer from the record of an earlier request: said as that, the page read again */
  if(status===200&&body.outcome==='SUCCEEDED'&&spec&&typeof spec.then==='function'){if(live())closeSheet(true);spec.then(body);return;}      /* PX-1b: the attest of a publication is followed by its verify */
  if(status===200&&body.outcome==='SUCCEEDED'){if(live())closeSheet(true);said(spec&&(spec.intent==='task.retry_with_directions'||spec.directionsRequired)&&body.result&&body.result.message?body.result.message:(doneWords(spec)));refresh();return;}
  if(status===412){if(live())closeSheet(true);said('This changed while you were looking. The page was refreshed; look at it again before you decide.');refresh();return;}
  if(status===401&&!notController({body:body})){if(live())closeSheet(false);askForToken('This controller no longer accepts the saved access token. Enter a new one.');return;}
  const folderIntent=!!(spec&&typeof spec.intent==='string'&&spec.intent.indexOf('folder.')===0);
  if(folderIntent){      /* FC-37.13f1: a refused or stopped write is said in the controller's own words and the page is read again so the state shows; the sheet closes so the same request is not sent twice */
    if(live())closeSheet(true);
    const words=(body&&body.error&&body.error.message)||(body&&body.message)||'The controller did not accept this, and it is not known whether anything in the folder changed. The page was read again: look at the folder block of the step.';
    said(words,body);
    if(spec&&spec.blockTask)REVIEW.folderSaid={task:spec.blockTask,words:String(words)};      /* FC-37.13f3c: also held in the step's block, where the person is looking; it survives the reread */
    refresh().then(()=>{const held=REVIEW.folderSaidNode;if(held&&REVIEW.folderSaid)held.focus();});return;}
  if(status===422&&body.error&&body.error.message){report('The controller refused: '+body.error.message);if(live())$('sheet-confirm').disabled=false;refresh();return;}
  report(body.message||('The request was not accepted (status '+status+'). Nothing was done.'));if(live())$('sheet-confirm').disabled=false;
}
$('sheet-confirm').addEventListener('click',confirmSheet);
$('ps-next').addEventListener('click',publishPlan);
$('ps-confirm').addEventListener('click',publishConfirm);
$('ps-cancel').addEventListener('click',()=>closePublishSheet(true));
$('publish-sheet').addEventListener('keydown',event=>{if(event.key==='Escape'){event.preventDefault();closePublishSheet(true);}});
$('sheet-cancel').addEventListener('click',()=>closeSheet(true));
$('action-sheet').addEventListener('keydown',event=>{if(event.key==='Escape'){event.preventDefault();closeSheet(true);}});
$('token-form').addEventListener('submit',event=>{event.preventDefault();const input=$('token-input');const entered=input.value.trim();input.value='';if(!entered)return;try{window.sessionStorage.setItem('forgecommand.token',entered);}catch(error){}load();});
$('refresh').addEventListener('click',load);
/* DES-02: a quiet text link; it goes back to the list when the person came from the list, else to Work */
{try{const from=document.referrer?new URL(document.referrer):null;if(from&&from.origin===window.location.origin&&from.pathname==='/review'){const link=$('back-link');link.setAttribute('href','/review');link.textContent='Back to Review';}}catch(error){}}
load();
{const door=window.ForgeShell;if(door&&typeof door.onTick==='function')door.onTick(()=>REVIEW.lastRead||REVIEW.reading||REVIEW.gone?true:read());}      /* retrying is true: read again only while the last read failed (read, not load: load would start another cycle) */
