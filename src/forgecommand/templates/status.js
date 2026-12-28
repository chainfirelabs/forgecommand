'use strict';
const $=id=>document.getElementById(id);
const labels={QUEUED:'Waiting to start',READY:'Ready to start',LEASED:'Reserved for a worker',STARTING:'Worker starting',RUNNING:'Being worked on',RESULT_PENDING:'Worker result pending',VERIFYING:'Being checked',VERIFYING_CODE:'Checking code',CODE_VALID:'Code checks passed',DOC_IMPACT_CHECK:'Checking documentation impact',DOCUMENTING:'Preparing documentation',VERIFYING_DOCS:'Checking documentation',READY_FOR_INTEGRATION:'Ready for local integration',AUTOMATED_REVIEW:'Independent review underway',INTEGRATING:'Integrating locally',REVIEW:'Waiting for review',ACCEPTED:'Accepted by controller',HUMAN_APPROVAL_REQUIRED:'Waiting for your decision',APPROVED_NOT_MERGED:'Approved, not merged',PUBLICATION_REVIEW_REQUIRED:'Publication review required',READY_FOR_MANUAL_PUBLICATION:'Ready for manual publication: not published',FAILED:'Failed checks',STALLED:'Blocked: needs a person\'s help',BLOCKED:'Blocked by another item',RECONCILE_PENDING:'Reconnecting to the machine',BLOCKED_REMOTE_CONNECTIVITY:'Blocked by remote connectivity',POLICY_BLOCKED:'Blocked by policy',REWORK:'Needs a fix',REMOTE_DIVERGENCE:'Remote state differs',CANCELED:'Canceled',CANCEL_REQUESTED:'Cancellation requested',RESULT_REJECTED:'Result rejected',MALFORMED_RESULT:'Result was malformed',NODE_VERIFIED_NO_CHANGE:'No change recorded',NODE_RELEASED:'Released after dependencies',REPAIR_EXHAUSTED:'Repair attempts exhausted',RECORDED:'Publication recorded locally',VERIFIED:'Publication evidence verified',DIVERGED:'Publication target diverged',SIMULATED:'Local simulation',SUCCESS:'Worker reported success: not accepted',HEALTHY:'Healthy',AVAILABLE:'Available',UNAVAILABLE:'Unavailable',STALE:'Stale',UNKNOWN:'Unknown'};
const rawState=value=>typeof value==='string'&&/^[A-Z0-9_]{1,64}$/.test(value)?`${value} (state not recognized by this page)`:'Unknown';
const stateLabel=value=>labels[value]||rawState(value);
const text=value=>value===null||value===undefined||value===''?'Unknown':String(value);
let lastSuccessfulSnapshot=null;
function clear(target){target.replaceChildren();}
const ANON='a task in a project not shared with you';
function anon(row){return !!(row&&row.anonymous);}
function empty(target,message){clear(target);target.append(el(target.tagName==='OL'?'li':'p','empty',message));}
function item(target,label,value,className=''){target.append(el('span',`item-label ${className}`,label),el('strong',className,value));}
function hasMore(target,more){if(more)target.append(el(target.tagName==='OL'?'li':'p','quiet','Showing a bounded subset of saved controller records.'));}
/* F-108: the one count that means "waiting for your decision" is a real link to the Work page's "User attention required" section; every other count is a plain number.
   The counts are the controller's effective view (a step a person approved in SHADOW mode is "Approved, not merged", not waiting); an older snapshot without it shows the stored states. */
const NEEDS_YOU_PATH='/work#needs-heading';
/* FC-33.2: once the controller's list of pending decisions is read, the "waiting for a person" count (the card and the Exact work counts link) leads to the message that asks the newest one (the sidebar does the same); until then, and when nothing can be read, it leads to the Work page's "User attention required" section.
   FC-31.6a: one read per refresh cycle for every such link; with no decision waiting the card leads to the Work page again, and a read that ends after that does not move it. */
let decisionSeq=0;let exactDecisionLinks=[];
async function pointAtNewestDecision(count){
  const seq=++decisionSeq;const card=$('count-link-HUMAN_APPROVAL_REQUIRED');
  if(window.ForgeShell&&typeof window.ForgeShell.signInFree==='function'&&window.ForgeShell.signInFree()===true){if(card)card.setAttribute('href',NEEDS_YOU_PATH);return;}      /* FC-37.5b: a listener with no sign-in has no decisions route; the card keeps leading to the Work page and no read is made */
  if(!(count>0)){if(card)card.setAttribute('href',NEEDS_YOU_PATH);return;}
  try{
    const response=await apiGet('/api/v1/decisions?state=PENDING&limit=1');if(!response.ok||seq!==decisionSeq)return;
    const body=await response.json();if(seq!==decisionSeq||!body||!Array.isArray(body.decisions))return;
    const found=body.decisions.find(entry=>entry&&typeof entry.work_project_id==='string'&&typeof entry.message_id==='string');if(!found)return;
    const path='/work/'+found.work_project_id+'/'+found.message_id;
    if(SAFE_LINK.test(path)){if(card)card.setAttribute('href',path);exactDecisionLinks.forEach(link=>{link.setAttribute('href',path);link.setAttribute('aria-label',link.textContent+' waiting for your decision: open the newest question');});}
  }catch(error){/* the count keeps leading to the Work page */}
}
function renderCounts(counts,effective){const target=$('counts');clear(target);const shown=effective&&typeof effective==='object'?effective:counts;exactDecisionLinks=[];const entries=Object.entries(shown||{});if(!entries.length){empty(target,'There are no requests to show.');return;}entries.forEach(([label,value])=>{const wrap=el('div');const number=el('dd','',value);
  if(label==='HUMAN_APPROVAL_REQUIRED'&&Number(value)>0){const link=el('a','count-link',value);link.setAttribute('href',NEEDS_YOU_PATH);link.setAttribute('aria-label',`${value} waiting for your decision: open what needs you`);number.textContent='';number.append(link);exactDecisionLinks.push(link);}
  else if(COUNT_VIEWS[label]&&Number(value)>0){const spec=COUNT_VIEWS[label];const link=el('a','count-link',value);link.setAttribute('href','#'+spec.card);link.setAttribute('data-count-view',label);link.setAttribute('aria-label',`${value} ${spec.words}: ${spec.action}`);
    link.addEventListener('click',event=>{if(event&&typeof event.preventDefault==='function')event.preventDefault();goToView(label);});number.textContent='';number.append(link);}
  wrap.append(el('dt','',stateLabel(label)),number);target.append(wrap);});}
/* FC-31.0 (D-087): three more counts lead somewhere on this page, as the "waiting for your decision" count leads to the Work page.  "Waiting to start" and "Needs a fix" open the
   Active work items card showing only the items in that state (the bounded list the snapshot holds); "Canceled" opens the cancellation log table (FC-31.6b), below the Health cards.  A view
   is a filter of what this page already reads: nothing here asks for more, and nothing is kept (a new visit starts unfiltered). */
const COUNT_VIEWS={QUEUED:{card:'card-active',words:'waiting to start',action:'show only those active requests'},REWORK:{card:'card-active',words:'needing a fix',action:'show only those active requests'},
  CANCELED:{card:'status-log',words:'canceled',action:'show the cancellation log'}};
function openCard(key){const cards=window.ForgeCards;const card=cards&&typeof cards.get==='function'?cards.get(key):null;if(card&&!card.isOpen())card.set(true);const node=$('card-'+key);if(node&&typeof node.scrollIntoView==='function')node.scrollIntoView({block:'start'});return card;}
/* FC-31.6a (D-116): each view has its own address.  The path names the view; a click on a count pushes it (no reload), popstate and a fresh load apply it again, and /status means no filter.  Any other path applies nothing. */
const VIEW_PATHS={QUEUED:'/status/waiting',REWORK:'/status/repair',CANCELED:'/status/canceled'};
function currentPath(){try{return String((window.location&&window.location.pathname)||'');}catch(error){return '';}}
let lastApplied=null;
function setAddress(path){lastApplied=path;if(currentPath()===path)return;try{if(window.history&&typeof window.history.pushState==='function')window.history.pushState({},'',path);}catch(error){}}
function viewFromPath(path){return Object.keys(VIEW_PATHS).find(label=>VIEW_PATHS[label]===path)||null;}
function clearViews(keepLog){ST.workFilter='';if(!keepLog)setLog('all');if(ST.activeRows)renderActive(ST.activeRows,ST.activeMore);}
function applyAddress(named){const path=currentPath();lastApplied=path;const label=named||viewFromPath(path);if(label){clearViews(label==='CANCELED');showCountView(label);}else if(path==='/status')clearViews();}
function goToView(label){setAddress(VIEW_PATHS[label]);applyAddress(label);}
function showCountView(label){
  if(label==='CANCELED'){setLog('canceled');const node=$('status-log');if(node&&typeof node.scrollIntoView==='function')node.scrollIntoView({block:'start'});return;}
  ST.workFilter=label;openCard('active');if(ST.activeRows)renderActive(ST.activeRows,ST.activeMore);
}
/* F-108: the work item id opens the place for that item: the review of its request (progress, result and decision), or the Work page's "User attention required" section; no link when the server sent none.
   Only a path the server names, on this site, is followed; a row shown only as a shape (a reader without access) never has one. */
const SAFE_LINK=/^(\/review\/rq-[0-9a-f]{16}|\/work#needs-heading|\/work\/pj-[0-9a-f]{16}\/m-[0-9a-f]{16})$/;
function workLink(row){if(anon(row)||typeof row.link!=='string'||!SAFE_LINK.test(row.link))return null;return row.link;}
/* A work item is shown by its name (unique within its project), never by its raw id.  The name leads to the task's newest message in its project's thread when the server sent that link (it does so only for a reader of the project);
   the review stays a second link where there is one.  Names are always text. */
const UNNAMED='Unnamed request';
function threadLink(row){if(anon(row)||typeof row.thread_link!=='string'||!SAFE_LINK.test(row.thread_link)||!row.thread_link.startsWith('/work/pj-'))return null;return row.thread_link;}
function workItemNode(row,id,name){const shownName=typeof name==='string'&&name?name:UNNAMED;const box=el('span','work-item');const thread=threadLink(row);const path=workLink(row);
  if(thread){const link=el('a','work-link',shownName);link.setAttribute('href',thread);link.setAttribute('aria-label',`open the newest message about ${shownName} in its thread`);box.append(link);}
  else if(path){const link=el('a','work-link',shownName);link.setAttribute('href',path);link.setAttribute('aria-label',path.startsWith('/review/')?`open the review of ${shownName}`:`open what needs you for ${shownName}`);box.append(link);}
  else box.append(document.createTextNode(shownName));
  if(thread&&path&&path.startsWith('/review/')){const review=el('a','work-link review-link','Review');review.setAttribute('href',path);review.setAttribute('aria-label',`open the review of ${shownName}`);box.append(document.createTextNode(' · '),review);}
  return box;}
function activeStateWords(row,why){if(!anon(row)&&row.cannot_start&&(why||row.why))return 'Cannot start yet';return stateLabel(anon(row)?row.state:(row.effective_state||row.state));}      /* a ready item no model server can take says so in its state cell, above the line that gives the reason */
function itemCell(row){return workItemNode(row,row.task_id,row.display_name);}
/* The request a task belongs to: its title as a link to the request's page when the server sent that path for a reader of the project; otherwise plain text. */
function requestCell(row){const title=row.request_title;const box=el('span','work-item');if(typeof title==='string'&&title&&typeof row.request_link==='string'&&SAFE_LINK.test(row.request_link)&&row.request_link.startsWith('/work/pj-')){const link=el('a','work-link',title);link.setAttribute('href',row.request_link);box.append(link);}else box.append(document.createTextNode('none'));return box;}
/* The Active work card groups tasks by the request they came from.  A group is named by request_link (the visibility layer strips it for a reader who cannot open the request), so one last group holds every task with no link: no request, a request not shared with the reader, and rows shown only as shapes. */
const WORKING_STATES=['RUNNING'];      /* "Being worked on", the same word the Agent map uses for a running attempt */
const NO_REQUEST_HEADING='Not from a request you can open (added from the command line, or from a request not shared with you)';
function requestKey(row){return !anon(row)&&typeof row.request_link==='string'&&SAFE_LINK.test(row.request_link)&&row.request_link.startsWith('/work/pj-')?row.request_link:'';}
function groupRows(rows){const order=[];const by=new Map();rows.forEach(row=>{const key=requestKey(row);if(!by.has(key)){by.set(key,[]);if(key)order.push(key);}by.get(key).push(row);});const groups=order.map(key=>({key:key,rows:by.get(key)}));if(by.has(''))groups.push({key:'',rows:by.get('')});return groups;}
function workingNow(row){return WORKING_STATES.indexOf(anon(row)?row.state:(row.effective_state||row.state))>=0;}
function activeCountWords(rows){const requests=groupRows(rows).filter(group=>group.key).length;const tasks=plural(rows.length,'task','tasks');return requests?tasks+' in '+plural(requests,'request','requests'):tasks+', none from a request you can open';}
function groupHeading(group,index){const head=el('h3','request-heading');head.setAttribute('id','active-group-'+index);
  if(!group.key)head.append(document.createTextNode(NO_REQUEST_HEADING));
  else{const named=group.rows.find(row=>typeof row.request_title==='string'&&row.request_title);if(named)head.append(requestCell(named));else{const link=el('a','work-link',UNNAMED);link.setAttribute('href',group.key);head.append(link);}}
  return head;}
function renderActive(rows,more){const target=$('active');clear(target);ST.activeRows=rows;ST.activeMore=more;
  const shown=ST.workFilter?rows.filter(row=>(row.effective_state||row.state)===ST.workFilter):rows;
  if(ST.workFilter){const bar=el('p','notice',`Showing only tasks that are "${stateLabel(ST.workFilter)}" (${shown.length} of the ${rows.length} listed here). `);bar.setAttribute('id','active-filter');bar.setAttribute('role','status');
    const clearFilter=el('button','secondary','Show all active work');clearFilter.setAttribute('type','button');clearFilter.setAttribute('id','active-filter-clear');clearFilter.addEventListener('click',()=>{ST.workFilter='';setAddress('/status');renderActive(ST.activeRows||[],ST.activeMore);});bar.append(clearFilter);target.append(bar);}
  if(!rows.length){empty(target,'There is no active work right now.');return;}
  target.append(el('p','active-count',activeCountWords(rows)));
  if(!shown.length){empty(target,'No active task is in this state right now.');hasMore(target,more);return;}
  groupRows(shown).forEach((group,index)=>{const section=el('section','request-group');section.setAttribute('aria-labelledby','active-group-'+index);section.append(groupHeading(group,index));
    section.append(el('p','quiet group-count',plural(group.rows.length,'task','tasks')+', '+group.rows.filter(workingNow).length+' being worked on'));
    const wrap=el('div','table-wrap');wrap.append(taskTable(group.rows));section.append(wrap);target.append(section);});
  hasMore(target,more);}
/* A repository path may break after a slash, never inside a word: a wbr follows each slash.  Built from text nodes and wbr elements, so the cell text stays the path. */
function repoNode(cell,value){cell.textContent='';String(value).split('/').forEach((part,index,parts)=>{cell.append(document.createTextNode(index<parts.length-1?part+'/':part));if(index<parts.length-1)cell.append(document.createElement('wbr'));});}
function taskTable(rows){const table=el('table');const head=el('thead');const header=el('tr');const labels=['Task','Repository','Controller state','Retry position'].concat(ST.workFilter?['Why']:[]);labels.forEach(label=>{const cell=el('th','',label);cell.scope='col';header.append(cell);});head.append(header);const body=el('tbody');rows.forEach(row=>{const line=el('tr');const why=!anon(row)&&row.why?sentenceWords(row.why,row.why_time):'';(anon(row)?[[ANON,'Task'],['not shown','Repository'],[stateLabel(row.state),'Controller state'],['not shown','Retry position']].concat(ST.workFilter?[['not shown','Why']]:[]):[[row.task_id,'Task'],[row.repository_id,'Repository'],[activeStateWords(row,why),'Controller state'],[`${text(row.current_attempt)} of ${text(row.attempt_limit)}`,'Retry position']].concat(ST.workFilter?[[why||'Not recorded','Why']]:[])).forEach(([value,label],index)=>{const cell=el('td',index===1?'repo-cell':index===3?'attempt':index===4?'why-cell':'',value);cell.dataset.label=label;if(index===1&&!anon(row))repoNode(cell,value);if(index===0&&!anon(row)){cell.textContent='';cell.append(itemCell(row));}if(index===4&&!anon(row)&&row.cannot_start&&why){cell.textContent='';const box=el('span');putCannotStart(box,why,row.guide);cell.append(box);}line.append(cell);});body.append(line);
  if(!ST.workFilter&&row.cannot_start&&why){const note=el('tr');const cell=el('td','cannot-start');putCannotStart(cell,why,row.guide);cell.dataset.label='Why';cell.colSpan=labels.length;note.append(cell);body.append(note);}});      /* a ready item no model server here can take: its own line says why and what to do (a filtered view has the Why column) */
  table.append(head,body);return table;}
/* Words these two cards need and the shared ``labels`` do not have.  A publication record is headed by its newest receipt; a state this page does not know claims neither published nor not. */
const INTEGRATION_WORDS={VERIFIED_NO_CHANGE:'Checked: there was no change to integrate',ABANDONED:'Closed before it finished'};
const PUBLICATION_HEADS={PENDING:'No publication recorded yet',RECORDED:'Reported as published, not yet verified',VERIFIED:'Published: the approved commit was seen at the target',DIVERGED:'Publication not confirmed: a different commit was seen at the target',UNKNOWN:'Publication not confirmed'};
const RECEIPT_WORDS={PENDING:'Nothing recorded yet'};
function renderIntegration(rows,more){const target=$('integration');clear(target);if(!rows.length){empty(target,'No local integration records are available.');return;}rows.forEach(row=>{const wrap=el('article','item');if(anon(row)){item(wrap,'Local integration',ANON);target.append(wrap);return;}item(wrap,text(row.integration_job_id),row.local_truth);item(wrap,'Recorded status',INTEGRATION_WORDS[row.status]||stateLabel(row.status));wrap.append(el('span','item-label','Request'),workItemNode(row,row.task_id,row.task_name));target.append(wrap);});hasMore(target,more);}
function renderPublications(rows,more){const target=$('publications');clear(target);if(!rows.length){empty(target,'No publication records are available.');return;}rows.forEach(row=>{const wrap=el('article','item');if(anon(row)){item(wrap,'Publication',ANON);target.append(wrap);return;}item(wrap,text(row.intent_id),PUBLICATION_HEADS[row.receipt_state]||'Publication state not recognized');item(wrap,'Receipt state',RECEIPT_WORDS[row.receipt_state]||stateLabel(row.receipt_state));wrap.append(el('span','item-label','Request'),workItemNode(row,row.task_id,row.task_name));target.append(wrap);});hasMore(target,more);}
function savedToken(){try{const value=window.sessionStorage.getItem('forgecommand.token');if(value)return value;}catch(error){}try{return window.localStorage.getItem('forgecommand.token')||'';}catch(error){return '';}}   /* this tab first; a remembered sign-in (Stage 17a.4) lives in this browser */
/* FC-37.1 (U9): reads go through the shared shell script when it is there, so each has the shared deadline; a stalled answer takes the failure path and the data is shown as out of date. */
function fetchSnapshot(){const door=window.ForgeShell;if(door&&typeof door.get==='function')return door.get('/api/v1/dashboard?limit=50');const headers={};const token=savedToken();if(token)headers.Authorization='Bearer '+token;return fetch('/api/v1/dashboard?limit=50',{credentials:'omit',cache:'no-store',headers:headers}).then(response=>window.ForgeAnswer?window.ForgeAnswer.read('/api/v1/dashboard?limit=50',{},response):response);}
function askForToken(reason){const panel=$('token-panel');panel.hidden=false;$('token-help').textContent=reason;$('token-input').focus();return reason;}
function unavailable(kind,detail){const panel=$('unavailable');const tail=lastSuccessfulSnapshot?`Showing the last successful snapshot from ${clock(lastSuccessfulSnapshot,true)}. It may be out of date. Select Refresh to try again.`:'No snapshot is displayed. Select Refresh to try again.';const reasons={denied:'The controller refused this access token (it may be expired, revoked, or missing the read scope).',unreachable:'The controller did not answer. It may be stopped or the network may be down.',failed:'The controller answered but the snapshot could not be used.'};const message=`${detail||reasons[kind]||reasons.failed} ${tail}`;panel.hidden=false;panel.dataset.snapshotState=lastSuccessfulSnapshot?'stale':'unavailable';panel.dataset.reason=kind||'failed';panel.querySelector('p').textContent=message;}

/* ---- Stage 16c (D-024): the Status page ------------------------------------------------------------------------------
   Every number here is read from the controller's saved records or its read-only checks of this machine; nothing on this page changes
   anything. The safety bar (shell.js) fetches the health summary and hands it to renderHealth; this script refreshes the rest on the
   shell's clock (one request at a time, paused while the tab is hidden, backing off after errors). State is always written in words. */
const ST={kind:'',log:'all',logShown:false,workFilter:'',activeRows:null,activeMore:false,cycle:0,kindsLoaded:false,qualifications:[],busy:false,fleetOk:false,fleetData:null,lastHealth:null};
const FLEET_EVERY=6;
const JB={data:null,sig:null,sheet:null};
const WORKER_WORDS={LEASED:'Starting',RUNNING:'Running the task',WAITING_INFERENCE:'Waiting for the model server',SUSPENDED:'Paused while its machine is unreachable'};
const ATTEMPT_WORDS={SUCCEEDED:'The worker reported it finished (the controller still checks the result)',FAILED:'The attempt failed',CANCELED:'The attempt was canceled',DISPATCH_FAILED:'The worker could not be started',RESULT_REJECTED:'The worker\'s result was rejected',MACHINE_ABANDONED:'Abandoned because its machine stopped answering'};
const LEVEL_TEXT={ok:'OK',amber:'Attention',red:'Problem'};
function el(tag,className,value){const result=document.createElement(tag);if(className)result.className=className;if(value!==undefined&&value!==null)result.textContent=String(value);return result;}
function authHeaders(extra){const headers=Object.assign({},extra||{});const token=savedToken();if(token)headers.Authorization='Bearer '+token;return headers;}
async function apiGet(path){const door=window.ForgeShell;if(door&&typeof door.get==='function')return door.get(path);return fetch(path,{credentials:'omit',cache:'no-store',headers:authHeaders({})}).then(response=>window.ForgeAnswer?window.ForgeAnswer.read(path,{},response):response);}
function unknown(error,fallback){return error&&error.outcomeUnknown&&error.message?error.message:fallback;}      /* a send that ended without an answer: the outcome is unknown, in the shell's words */
function sentenceWords(words,field){const door=window.ForgeShell;return door&&typeof door.sentenceTime==='function'?door.sentenceTime(words,field):words;}      /* FC-31.6g3 (D-129): the UTC time inside a controller sentence, in the viewer's zone; a missing shell keeps the words */
function markedWords(tag,className,value){const door=window.ForgeShell;return door&&typeof door.codeText==='function'?door.codeText(tag,className,value):el(tag,className,value);}      /* R24-CANNOT-START-SHORT: `marked` commands in a controller sentence are drawn as code */
function putCannotStart(target,why,guide){target.append(markedWords('span','',why));if(typeof guide!=='string'||!/^\/docs#[a-z0-9-]+\/[a-z0-9-]+$/.test(guide))return;      /* why no model server can take the item, and the guide when the controller names one */
  const line=el('div');const link=el('a','','Open the guide: When no model server can take a task');link.setAttribute('href',guide);line.append(link);target.append(line);}
function clock(value,exact){const door=window.ForgeShell;const read=door&&typeof door.when==='function'?door.when(value,{exact:exact===true}):null;return read===null?'unknown time':read;}      /* FC-31.6g1 (D-129): the shell's one clock, in the viewer's time zone; a table cell or labelled value uses the default form, a sentence passes exact */
function span(seconds){const total=Math.max(0,Math.floor(Number(seconds)||0));if(total<60)return total+' s';const minutes=Math.floor(total/60);if(minutes<60)return minutes+' min '+(total%60)+' s';const hours=Math.floor(minutes/60);if(hours<48)return hours+' h '+(minutes%60)+' min';return Math.floor(hours/24)+' days';}
function plural(count,one,many){return count+' '+(count===1?one:many);}
function words(value){if(typeof value!=='string'||!value)return 'unknown';const said=value.replaceAll('_',' ').toLowerCase();return said==='cancelled'?'canceled':said==='cancelling'?'canceling':said;}      /* R20: a stored two-L state is worded in American English; the value itself is unchanged */
function line(target,label,value,className){target.append(el('span','item-label '+(className||''),label),el('strong',className||'',value));}
function bullets(target,label,lines){if(!lines.length)return;const block=el('div','sub');block.append(el('span','item-label',label));const list=el('ul','plain');lines.forEach(entry=>list.append(el('li','',entry)));block.append(list);target.append(block);}
/* F-101: every card is collapsible (the shared theme script draws the header and keeps what is open in memory).  say(key, summary, level) sets the one line of state next to a card's
   title in the page's HTML, so status, warnings and refusals stay visible while it is collapsed; cardBox draws a card the page builds in script.  Without the shared script a card is
   a plain titled block, as before. */
function panelCard(key,rootId){return window.ForgeCards?window.ForgeCards.get(key,rootId):null;}
function say(key,summary,level,rootId){const found=panelCard(key,rootId);if(found)found.setSummary(summary,level);}
function cardBox(key,title,summary,options){
  const opts=options||{};
  if(!window.ForgeCards){const root=el(opts.element||'div',opts.className||'item');const heading=el(opts.tag||'h3','',title);root.append(heading);return {root:root,body:root,ctl:null,heading:heading};}
  const made=window.ForgeCards.card(key,title,summary,{element:opts.element,className:opts.className,tag:opts.tag,level:opts.level});
  return {root:made.root,body:made.body,ctl:made,heading:made.titleNode};
}
function shellUpdated(){if(window.ForgeShell&&typeof window.ForgeShell.markUpdated==='function')window.ForgeShell.markUpdated();}

/* ---- guarded reads: a refused token asks for a new one; anything else says what failed ---- */
async function read(path,what,optional){
  let response;
  try{response=await apiGet(path);}catch(error){return {ok:false,message:'The controller did not answer, so '+what+' could not be updated. It may be stopped or the network may be down.'};}
  if(response.notController)return {ok:false,message:(await response.json()).message};      /* (R22-READ-REFUSALS: a proxy's refusal is a failed read, with no question about the token) */
  if(response.status===401){askForToken(savedToken()?'This controller refused the saved access token (it may be expired or revoked). Enter a new token with the read scope.':'This controller needs an access token with the read scope. It is kept only for this browser tab and sent in a header, never in a cookie.');return {ok:false,auth:true,message:'Sign in with an access token to see '+what+'.'};}
  if(response.status===403){askForToken('This access token is valid but does not have the read scope. Enter a token that does.');return {ok:false,auth:true,message:'This access token cannot read '+what+'.'};}
  if(optional&&response.status===404)return {ok:true,body:null,missing:true};
  if(!response.ok)return {ok:false,message:'The controller could not provide '+what+' (status '+response.status+'). Nothing was changed.'};
  try{const body=await response.json();$('token-panel').hidden=true;return {ok:true,body:body};}catch(error){return {ok:false,message:'The controller answered but '+what+' could not be used.'};}
}

/* ---- health summary: one row per area ---- */
/* FC-37.6b2: a row is drawn again only when what it shows changed (its signature: only the fields and facts the drawing reads, without the times and measurements that change on their own, plus what it reads beyond the row).  A reused row keeps its node, so it is not
   announced again and keeps focus; the times (last check, seconds to wait) are updated in place in spans that are not live regions (HEALTH.rows: area -> {sig,node,buttons,times}). */
const HEALTH={rows:new Map(),empty:null};
function healthPut(box,nodes){const door=window.ForgeShell;if(door&&typeof door.place==='function')door.place(box,nodes,['refresh','main']);else box.replaceChildren(...nodes);}
function healthSig(row){
  const f=row.facts||{},area=String(row.area||'');
  const noClock=list=>Array.isArray(list)?list.map(item=>item&&typeof item==='object'?Object.assign({},item,{last_check:undefined}):item):list;
  let seen=null;                                       /* only what drawHealthRow, qualifyControl and qmFacts read; a disk or memory figure that moves on every read, and so its sentence, is not part of it (that sentence is written in place) */
  if(area==='model_servers')seen=[f.active_fleet,noClock(f.servers),noClock(f.not_in_active_fleet)];
  else if(area==='qualification')seen=[f.qualifications];
  else if(area==='sign_ins')seen=[(f.addresses||[]).map(entry=>[entry.address,entry.failures,!!entry.waiting_seconds])];
  else if(area==='controller')seen=[f.unacknowledged_failures];
  else if(area==='access_tokens')seen=[f.nearest_expiry,f.warning_days,f.admin_reissue===true&&canUseAdmin()];
  else if(/^job_/.test(area))seen=f;
  const flat=JSON.stringify([row.area,row.label,row.state_word,row.level,area==='disk_memory'?null:row.sentence,row.action,row.command,seen]);
  return JSON.stringify([flat,Object.keys(QM.notes).filter(key=>key===area||key.indexOf(area+'/')===0).map(key=>[key,QM.notes[key]]),canAct('jobs.qualify'),canAct('fleet.requalify'),canAct('runtime.acknowledge_failure'),area==='qualification'?[rqEligibility(),rqJob()&&rqJob().active]:null]);
}
function liveTime(parent,prefix,value,suffix){const span=el('span','');span.setAttribute('aria-live','off');span.textContent=value;parent.append(prefix,span);if(suffix)parent.append(suffix);return span;}
/* FC-31.6d (D-120): the Health row (Controller, Workers, Models). Only the exact level "ok" counts as ok; a missing row or an unknown level is "Unknown", never green. Text is written only when it changed, through textContent. */
const HC_PILL={ok:'ok',amber:'warn',red:'err'};
const HC_OTHER_OF_MODELS=['model_servers','qualification','planner','cloud'];
function hcIsModelArea(area){return HC_OTHER_OF_MODELS.includes(area)||/^(job_|key_)/.test(area);}
function hcPut(id,kind,word,sentence){const pill=$('hc-'+id+'-pill'),line=$('hc-'+id+'-text');window.ForgeShell.pill(kind,word,pill);if(line._said!==sentence){line._said=sentence;const door=window.ForgeShell;if(door&&typeof door.codeInto==='function')door.codeInto(line,sentence);else line.textContent=sentence;}}
function hcWords(row){return [sentenceWords(row.sentence,(row.facts||{}).sentence_time),row.action].filter(part=>typeof part==='string'&&part.trim()!=='').join(' ');}
function hcRowCard(id,row){const kind=HC_PILL[row.level]||'warn';const word=typeof row.state_word==='string'&&row.state_word.trim()!==''?row.state_word:'Unknown';hcPut(id,kind,word,hcWords(row));}
function hcUnknown(id){hcPut(id,'warn','Unknown','The controller did not report this.');}
function hcLink(){const link=$('hc-workers-link');const hide=!!(window.ForgeShell&&typeof window.ForgeShell.signInFree==='function'&&window.ForgeShell.signInFree()===true);if(link.hidden!==hide)link.hidden=hide;}
/* FC-31.6f1 (D-126): the Controller card's Technical details; shown only while the controller row is recorded, so a stale value never stays on the page */
function hcYesNo(value){return value===true?'Yes':value===false?'No':null;}
/* PX-11 P4 S4 (ECO-D-142): the reader-ceiling event (sent to a signed-in reader only).  null: never reached.  Its time, the ceiling, the readers live and the refusals since the last
   record when known; "could_not_be_recorded" says so in a plain sentence, never as "never reached" */
function hcCeiling(c){
  const label='Input reader ceiling last reached';
  if(c===null)return [[label,'Never reached']];
  if(!c||typeof c!=='object')return [[label,null]];
  const n=v=>typeof v==='number'&&Number.isFinite(v);
  const lines=[[label,typeof c.at==='string'&&c.at!==''?clock(c.at):null]];
  if(n(c.live)&&n(c.ceiling))lines.push(['Input readers live then',`${c.live} of at most ${c.ceiling}`]);
  if(n(c.refusals))lines.push(['Downloads refused at the ceiling',String(c.refusals)]);
  if(c.state==='could_not_be_recorded')lines.push(['Input reader ceiling record',typeof c.at==='string'&&c.at!==''
    ?'The ceiling was reached, but the event could not be recorded on disk; it is kept only until the controller restarts.'
    :'The ceiling was reached before the controller restarted, but the event could not be recorded: '+(Object.prototype.hasOwnProperty.call(HC_CEILING_WHY,c.reason)?HC_CEILING_WHY[c.reason]:HC_CEILING_WHY.unreadable)]);
  return lines;
}
// PX-R6 S7 (ECO-D-143): why the event's values are not known, by its fixed reason code; never the server's text
const HC_CEILING_WHY={unreadable:'its saved record cannot be read.',not_json:'its saved record is not readable as a record.',
  bad_shape:'its saved record is not in the form the controller writes.',read_timeout:'its saved record did not answer in time when the controller started.',
  write_failed:'its saved record could not be written.'};
function hcTech(controller){
  const slot=$('hc-controller-tech'),door=window.ForgeShell;
  if(!controller||!HC_PILL[controller.level]||!door||typeof door.techDetails!=='function'){if(!slot.hidden)slot.hidden=true;return;}
  const f=controller.facts&&typeof controller.facts==='object'?controller.facts:{};
  const lines=[['Version',f.version],['Database schema',f.schema],['Integrity check',f.integrity],['Rollout mode',f.rollout_mode],['Paused',hcYesNo(f.paused)],['Workers paused',hcYesNo(f.workers_drain)],['Emergency stop',hcYesNo(f.emergency_stop)]];
  /* PX-11 X2: the server sends this fact to a signed-in reader only, so the line is shown only when the fact is sent (null reads Not recorded) */
  if(Object.prototype.hasOwnProperty.call(f,'input_reader_ceiling'))lines.push(...hcCeiling(f.input_reader_ceiling));
  else if(Object.prototype.hasOwnProperty.call(f,'input_reader_ceiling_reached_at'))lines.push(['Input reader ceiling last reached',f.input_reader_ceiling_reached_at?clock(f.input_reader_ceiling_reached_at):f.input_reader_ceiling_reached_at]);
  const node=door.techDetails('status:controller',lines);
  if(slot.children[0]!==node)slot.replaceChildren(node);
  if(slot.hidden)slot.hidden=false;
}
function hcDraw(data){
  const rows=(Array.isArray(data&&data.rows)?data.rows:[]).filter(row=>row&&typeof row==='object');
  const area=row=>String(row.area||'');
  const controller=rows.find(row=>area(row)==='controller');
  if(!controller||!HC_PILL[controller.level])hcUnknown('controller');
  else if(controller.level==='ok')hcPut('controller','ok','Running','Accepting work. The database integrity check passed.');
  else hcRowCard('controller',controller);
  hcTech(controller);
  const mine=rows.filter(row=>hcIsModelArea(area(row)));const servers=mine.find(row=>area(row)==='model_servers');
  let worst=null,rank=0;mine.forEach(row=>{const r=row.level==='ok'?0:(row.level==='red'?2:1);if(r>rank){rank=r;worst=row;}});
  if(!servers)hcUnknown('models');
  else if(worst&&!HC_PILL[worst.level])hcUnknown('models');   /* (a level the controller did not state is never drawn as a state) */
  else if(worst)hcRowCard('models',worst);
  else{const cloud=mine.find(row=>area(row)==='cloud');hcPut('models','ok','Ready',[servers.sentence,cloud&&cloud.sentence].filter(part=>typeof part==='string'&&part.trim()!=='').join(' '));}
  const others=rows.filter(row=>area(row)!=='controller'&&!hcIsModelArea(area(row))&&row.level!=='ok');
  const note=$('health-others');const words=others.length?plural(others.length,'other area needs','other areas need')+' attention: '+others.map(row=>typeof row.label==='string'&&row.label.trim()!==''?row.label:area(row)||'Unknown').join(', ')+'.':'';
  const line=$('health-others-text');if(line.textContent!==words)line.textContent=words;
  const hide=!others.length;if(note.hidden!==hide)note.hidden=hide;
  /* (the tiles count work, so a health problem needs its own pointer: the worst level of any row, in the page's own word)
     RC-HEALTH-BUTTON (issue 200): no sentence before the button; the button alone names the level, and it is hidden while health is fine */
  let tilesRank=0;rows.forEach(row=>{const r=row.level==='red'?2:(row.level==='amber'?1:0);if(r>tilesRank)tilesRank=r;});
  const tilesWord=tilesRank===2?LEVEL_TEXT.red:(tilesRank===1?LEVEL_TEXT.amber:'');
  const tilesWords=tilesWord?'Health '+tilesWord+': See Summary':'';
  const tilesButton=$('tiles-note-open');if(tilesButton.textContent!==tilesWords)tilesButton.textContent=tilesWords;
  const tilesNote=$('tiles-note');const tilesHide=!tilesWord;if(tilesNote.hidden!==tilesHide)tilesNote.hidden=tilesHide;
  hcLink();
}
function hcHealthFailed(){if(ST.lastHealth)return;['controller','models'].forEach(id=>hcPut(id,'warn','Not available','This could not be read. It is retried automatically.'));}
function hcCount(value){return typeof value==='number'&&Number.isInteger(value)&&value>=0?value:NaN;}
/* FC-31.6d1 (D-196): the machine counts the capacity read now carries; a missing or malformed reading, or no machines, leaves the words as they were (never green by default) */
function hcMachines(machines){
  if(!machines||typeof machines!=='object')return null;
  const total=hcCount(machines.total),online=hcCount(machines.online),unknown=hcCount(machines.unknown);
  if(Number.isNaN(total)||Number.isNaN(online)||Number.isNaN(unknown)||total===0||online>total||unknown>total)return null;
  return {total:total,online:online,unknown:unknown};
}
function hcWorkers(slots,running,stuck,machines,more){
  const used=slots&&typeof slots.in_use==='number'&&Number.isFinite(slots.in_use)?slots.in_use:NaN;const total=slots&&typeof slots.model_slots==='number'&&Number.isFinite(slots.model_slots)?slots.model_slots:NaN;
  if(Number.isNaN(used)||Number.isNaN(total)){hcPut('workers','warn','Unknown','Slot use is not known.');hcLink();return;}
  const m=hcMachines(machines);
  const word=stuck>0?(more?'At least ':'')+stuck+' may be stuck':(m?m.online+' of '+m.total+' online':(total===0?'No model slots':used+' of '+total+(total===1?' slot':' slots')+' in use'));
  const warn=stuck>0||(m?m.online<m.total:total===0);
  const slotWords=m?used+' of '+total+(total===1?' model slot':' model slots')+' in use. ':'';
  const noContact=m&&m.unknown>0?' '+m.unknown+(m.unknown===1?' has':' have')+' no usable contact time.':'';
  const runningWords=running===0?'No workers running.':(more?'More than ':'')+(running===1?'1 worker running.':running+' workers running.');      /* (running counts the listed rows; ``more`` says the list was cut) */
  hcPut('workers',warn?'warn':'',word,slotWords+runningWords+noContact+(stuck>0?' Look at Workers and capacity below.':''));hcLink();
}
function hcWorkersFailed(){if(!ST.workersShown)hcPut('workers','warn','Not available','This could not be read. It is retried automatically.');}
function renderHealth(data){
  ST.lastHealth=data;hcDraw(data);   /* FC-31.6d: the three Health cards have no menus, so they are drawn even while a Qualify menu is open */
  if(QM.open)return;                                   /* FC-31.4: the page is not redrawn under an open "Qualify…" menu or its confirmation; it is drawn again, with the newest reading, when that closes */
  const target=$('health-rows');
  const rows=Array.isArray(data&&data.rows)?data.rows:[];
  if(!rows.length){
    say('health','the controller reported no health rows','amber');QM.buttons={};HEALTH.rows=new Map();
    HEALTH.empty=HEALTH.empty||el('p','empty','The controller reported no health rows.');healthPut(target,[HEALTH.empty]);return;
  }
  ST.qualifications=((rows.find(row=>row.area==='qualification')||{}).facts||{}).qualifications||[];
  if(ST.fleetData)renderFleet(ST.fleetData);
  $('health-meta').textContent=(LEVEL_TEXT[data.level]||'Unknown')+': '+text(data.headline);
  say('health',(LEVEL_TEXT[data.level]||'Unknown')+': '+text(data.headline),data.level);
  const next=new Map(),nodes=[],buttons={};
  rows.forEach(row=>{
    const area=String(row.area||'');const sig=healthSig(row);let have=HEALTH.rows.get(area);
    if(!have||have.sig!==sig||next.has(area)){have=drawHealthRow(row,sig);}
    else have.times(row);
    if(!next.has(area))next.set(area,have);
    Object.assign(buttons,have.buttons);nodes.push(have.node);});
  HEALTH.rows=next;QM.buttons=buttons;
  healthPut(target,nodes);
}
/* one row: its node, the Qualify buttons it made (QM.buttons entries), and times(row) that writes the times that change on their own into their spans */
function drawHealthRow(row,sig){
  const box=cardBox('health/'+text(row.area),row.label,text(row.state_word)+' · '+(LEVEL_TEXT[row.level]||'Unknown'),{element:'article',className:'item health-row',level:row.level});
  if(box.ctl&&box.ctl.button)box.ctl.button.setAttribute('data-focus-key','health:'+String(row.area||'')+':toggle');
  const card=box.body;box.root.dataset.level=row.level||'unknown';box.root.dataset.area=row.area||'';
  if(!box.ctl)box.heading.id='health-'+text(row.area);                     /* a card's title already names its button; the plain block names itself by its heading */
  box.root.setAttribute('aria-labelledby',box.heading.id);
  const status=el('p','status');status.append(el('strong',row.level==='ok'?'':'warning',text(row.state_word)),document.createTextNode(' · '+(LEVEL_TEXT[row.level]||'Unknown')));
  const facts=row.facts||{};const times=[];      /* (each: [span, function of a row giving its text]) */
  const sentence=el('p','',row.area==='disk_memory'?undefined:sentenceWords(row.sentence,facts.sentence_time)),words=v=>v===null||v===undefined?'':String(v);
  if(row.area==='disk_memory'){const span=liveTime(sentence,'',words(row.sentence));times.push([span,fresh=>words(fresh.sentence)]);}
  card.append(status,sentence);
  {const hash=row.area==='controller'&&canUseAdmin()?taskHash(facts.maintenance_task):null;      /* ECO-D-232: the task a failing step is for, as a link to its details, for an administrator only */
    if(hash){const note=el('p','quiet','The task the failing step is for: '),link=el('a','work-link',facts.maintenance_task);link.setAttribute('href',hash);link.setAttribute('aria-label','open the details of task '+facts.maintenance_task);link.setAttribute('data-focus-key','health:maintenance-task');note.append(link);card.append(note);}}
  const timedList=(label,list,at)=>{if(!list.length)return;const block=el('div','sub');block.append(el('span','item-label',label));const ul=el('ul','plain');
    list.forEach((server,index)=>{const li=el('li');const span=liveTime(li,text(server.capability_id)+' ('+text(server.model_identity)+'): '+stateLabel(server.readiness)+', last checked ',clock(server.last_check,true));
      times.push([span,fresh=>{const found=((fresh.facts||{})[at]||[])[index];return found?clock(found.last_check,true):span.textContent;}]);
      if(typeof server.not_dispatchable_reason==='string'&&server.not_dispatchable_reason)li.append(el('span','quiet','. Not used for work: '+server.not_dispatchable_reason));   /* G13-3-FIX-b: the controller's recorded reason, as text */
      ul.append(li);});
    block.append(ul);card.append(block);};
  if(row.area==='model_servers'){
    timedList(facts.active_fleet?'Each model server in the active Fleet':'Each model server (no Fleet is active)',facts.servers||[],'servers');
    timedList('Not in the active Fleet (never counted in the health above)',facts.not_in_active_fleet||[],'not_in_active_fleet');}
  if(row.area==='qualification')bullets(card,'Qualified now',(facts.qualifications||[]).map(entry=>text(entry.capability_id)+': '+text(entry.kind)+' qualification for '+(entry.roles||[]).join(', ')+', valid until '+clock(entry.expires_at,true)+(entry.days_left===null||entry.days_left===undefined?'':' ('+entry.days_left+' days left)')));
  if(row.area==='qualification')rqCompact(card,'health:qualification:requalify');
  if(row.area==='qualification'&&facts.requalify_job_state==='READY_TO_ACTIVATE'){const line=el('p',''),link=el('a','','Open the Fleet and qualification card');link.setAttribute('href','#card-fleet');link.setAttribute('data-focus-key','health:qualification:open-fleet');
    link.addEventListener('click',event=>{if(event&&(event.ctrlKey||event.metaKey||event.shiftKey||event.button>0))return;if(event&&typeof event.preventDefault==='function')event.preventDefault();openCard('fleet');});line.append(link);card.append(line);}
  if(row.area==='sign_ins'&&(facts.addresses||[]).length){const block=el('div','sub');block.append(el('span','item-label','Addresses that keep failing'));const ul=el('ul','plain');
    facts.addresses.forEach((entry,index)=>{const li=el('li','',text(entry.address)+': '+text(entry.failures)+' failed attempts');
      if(entry.waiting_seconds){li.append(' · waiting ');const span=liveTime(li,'',String(entry.waiting_seconds),' s before its next try');
        times.push([span,fresh=>{const found=((fresh.facts||{}).addresses||[])[index];return found&&found.waiting_seconds?String(found.waiting_seconds):span.textContent;}]);}
      ul.append(li);});
    block.append(ul);card.append(block);}
  if(row.area==='access_tokens'&&facts.nearest_expiry)card.append(el('p','quiet','Nearest expiry of an active token: '+clock(facts.nearest_expiry,true)+'. The warning starts '+text(facts.warning_days)+' days ahead.'));
  if(row.action)card.append(el('p','',(row.level==='ok'?'':'What to do: ')+row.action));
  if(row.area==='access_tokens'&&facts.admin_reissue===true&&canUseAdmin()){const line=el('p','');const link=el('a','','Re-issue it on the Admin page (Devices and access tokens)');link.setAttribute('href','/admin#card-devices');line.append(link);card.append(line);}
  const ackOffered=row.area==='controller'&&Number.isInteger(facts.unacknowledged_failures)&&facts.unacknowledged_failures>0&&canAct('runtime.acknowledge_failure');
  if(ackOffered)ackControl(card,facts.unacknowledged_failures);
  if(row.command)card.append(el('p','quiet hint',(ackOffered?'Or, on the workstation: ':'For reference, the command on the workstation: ')+row.command));
  if(typeof facts.guide==='string'&&/^\/docs#[a-z0-9-]+\/[a-z0-9-]+$/.test(facts.guide)){const line=el('p','');const link=el('a','','Open the guide: Restore a backup');link.setAttribute('href',facts.guide);line.append(link);card.append(line);}
  const before=QM.buttons;QM.buttons={};
  if(/^job_/.test(String(row.area||'')))qualifyControl(card,row);
  const buttons=QM.buttons;QM.buttons=before;
  return {sig:sig,node:box.root,buttons:buttons,times:fresh=>times.forEach(([span,get])=>{const value=get(fresh);if(span.textContent!==value)span.textContent=value;})};
}

/* ---- Fleet and qualification: the shared fleet.js draws the Fleet card, the requalify notice, progress, results and its confirmation sheet (FC-43d2a); this page gives it its cards and says where its answers go ---- */
const Fleet=window.ForgeFleet;
Fleet.mount({say:say,cardBox:cardBox,panelCard:panelCard,qualifications:()=>ST.qualifications,jobs:()=>JB.data,openJobs:openJobs,refreshHealth:()=>{if(ST.lastHealth)renderHealth(ST.lastHealth);}});
/* RC-FLEET-JOB-LISTS: the Fleet card's link opens the "Jobs and their model lists" card and scrolls to it */
function openJobs(){const card=panelCard('jobs','jobs-panel');if(card&&!card.isOpen())card.set(true);const node=$('jobs-panel');if(node&&typeof node.scrollIntoView==='function')node.scrollIntoView({block:'start'});const toggle=$('card-jobs-toggle');if(toggle&&typeof toggle.focus==='function')toggle.focus();}
function shellDoor(){return window.ForgeShell||null;}
/* FC-31.6m: the same test the sidebar uses for the Admin link (shell.js): the controller says this reader may use Admin */
function canUseAdmin(){const door=window.ForgeShell;const session=door&&typeof door.session==='function'?door.session():null;return !!(session&&session.admin_page&&session.admin_page.available===true);}
function canAct(intent){const door=shellDoor();return !!(door&&door.act&&typeof door.allowed==='function'&&door.allowed(intent));}
const rqSay=Fleet.rqSay,rqEligibility=Fleet.rqEligibility,rqJob=Fleet.rqJob,rqButton=Fleet.rqButton,rqCompact=Fleet.rqCompact,setRequalify=Fleet.setRequalify;
function renderFleet(data){Fleet.renderFleet(data);}
function refreshNow(){if(window.ForgeShell)window.ForgeShell.refreshNow();}
function modalOn(box,close){const door=window.ForgeShell&&window.ForgeShell.modal;if(door)door.open(box,close);}
function modalOff(box){const door=window.ForgeShell&&window.ForgeShell.modal;if(door)door.close(box);}
function giveBack(trigger,noteId,again){
  if(trigger&&typeof trigger.focus==='function'&&trigger.isConnected!==false){trigger.focus();return;}
  const twin=typeof again==='function'?again():null;if(twin&&typeof twin.focus==='function'){twin.focus();return;}      /* (a redraw replaced the control: its replacement, if there is one) */
  [noteId,'main'].some(id=>{const node=$(id);if(!node||typeof node.focus!=='function')return false;node.focus();return typeof node.isConnected!=='boolean'||document.activeElement===node;});      /* (an empty message line cannot take focus; the page itself always can) */
}

/* ---- workers and capacity ---- */
function table(target,headers,rows,emptyMessage){
  clear(target);if(!rows.length){target.append(el('p','empty',emptyMessage));return;}
  const grid=el('table');const head=el('thead');const header=el('tr');headers.forEach(label=>{const cell=el('th','',label);cell.scope='col';header.append(cell);});head.append(header);
  const body=el('tbody');rows.forEach(values=>{const row=el('tr');values.forEach((value,index)=>{const node=value!==null&&typeof value==='object';const cell=el('td','',node?null:value);if(node)cell.append(value);cell.dataset.label=headers[index];row.append(cell);});body.append(row);});
  grid.append(head,body);target.append(grid);
}
/* F-072: what the controller last recorded for a running worker; nothing is guessed, and a long silence is said plainly. */
function activityWords(worker){
  if(anon(worker))return 'not shown';      /* the controller sends no activity for work the reader may not read, so it is not judged: running long is not silence */
  const quiet=worker.last_activity_seconds!==null&&worker.last_activity_seconds!==undefined?worker.last_activity_seconds:worker.elapsed_seconds;
  const limit=Number(worker.stale_after_seconds)||600;
  if(quiet!==null&&quiet!==undefined&&Number(quiet)>limit&&worker.state!=='SUSPENDED')return 'No activity for '+Math.max(1,Math.floor(Number(quiet)/60))+' minute'+(Math.floor(Number(quiet)/60)>1?'s':'')+' - it may be stuck'+(worker.activity_source==='agent'?' (the agent reported no progress)':'');
  if(worker.last_activity_seconds===null||worker.last_activity_seconds===undefined)return worker.activity_source==='agent'?'no progress reported yet':'none recorded yet';
  return (worker.activity_source==='agent'?'agent progress ':'worker check-in ')+span(worker.last_activity_seconds)+' ago';
}
/* P10-01: a task that may be stuck leads to its page, where Cancel is; no link for work the reader may not read, or when the controller sent none. */
function stuckTask(worker){
  const name=worker.display_name||'Unnamed request';
  const label=name+' (attempt '+text(worker.attempt_number)+')';
  if(!/may be stuck/.test(activityWords(worker)))return label;
  const path=threadLink(worker),box=el('span','');
  if(path){const link=el('a','work-link',name);link.setAttribute('href',path);link.setAttribute('aria-label','open '+name+' to cancel it');box.append(link,' (attempt '+text(worker.attempt_number)+')');}
  else box.append(label);
  box.append(el('br'),el('span','quiet','Next step: Open the task and choose Cancel there to stop it. If Cancel is refused because the run has ended, an administrator can choose Declare the run ended.'));
  return box;
}
function renderCapacity(data){
  const slots=data.slots||{};const summary=$('capacity');clear(summary);
  const used=Number(slots.in_use);const total=Number(slots.model_slots);
  const sentence=Number.isNaN(used)||Number.isNaN(total)?'Slot use is not known.':used+' of '+total+' model slot(s) in use.'+(slots.worker_limit!==null&&slots.worker_limit!==undefined?' The controller allows at most '+slots.worker_limit+' worker(s) at a time.':'');
  const row=el('div','item');row.append(el('span','item-label','Slots in use / limit'),el('strong','',sentence));summary.append(row);
  const stuck=(data.running||[]).filter(worker=>/may be stuck/.test(activityWords(worker))).length;
  const failed=(data.recent_attempts||[]).filter(attempt=>attempt.status!=='SUCCEEDED'&&attempt.status!=='CANCELED').length;
  const listed=(data.running||[]).length,more=data.running_has_more===true;      /* a cut list: its counts are lower bounds, not totals */
  const gathered=[Number.isNaN(used)||Number.isNaN(total)?'slot use not known':used+' of '+total+' model slot(s) in use',(more?'more than ':'')+plural(listed,'worker running','workers running')];
  ST.workersShown=true;hcWorkers(slots,listed,stuck,data.machines,more);
  if(stuck)gathered.push((more?'at least ':'')+stuck+' may be stuck');
  if(failed)gathered.push(failed+' of the last '+(data.recent_attempts||[]).length+' attempts did not succeed');
  say('capacity',gathered.join(' · '),stuck||failed?'amber':'');
  table($('running'),['Task','Role','Capability','Started','Running for','Last activity','State'],(data.running||[]).map(worker=>[anon(worker)?ANON:stuckTask(worker),worker.role||'not recorded',worker.capability_id||'not recorded',clock(worker.started_at),worker.elapsed_seconds===null||worker.elapsed_seconds===undefined?'unknown':span(worker.elapsed_seconds),activityWords(worker),WORKER_WORDS[worker.state]||words(worker.state)]),'No worker is running right now.');
  if(more)$('running').append(el('p','quiet','Only '+plural(listed,'running worker is','running workers are')+' listed here, and more are running. The count of workers that may be stuck covers only the listed ones.'));
  table($('recent'),['Task','Attempt','Outcome','Finished'],(data.recent_attempts||[]).map(attempt=>anon(attempt)?[ANON,'not shown','not shown',clock(attempt.completed_at)]:[attempt.display_name||'Unnamed request',text(attempt.attempt_number),ATTEMPT_WORDS[attempt.status]||('Ended with status '+words(attempt.status)),clock(attempt.completed_at)]),'No attempt has finished yet.');
}

/* ---- recent events ---- */
/* ECO-D-231: for an administrator the task id a sentence names is a link that opens the task detail panel.  Only the entry's own ``sentence_task`` is linked, at its first "(id)",
   which the controller writes ahead of anything a person typed; every part is a text node or the anchor's text. */
function sentenceParts(event){
  const sentence=text(event.sentence),id=event.sentence_task,hash=canUseAdmin()?taskHash(id):null,at=hash?sentence.indexOf('('+id+')'):-1;
  if(at<0)return [document.createTextNode(sentence)];
  const link=el('a','work-link',id);link.setAttribute('href',hash);link.setAttribute('aria-label','open the details of task '+id);link.setAttribute('data-focus-key','task-link:'+text(event.audit_id));
  return [document.createTextNode(sentence.slice(0,at+1)),link,document.createTextNode(sentence.slice(at+1+id.length))];
}
function renderTimeline(data){
  const target=$('events');clear(target);
  const select=$('events-kind');
  if(!ST.kindsLoaded&&Array.isArray(data.kinds)){data.kinds.forEach(entry=>{const option=el('option','',entry.label);option.value=entry.kind;select.append(option);});ST.kindsLoaded=true;}
  if(ST.kind&&select.value!==ST.kind)select.value=ST.kind;
  const events=Array.isArray(data.events)?data.events:[];
  if(!events.length){target.append(el('li','empty',ST.kind?'No events of this kind were found in the latest records.':'No important events were found in the latest records.'));}
  events.forEach(event=>{const entry=el('li');entry.dataset.kind=event.kind;entry.append(el('span','quiet',clock(event.occurred_at)+' · '+text(event.kind_label)+' · record #'+text(event.audit_id)),el('br'),...sentenceParts(event));const thread=typeof event.thread_link==='string'&&SAFE_LINK.test(event.thread_link)&&event.thread_link.startsWith('/work/pj-')?event.thread_link:null;if(thread){const link=el('a','work-link','Open in its thread');link.setAttribute('href',thread);entry.append(document.createTextNode(' '),link);}if(Array.isArray(event.technical)&&window.ForgeShell&&typeof window.ForgeShell.techDetails==='function')entry.append(window.ForgeShell.techDetails('status:event:'+text(event.audit_id),event.technical));target.append(entry);});
  if(data.has_more)target.append(el('li','quiet','More events exist than the 100 shown.'));
  $('events-meta').textContent=events.length+' shown, newest first';
  say('events',events.length?events.length+' shown, newest first'+(data.has_more?' (more exist)':''):'none found');
}

/* FC-31.6b (D-117): the cancellation log, a table of what was canceled or failed: when, which work item, the outcome (a word and a mark, never colour alone), who, and what happened.  The server names the rows (the log= filter);
   every value is set as text.  A first read that fails says "Not available"; a later one keeps the last rows (the page's notice says they are the last ones). */
const LOG_HEADERS=['When','Request','Outcome','By','What happened'];
const LOG_MARKS={canceled:'\u2715 Canceled',failed:'\u26A0 Failed'};
function logOutcome(event){const known=event&&Object.prototype.hasOwnProperty.call(LOG_MARKS,event.outcome);const pill=el('span',known&&event.outcome==='failed'?'pill err':'pill',known?LOG_MARKS[event.outcome]:'Not recorded');return pill;}
function logWorkName(event){const name=text(event.work_item);const thread=typeof event.thread_link==='string'&&SAFE_LINK.test(event.thread_link)&&event.thread_link.startsWith('/work/pj-')?event.thread_link:null;if(!thread)return name;const link=el('a','work-link',name);link.setAttribute('href',thread);return link;}
function logWorkItem(event){      /* ECO-D-231: for an administrator, the entry's own ``sentence_task`` follows the name as a link that opens the task detail panel */
  const name=logWorkName(event),id=event.sentence_task,hash=canUseAdmin()?taskHash(id):null;if(!hash)return name;
  const link=el('a','work-link',id);link.setAttribute('href',hash);link.setAttribute('aria-label','open the details of task '+id);link.setAttribute('data-focus-key','log-task-link:'+text(event.audit_id));
  if(text(event.work_item)===id)return link;      /* (a task with no name is shown by its id: that one link says it once) */
  const box=el('span','');box.append(name,el('br'),link);return box;
}
function renderLog(data){
  const target=$('status-log-table');const events=data&&Array.isArray(data.events)?data.events:[];ST.logShown=true;
  table(target,LOG_HEADERS,events.map(event=>[clock(event.occurred_at),logWorkItem(event),logOutcome(event),text(event.by),text(event.what)]),'Nothing canceled or failed in the latest records.');
  if(data&&data.has_more)target.append(el('p','quiet','Older entries are in Recent events.'));
}
function logUnavailable(){if(!ST.logShown)empty($('status-log-table'),'Not available');}
function paintLogButtons(){['all','canceled','failed'].forEach(value=>{const button=$('status-log-'+value);if(button)button.setAttribute('aria-pressed',ST.log===value?'true':'false');});}
/* FC-37.5c2: before the page's first cycle has started, the shell's own first cycle reads the log with the chosen value, so asking for another cycle would read everything twice */
function setLog(value){if(ST.log===value){paintLogButtons();return;}ST.log=value;paintLogButtons();if(window.ForgeShell&&ST.cycle>0)window.ForgeShell.refreshNow();}
function wireLog(){['all','canceled','failed'].forEach(value=>{const button=$('status-log-'+value);if(button)button.addEventListener('click',()=>{setAddress(value==='canceled'?'/status/canceled':'/status');setLog(value);});});paintLogButtons();}
wireLog();

/* FC-31.6a (D-116): the four count cards at the top.  Numbers come from the effective counts (stored ones for an older snapshot), as the Exact work counts card does; a key absent from a successful read is 0.
   Before the first read the number is "…"; if no read has worked it says "Not available" (never 0); a later failed read keeps the last numbers (the Detail unavailable notice says they are the last ones). */
const COUNT_CARDS=['CANCELED','QUEUED','REWORK','HUMAN_APPROVAL_REQUIRED'];
function setCardNumber(label,value){const node=$('count-card-'+label);if(node)node.textContent=value;}
function renderCountCards(counts,effective){const shown=effective&&typeof effective==='object'?effective:counts;COUNT_CARDS.forEach(label=>{const has=!!shown&&Object.prototype.hasOwnProperty.call(shown,label);const v=has?shown[label]:0;const n=typeof v==='number'?v:(typeof v==='string'&&v.trim()!==''?Number(v):NaN);setCardNumber(label,has&&!Number.isFinite(n)?'Not available':String(has?n:0));});
  const waiting=Number(shown&&shown.HUMAN_APPROVAL_REQUIRED);pointAtNewestDecision(waiting>0?waiting:0);}
function countCardsUnavailable(){COUNT_CARDS.forEach(label=>setCardNumber(label,'Not available'));}
function wireCountCards(){Object.keys(VIEW_PATHS).forEach(label=>{const link=$('count-link-'+label);if(link)link.addEventListener('click',event=>{if(event&&(event.ctrlKey||event.metaKey||event.shiftKey||event.button>0))return;if(event&&typeof event.preventDefault==='function')event.preventDefault();goToView(label);});});}
wireCountCards();
/* ---- the snapshot detail (collapsed): loaded only while the section is open ---- */
function renderSnapshot(data,meta){lastSuccessfulSnapshot=text(meta.collected_at);
  const counted=Object.values(data.work_counts||{}).reduce((sum,value)=>sum+(Number(value)||0),0);
  say('counts',plural(counted,'request','requests'));const stuck=(data.active_tasks||[]).filter(row=>!anon(row)&&row.cannot_start).length;say('active',((data.active_tasks||[]).length?activeCountWords(data.active_tasks):'0 tasks')+(data.active_tasks_has_more?' (more exist)':'')+(stuck?' · '+stuck+' cannot start':''),stuck?'amber':undefined);
  say('local',(data.local_integration_has_more?'at least ':'')+plural((data.local_integration||[]).length,'integration record','integration records')+' · '+(data.publications_has_more?'at least ':'')+plural((data.publications||[]).length,'publication record','publication records'));      /* a cut list is a lower bound, as the Workers card says */$('unavailable').hidden=true;renderCounts(data.work_counts||{},data.work_counts_effective);renderCountCards(data.work_counts||{},data.work_counts_effective);renderActive(data.active_tasks||[],data.active_tasks_has_more);renderIntegration(data.local_integration||[],data.local_integration_has_more);renderPublications(data.publications||[],data.publications_has_more);$('snapshot-meta').textContent=`Saved ${lastSuccessfulSnapshot} · audit record ${text(meta.audit_high_watermark)}`;}
/* F-102, changed by FC-31.6a (D-116): the snapshot is read on every refresh cycle, because the four count cards at the top need its numbers on page open; the work counts, active work items and local records are still collapsed cards, and opening one loads the snapshot at once. */
const DETAIL_CARDS=['counts','active','local'];
async function loadSnapshot(){
  let kind='failed',detail='';
  try{let response;try{response=await fetchSnapshot();}catch(error){kind='unreachable';throw error;}
    if(response.notController){detail=(await response.json()).message;throw new Error('refused in front');}      /* (R22-READ-REFUSALS) */
    if(response.status===401||response.status===403){kind='denied';detail=askForToken(response.status===401?'This controller needs an access token with the read scope.':'This access token is valid but does not have the read scope. Enter a token that does.');throw new Error('token');}
    if(!response.ok){kind=response.status>=500?'unreachable':'failed';if(kind==='unreachable')detail='The request for the snapshot was answered with an error (status '+response.status+').';throw new Error('snapshot unavailable');}
    const body=await response.json();if(!body||!body.data||!body.meta)throw new Error('invalid snapshot');renderSnapshot(body.data,body.meta);return true;}
  catch(error){unavailable(kind,detail);if(!lastSuccessfulSnapshot){countCardsUnavailable();empty($('counts'),'The work counts could not be loaded. Select Refresh to try again.');$('snapshot-meta').textContent='The snapshot could not be loaded.';}return false;}
}


/* ---- FC-31.4: "Qualify…" next to a job row that says an agent command-line connection must be qualified (again). One menu with a checkbox for each job the connection is listed in
   (the jobs that need it are ticked), one confirmation that says what will be asked, and ONE jobs.qualify intent with the chosen jobs; the controller runs them one after another.
   A local model keeps its Fleet fix and gets no button: the row carries no "qualify" fact for it. Nothing here decides anything; the controller judges the request again. ---- */
const QM={open:null,notes:{},buttons:{}};
function qmValid(q){return q&&typeof q==='object'&&q.connection_id&&Array.isArray(q.jobs)&&q.jobs.length?q:null;}
/* one menu for each agent command-line connection the row's fixes name: the first is facts.qualify, the others facts.qualify_more */
function qmFacts(row){const facts=row.facts||{};return [facts.qualify].concat(Array.isArray(facts.qualify_more)?facts.qualify_more:[]).map(qmValid).filter(Boolean);}
function qualifyControl(card,row){
  const menus=qmFacts(row);
  Object.keys(QM.notes).filter(key=>key===row.area||key.indexOf(row.area+'/')===0).forEach(key=>card.append(el('p','notice',QM.notes[key])));
  if(!menus.length||!canAct('jobs.qualify'))return;
  menus.forEach((q,index)=>{
    const key=index===0?row.area:row.area+'/'+q.connection_id;
    const holder=el('div','qualify-box');
    const trigger=el('button','secondary',menus.length>1?'Qualify… '+q.connection_id:'Qualify…');trigger.type='button';trigger.dataset.qualifyFor=key;trigger.setAttribute('data-focus-key','qualify:'+key);trigger.setAttribute('aria-haspopup','true');trigger.setAttribute('aria-expanded','false');
    trigger.addEventListener('click',()=>qmOpenMenu(holder,trigger,key,q));
    QM.buttons[key]=trigger;holder.append(trigger);card.append(holder);
  });
}
function qmClose(restore){
  const state=QM.open;if(!state)return;
  QM.open=null;modalOff(state.panel);if(state.panel&&typeof state.panel.remove==='function')state.panel.remove();
  state.trigger.setAttribute('aria-expanded','false');
  if(ST.lastHealth)renderHealth(ST.lastHealth);                          /* the redraw replaces the button, so focus goes to the new one */
  const back=QM.buttons[state.area];if(restore&&back&&typeof back.focus==='function')back.focus();
}
function qmOpenMenu(holder,trigger,key,q){
  if(QM.open)qmClose(false);
  const menu=el('div','sheet qualify-menu');menu.setAttribute('role','group');menu.setAttribute('aria-label','Jobs to qualify '+q.connection_id+' for');
  menu.append(el('p','quiet','Choose the jobs to qualify '+q.label+' ('+q.connection_id+') for. The jobs that need it now are checked.'));
  const boxes=[];
  q.jobs.forEach(job=>{
    const label=el('label','qualify-choice');const input=el('input');input.type='checkbox';input.value=job.job;input.checked=!!job.needs;
    label.append(input,el('span','',job.title+(job.needs?' (needs it now)':' (qualified)')));
    input.addEventListener('change',sync);boxes.push(input);menu.append(label);
  });
  const go=el('button','','Qualify selected');go.type='button';const cancel=el('button','secondary','Close');cancel.type='button';
  const buttons=el('div','buttons');buttons.append(go,cancel);menu.append(buttons);
  function chosen(){return boxes.filter(box=>box.checked).map(box=>box.value);}
  function sync(){go.disabled=chosen().length===0;}
  go.addEventListener('click',()=>{const jobs=chosen();if(jobs.length)qmOpenSheet(menu,holder,trigger,key,q,jobs);});
  cancel.addEventListener('click',()=>qmClose(true));
  menu.addEventListener('keydown',event=>{
    if(event.key==='Escape'){event.preventDefault();qmClose(true);return;}
    if(event.key==='ArrowDown'||event.key==='ArrowUp'||event.key==='Home'||event.key==='End'){
      const order=[...boxes,go,cancel].filter(node=>!node.disabled);const at=order.indexOf(event.target);if(!order.length)return;event.preventDefault();
      const next=event.key==='Home'?0:event.key==='End'?order.length-1:(at+(event.key==='ArrowDown'?1:-1)+order.length)%order.length;order[next].focus();}
  });
  QM.open={area:key,trigger:trigger,panel:menu};trigger.setAttribute('aria-expanded','true');
  holder.append(menu);sync();
  if(typeof menu.scrollIntoView==='function')menu.scrollIntoView({block:'nearest'});
  (boxes[0]||go).focus();
}
async function qmOpenSheet(menu,holder,trigger,key,q,jobs){
  const door=shellDoor();if(!door||!door.act)return;
  const sheet=el('section','sheet qualify-sheet');sheet.setAttribute('role','alertdialog');sheet.tabIndex=-1;
  const title=el('h3','','Qualify '+q.connection_id+' for '+plural(jobs.length,'job','jobs'));title.tabIndex=-1;
  const intro=el('p','quiet','This calls the cloud route: it asks a few synthetic questions for each job you chose, using the stored key for a hosted API or the signed-in account for an agent command-line tool, and it runs one job after another, never at the same time. No repository data is sent. It runs in the background and each result appears under "Jobs and their model lists".');
  const body=el('div','collection');const error=el('p','error','');error.setAttribute('role','alert');error.hidden=true;
  const confirm=el('button','','Qualify selected');confirm.type='button';confirm.disabled=true;const cancel=el('button','secondary','Cancel');cancel.type='button';
  const buttons=el('div','buttons');buttons.append(confirm,cancel);
  title.id='qm-title-'+String(key).replace(/[^a-z0-9_-]/gi,'');sheet.setAttribute('aria-labelledby',title.id);sheet.append(title,intro,body,error,buttons);
  menu.remove();holder.append(sheet);QM.open={area:key,trigger:trigger,panel:sheet};
  modalOn(sheet,restore=>qmClose(restore));      /* FC-37.6a: this confirmation is modal; the menu above it is not a sheet */
  const state={digest:null,key:null,busy:false,sent:{jobs:jobs}};
  const live=()=>QM.open!==null&&QM.open.panel===sheet;      /* (FC-37.6a: the sheet may have been closed, by a bar switch, while a request was on its way) */
  const fail=message=>{if(live()){error.textContent=message;error.hidden=false;}else if(typeof jbSay==='function')jbSay(message);};
  sheet.addEventListener('keydown',event=>{if(event.key==='Escape'){event.preventDefault();qmClose(true);}});
  cancel.addEventListener('click',()=>qmClose(true));
  title.focus();
  try{
    const response=await apiGet('/api/v1/admin/preview?type=jobs.qualify&target='+encodeURIComponent(q.connection_id)+'&params='+encodeURIComponent(JSON.stringify(state.sent)));
    const preview=await response.json().catch(()=>({}));
    if(QM.open===null||QM.open.panel!==sheet)return;
    if(!response.ok){fail(preview.message||('The controller could not prepare the request (status '+response.status+'). Nothing was done.'));return;}
    state.digest=preview.precondition_digest;state.key=door.act.randomKey();
    const shown=preview.preview||{};(shown.changes||[]).forEach(change=>body.append(el('p','',String(change))));(shown.warnings||[]).forEach(note=>body.append(el('p','quiet',String(note))));
    if(shown.blocked){body.append(el('p','warning',String(shown.blocked)));return;}
    confirm.textContent=shown.confirm_label||'Qualify selected';confirm.disabled=false;
  }catch(failure){fail('The controller did not answer, so nothing was done.');return;}
  confirm.addEventListener('click',async()=>{
    if(state.busy||!state.digest)return;state.busy=true;confirm.disabled=true;error.hidden=true;
    try{
      const result=await door.act.sendIntent(door.act.buildEnvelope('jobs.qualify',q.connection_id,state.sent,state.digest,state.key));
      const done=note=>{QM.notes[key]=note;if(live())qmClose(true);if(typeof jbSay==='function')jbSay(note);refreshNow();};
      if(result.body&&result.body.idempotent_replay===true){done(result.body.message);return;}      /* (R1) */
      if(result.status===200&&result.body.outcome==='SUCCEEDED'){done('Asking '+q.connection_id+' now, one job after another ('+jobs.length+' '+(jobs.length===1?'job':'jobs')+'). The results appear under "Jobs and their model lists" in a few minutes.');return;}
      if(result.status===412){done('This changed while you were looking. The page was refreshed; look at it again before you decide.');return;}
      if(result.status===401&&!(window.ForgeAnswer&&window.ForgeAnswer.notController(result))){if(live())qmClose(false);rqSay('This controller no longer accepts the saved access token. Enter a new one on the page.');return;}
      const failure=result.body&&result.body.error&&result.body.error.message;
      if(failure){fail('The controller refused: '+failure);refreshNow();return;}
      fail((result.body&&result.body.message)||('The request was not accepted (status '+result.status+'). Nothing was done.'));if(live())confirm.disabled=false;
    }catch(failure){fail(unknown(failure,'The controller did not answer, so it is not known whether this was done. Cancel and check "Jobs and their model lists" before trying again.'));}
    finally{state.busy=false;}
  });
}

/* ---- Stage 17b.1: the "Jobs and their model lists" card (operators). Each job's list, which entry is in use, when each qualification ends; changing a list is previewed, bound to the settings version
   shown and sent through the one write door. Model names and notes are shown as text. A person without the permission sees the Status items instead and no panel at all. ---- */
function jbSay(message){$('jobs-message').textContent=message;}
function jbEntryLine(entry){
  const mark=entry.in_use?'in use':entry.usable?'ready':'not used now';
  const ends=entry.expires_at&&entry.usable?' Its qualification ends '+clock(entry.expires_at,true)+'.':'';
  return (entry.position+1)+'. '+entry.label+' ('+entry.connection_id+'): '+mark+'. '+entry.words+'.'+ends;
}
/* FC-31.6k2: "Work is waiting for this job" leads to the work. Only titles and links the server sent for work this reader may open; a link outside the two safe paths is plain text. */
function jbWaitLink(item){
  const name=String(item.title||'a step');
  if(typeof item.link!=='string'||!SAFE_LINK.test(item.link)||!(item.link.startsWith('/review/')||item.link.startsWith('/work')))return document.createTextNode(name);
  const link=el('a','work-link',name);link.setAttribute('href',item.link);
  link.setAttribute('aria-label',item.link.startsWith('/review/')?'open the review of '+name:'open the work waiting for this job: '+name);
  return link;
}
function jbWaitingWork(card,job){
  const waiting=job.waiting_work||{};const items=Array.isArray(waiting.items)?waiting.items.filter(item=>item&&typeof item.task_id==='string'):[];
  const count=Number.isInteger(waiting.count)&&waiting.count>0?waiting.count:Math.max(1,items.length);
  if(count===1&&items.length===1){const line=el('p','warning','Work is waiting for this job: ');line.append(jbWaitLink(items[0]),document.createTextNode('.'));card.append(line);return;}
  if(count===1){card.append(el('p','warning','Work is waiting for this job.'));return;}
  card.append(el('p','warning',count+' pieces of work are waiting for this job.'));
  if(items.length){const list=el('ul','plain');items.forEach(item=>{const row=el('li');row.append(jbWaitLink(item));list.append(row);});card.append(list);}
  if(items.length<count)card.append(el('p','quiet','and '+(count-items.length)+' more.'));   /* more than the list shows, or work this reader may not open: the count says which neither */
}
function renderJobs(){
  const panel=$('jobs-panel');const target=$('jobs');clear(target);
  const data=JB.data;
  if(!data){panel.hidden=true;return;}
  panel.hidden=false;
  const waitingJobs=(data.jobs||[]).filter(job=>job.work_waiting).length;
  say('jobs',!data.readable?'the stored settings could not be read':plural((data.jobs||[]).length,'job','jobs')+(waitingJobs?' · work is waiting for '+waitingJobs:' · no work waiting'),!data.readable||waitingJobs?'amber':'','jobs-panel');
  if(!data.readable){target.append(el('p','warning','The stored settings could not be read, so no list can be changed until an administrator fixes them.'));}
  /* RC-FLEET-JOB-LISTS (issue 166): the other roles are not missing from this card; the Fleet serves them */
  const scope=el('p','quiet');scope.dataset.workerRoles='true';scope.append(document.createTextNode('This card holds only the four jobs the controller asks a model for directly. Implementation, test, documentation, refactor and verification are worker roles, done by the model servers of the Active Fleet. '));
  const toFleet=el('a','','Open the Active Fleet card');toFleet.setAttribute('href','#card-fleet');toFleet.addEventListener('click',event=>{if(event&&(event.ctrlKey||event.metaKey||event.shiftKey||event.button>0))return;if(event&&typeof event.preventDefault==='function')event.preventDefault();openCard('fleet');});
  scope.append(toFleet);target.append(scope);
  (data.jobs||[]).forEach(job=>{
    const box=cardBox('jobs/'+job.job,job.title+': '+job.does,job.work_waiting?'work is waiting for this job':plural((job.entries||[]).length,'model on its list','models on its list'),{element:'article',level:job.work_waiting?'amber':''});
    const card=box.body;box.root.dataset.job=job.job;
    card.append(el('p','',job.list_words+'.'));
    if(job.work_waiting)jbWaitingWork(card,job);
    const list=el('ul','plain');(job.entries||[]).forEach(entry=>list.append(el('li',entry.usable?'':'quiet',jbEntryLine(entry))));if(list.children.length)card.append(list);
    const running=(data.running||[]).filter(item=>item.job===job.job);
    running.forEach(item=>card.append(el('p','quiet',item.waiting?'Waiting its turn: '+item.connection_id+' will be asked the '+job.title.toLowerCase()+' cases after the job before it finishes.':'Asking '+item.connection_id+' the '+job.title.toLowerCase()+' cases now. This can take a few minutes.')));
    (data.last||[]).filter(item=>item.job===job.job).forEach(item=>card.append(el('p','quiet',item.connection_id+': '+item.words)));
    const row=el('div','buttons');
    if(data.readable&&canAct('jobs.assign'))row.append(rqButton('Change the list','secondary',control=>openJobList(control,job)));
    (job.entries||[]).filter(entry=>entry.kind!=='local-model'&&entry.kind!=='unknown'&&entry.state!=='KEY_REFUSED'&&entry.state!=='KEY_NOT_USABLE'&&entry.state!=='KEY_UNREADABLE'&&(!entry.usable||entry.expiring)&&canAct('jobs.qualify')).forEach(entry=>
      row.append(rqButton('Qualify '+entry.connection_id,'secondary',control=>openJobQualify(control,job,entry))));
    if(row.children.length)card.append(row);
    target.append(box.root);
  });
}
function setJobs(body){
  JB.data=body&&typeof body==='object'&&body.jobs&&typeof body.jobs==='object'?body.jobs:null;
  const sig=JSON.stringify([JB.data,canAct('jobs.assign'),canAct('jobs.qualify')]);
  if(sig!==JB.sig){JB.sig=sig;if(!JB.sheet)renderJobs();}
  const firsts=JSON.stringify(JB.data?(JB.data.jobs||[]).map(job=>[job.job,(job.entries||[]).map(entry=>[entry.position,entry.label,entry.connection_id])]):null);
  if(firsts!==JB.firsts){JB.firsts=firsts;Fleet.rerender();}      /* RC-FLEET-JOB-LISTS: the Fleet card names what is first on each list */
}
function jbSheetError(message){const target=$('jobs-sheet-error');target.textContent=message;target.hidden=false;}
function closeJobSheet(restore){
  const previous=JB.sheet;JB.sheet=null;$('jobs-sheet').hidden=true;modalOff($('jobs-sheet'));
  if(!JB.sheet)renderJobs();      /* (the card is drawn again with the newest reading, which replaces the control that opened the sheet: focus then goes to the card's message line) */
  if(restore&&previous)giveBack(previous.trigger,(previous.spec&&previous.spec.sayTo)||'jobs-message',previous.spec&&previous.spec.again?previous.spec.again:()=>{const label=previous.trigger&&previous.trigger.textContent;return Array.from($('jobs').querySelectorAll('button')).find(button=>button.textContent===label)||null;});
}
function jbValues(){return (JB.sheet.selects||[]).map(select=>select.value).filter(value=>value!=='');}
function openJobSheet(spec){
  closeJobSheet(false);
  JB.sheet={spec:spec,digest:null,key:null,busy:false,selects:[],trigger:spec.trigger,reviewed:false};
  $('jobs-sheet-title').textContent=spec.title;$('jobs-sheet-intro').textContent=spec.intro||'';
  clear($('jobs-sheet-fields'));clear($('jobs-sheet-body'));$('jobs-sheet-error').hidden=true;$('jobs-sheet-error').textContent='';
  $('jobs-confirm').textContent=spec.confirmLabel||'Confirm';$('jobs-confirm').disabled=true;$('jobs-review').hidden=!(spec.fields||spec.reason);
  (spec.fields||[]).forEach((field,index)=>{
    const wrap=el('div','stack');const id='jobs-field-'+index;const label=el('label','',field.label);label.htmlFor=id;wrap.append(label);
    const select=el('select');select.id=id;
    const none=el('option','','(none)');none.value='';select.append(none);
    field.options.forEach(option=>{const entry=el('option','',option.label);entry.value=option.value;select.append(entry);});
    select.value=field.value||'';
    select.addEventListener('change',()=>{if(JB.sheet){JB.sheet.reviewed=false;$('jobs-confirm').disabled=true;}});
    wrap.append(select);$('jobs-sheet-fields').append(wrap);JB.sheet.selects.push(select);
  });
  if(spec.reason){const wrap=el('div','stack');const label=el('label','','Why (1 to 500 characters, kept in the record)');label.htmlFor='jobs-reason';const box=el('textarea');box.id='jobs-reason';box.rows=3;box.maxLength=500;box.value=spec.reason;
    box.addEventListener('input',()=>{if(JB.sheet)$('jobs-sheet-error').hidden=true;});wrap.append(label,box);$('jobs-sheet-fields').append(wrap);JB.sheet.reasonBox=box;}
  $('jobs-sheet').hidden=false;modalOn($('jobs-sheet'),restore=>closeJobSheet(restore));$('jobs-sheet-title').focus();
  if(!spec.fields)jbReview();
}
/* POSTM2-P10-05: the Controller card's "Acknowledge the failed worker runs": the existing runtime.acknowledge_failure intent for all of them, with a person's reason, through the same sheet as the "Jobs and their model lists" card */
const ACK_REASON='Failure reviewed; the preserved result was handled';
function ackControl(card,count){
  const holder=el('div','buttons');const trigger=el('button','secondary','Acknowledge the failed worker runs');trigger.type='button';trigger.setAttribute('data-focus-key','health:controller:acknowledge');
  trigger.addEventListener('click',()=>openJobSheet({trigger:trigger,title:'Acknowledge the failed worker runs',
    intro:'This marks every failed worker run as seen so it stops counting against the controller. Nothing is deleted: the runs and their preserved results stay as they are.',
    confirmLabel:'Acknowledge',intent:'runtime.acknowledge_failure',target:'all',precondition:true,reason:ACK_REASON,sayTo:'health-message',
    changes:facts=>['Failed worker runs not yet acknowledged: '+(facts&&Number.isInteger(facts.unacknowledged)?facts.unacknowledged:count)+' → 0','The runs and their preserved results are not changed or deleted.'],
    again:()=>document.querySelector('[data-focus-key="health:controller:acknowledge"]'),
    done:()=>'Acknowledged. Nothing was deleted: the failed worker runs and their preserved results were kept, and they no longer count against the controller.'}));
  holder.append(trigger);card.append(holder);
}
function jbReason(){const box=JB.sheet&&JB.sheet.reasonBox;const value=box?String(box.value).trim():'';if(!value||value.length>500)throw new Error('Write a reason of 1 to 500 characters. Nothing was done.');return value;}
function jbSayTo(spec,message){if(spec&&spec.sayTo){const node=$(spec.sayTo);if(node){node.textContent=message;return;}}jbSay(message);}
function openJobList(trigger,job){
  const data=JB.data;const max=data.max_entries||5;
  const options=(data.connections||[]).map(connection=>({value:connection.id,label:connection.label+' ('+connection.id+')'}));
  const current=(job.entries||[]).map(entry=>entry.connection_id);
  if(!options.length){jbSay('There are no model connections yet. An administrator adds them on the Admin page, or at the workstation (forgecommand models add).');return;}
  const fields=[];for(let index=0;index<max;index+=1)fields.push({label:'Entry '+(index+1)+(index===0?' (tried first)':''),options:options,value:current[index]||''});
  openJobSheet({trigger:trigger,title:'Set the '+job.title.toLowerCase()+' list',intro:'Choose the models in the order they should be tried. A model that is not qualified for this job is refused. '+(job.job==='approval_recommender'?'If none of them can be used, no advice is shown and the person deciding on the work does so without it.':'If none of them can be used, a person is asked.'),
    fields:fields,confirmLabel:'Change the list',job:job.job,intent:'jobs.assign',target:job.job,
    params:()=>({entries:jbValues(),based_on:data.settings_version}),done:()=>'The '+job.title.toLowerCase()+' list is changed.'});
}
function openJobQualify(trigger,job,entry){
  const data=JB.data;
  openJobSheet({trigger:trigger,title:'Qualify '+entry.connection_id+' for the '+job.title.toLowerCase()+' job',intro:(entry.kind==='hosted-api'?'This asks the hosted API a few synthetic questions using its stored key.':'This asks the tool a few synthetic questions using the account it is signed in with.')+' No repository data is sent. It runs in the background and the result appears here.',
    confirmLabel:'Qualify it now',intent:'jobs.qualify',target:entry.connection_id,params:()=>({job:job.job}),done:()=>'Asking '+entry.connection_id+' now. The result appears here in a few minutes.'});
}
async function jbReview(){
  const state=JB.sheet;if(!state||state.busy)return;const spec=state.spec;const door=shellDoor();if(!door||!door.act)return;
  state.busy=true;$('jobs-sheet-error').hidden=true;
  try{
    const params=spec.reason?{reason:jbReason()}:spec.params();
    if(spec.precondition){      /* an intent that is not an admin change: the digest of the state as it is now, through the shell's own read */
      const reading=await door.act.readPrecondition(spec.intent,spec.target);
      if(!JB.sheet||JB.sheet!==state)return;
      state.digest=reading.precondition_digest;state.sent=params;state.key=door.act.randomKey();
      const area=$('jobs-sheet-body');clear(area);spec.changes(reading.facts||{}).forEach(change=>area.append(el('p','',String(change))));
      $('jobs-confirm').disabled=false;state.reviewed=true;return;
    }
    const response=await apiGet('/api/v1/admin/preview?type='+encodeURIComponent(spec.intent)+'&target='+encodeURIComponent(spec.target)+'&params='+encodeURIComponent(JSON.stringify(params)));
    const body=await response.json().catch(()=>({}));
    if(!JB.sheet||JB.sheet!==state)return;
    if(!response.ok){jbSheetError(body.message||('The controller could not prepare the change (status '+response.status+'). Nothing was done.'));$('jobs-confirm').disabled=true;return;}
    state.digest=body.precondition_digest;state.sent=params;state.key=door.act.randomKey();
    const preview=body.preview||{};const area=$('jobs-sheet-body');clear(area);
    (preview.changes||[]).forEach(change=>area.append(el('p','',String(change))));
    (preview.warnings||[]).forEach(note=>area.append(el('p','quiet',String(note))));
    if(preview.blocked){area.append(el('p','warning',String(preview.blocked)));$('jobs-confirm').disabled=true;}
    else{$('jobs-confirm').textContent=preview.confirm_label||spec.confirmLabel||'Confirm';$('jobs-confirm').disabled=false;state.reviewed=true;}
  }catch(error){jbSheetError(error&&(spec.precondition||error.notController)&&error.message?error.message:'The controller did not answer, so nothing was done.');}
  finally{state.busy=false;}
}
async function jbConfirm(){
  const state=JB.sheet;if(!state||state.busy||!state.reviewed)return;const spec=state.spec;const door=shellDoor();
  state.busy=true;$('jobs-confirm').disabled=true;$('jobs-sheet-error').hidden=true;
  const live=()=>JB.sheet===state;      /* (FC-37.6a: as for the requalify sheet) */
  const say=message=>jbSayTo(spec,message);
  const fail=message=>{if(live())jbSheetError(message);else say(message);};
  try{
    if(spec.reason)state.sent={reason:jbReason()};      /* (the reason as it is now; the digest does not depend on it) */
    const result=await door.act.sendIntent(door.act.buildEnvelope(spec.intent,spec.target,state.sent||spec.params(),state.digest,state.key));
    if(result.body.idempotent_replay===true){if(live())closeJobSheet(true);say(result.body.message);refreshNow();return;}      /* (R1) */
    if(result.status===200&&result.body.outcome==='SUCCEEDED'){if(live())closeJobSheet(true);say(spec.done(result.body.result||{}));refreshNow();return;}
    if(result.status===412){if(live())closeJobSheet(true);say('This changed while you were looking. The page was refreshed; look at it again before you decide.');refreshNow();return;}
    if(result.status===401&&!(window.ForgeAnswer&&window.ForgeAnswer.notController(result))){if(live())closeJobSheet(false);say('This controller no longer accepts the saved access token. Enter a new one on the page.');return;}
    const failure=result.body&&result.body.error&&result.body.error.message;
    if(failure){fail('The controller refused: '+failure);refreshNow();return;}
    fail((result.body&&result.body.message)||('The request was not accepted (status '+result.status+'). Nothing was done.'));
  }catch(error){
    if(spec.reason&&error&&/^Write a reason/.test(error.message||'')){if(live()){jbSheetError(error.message);$('jobs-confirm').disabled=false;}return;}
    fail(unknown(error,'The controller did not answer, so it is not known whether this was done. Show what would change again before trying again, or Cancel and check this page.'));
  }finally{state.busy=false;}
}
$('jobs-review').addEventListener('click',jbReview);
$('jobs-confirm').addEventListener('click',jbConfirm);
$('jobs-cancel').addEventListener('click',()=>closeJobSheet(true));
$('jobs-sheet').addEventListener('keydown',event=>{if(event.key==='Escape'){event.preventDefault();closeJobSheet(true);}});

/* ---- the refresh cycle, driven by the shell's clock ---- */
async function statusTick(){
  if(ST.busy)return true;ST.busy=true;
  try{
    ST.cycle+=1;let ok=true;
    if(TD.id!==null&&savedToken()!==TD.readWith)tdLoad();      /* (a replaced credential: what the panel shows was read with the earlier one) */
    const capacity=await read('/api/v1/capacity?limit=50','workers and capacity');
    if(capacity.ok)renderCapacity(capacity.body.data);else{ok=false;hcWorkersFailed();if(!capacity.auth){say('capacity','could not be updated','amber');empty($('capacity'),capacity.message);}}
    const log=await read('/api/v1/timeline?log='+encodeURIComponent(ST.log)+'&limit=25','the cancellation log');
    if(log.ok)renderLog(log.body.data);else{ok=false;if(!log.auth)logUnavailable();}
    const events=await read('/api/v1/timeline?limit=100'+(ST.kind?'&kind='+encodeURIComponent(ST.kind):''),'recent events');
    if(events.ok)renderTimeline(events.body.data);else{ok=false;if(!events.auth){say('events','could not be updated','amber');empty($('events'),events.message);}}
    /* FC-37.1 (R5): the read-only listener (no sign-in; the shell learned that from its 404 for the session) has no requalification route, so it is not asked for: the same "none" answer, without a 404 in the log */
    const requalify=window.ForgeShell&&typeof window.ForgeShell.signInFree==='function'&&window.ForgeShell.signInFree()===true?{ok:true,body:null,missing:true}:await read('/api/v1/fleet-requalify','the Fleet requalification',true);
    if(requalify.ok)setRequalify(requalify.body);else{ok=false;if(!requalify.auth)rqSay(requalify.message);}
    if(canAct('jobs.assign')||canAct('jobs.qualify')){
      const jobs=await read('/api/v1/job-lists','the job lists',true);
      if(jobs.ok)setJobs(jobs.body);else{ok=false;if(!jobs.auth)jbSay(jobs.message);}
    }else if(JB.data){setJobs(null);}
    if(ST.cycle===1||ST.cycle%FLEET_EVERY===0||!ST.fleetOk){
      const fleet=await read('/api/v1/fleet?limit=50','the Fleet');
      ST.fleetOk=fleet.ok;
      if(fleet.ok){ST.fleetData=fleet.body.data;renderFleet(ST.fleetData);}else{ok=false;if(!fleet.auth){say('fleet','could not be updated','amber');empty($('fleet'),Fleet.notShownWords(fleet.message));}}
    }
    if(!(await loadSnapshot()))ok=false;
    $('state').textContent=ok?'':'Some of the status could not be updated; the rest is shown. It is retried automatically.';
    return ok;
  }finally{ST.busy=false;}
}
$('events-kind').addEventListener('change',()=>{ST.kind=$('events-kind').value;setAddress('/status');if(window.ForgeShell)window.ForgeShell.refreshNow();});
if(window.ForgeCards&&typeof window.ForgeCards.watch==='function')window.ForgeCards.watch((key,open)=>{if(open&&DETAIL_CARDS.includes(key)&&ST.cycle>0)loadSnapshot();});   /* opening one of the three detail cards loads the snapshot at once; before the first cycle (an address that opens one), that cycle reads it (FC-37.5c2) */
$('token-form').addEventListener('submit',event=>{event.preventDefault();const input=$('token-input');const entered=input.value.trim();input.value='';if(!entered)return;try{window.sessionStorage.setItem('forgecommand.token',entered);}catch(error){}ST.cycle=0;if(window.ForgeShell)window.ForgeShell.refreshNow();});
/* ECO-D-231, ECO-D-232: an address ending #task=<id> opens the task detail panel, a modal sheet.  It shows only the ``detail`` key of GET /api/v1/tasks/{id}, which the controller sends to an
   administrator, and never the summary beside it.  The body is emptied before every read, on closing, on a sign-out and on leaving the page; ``seq`` drops an answer that arrives late.
   Everything is written as text, and the panel makes no link and changes nothing.  (Recent events and the cancellation log link to it; see ``sentenceParts`` and ``logWorkItem``.) */
const TASK_ID=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;      /* (the controller's own rule for a task id) */
function taskHash(id){return typeof id==='string'&&TASK_ID.test(id)?'#task='+encodeURIComponent(id):null;}
const TD={id:null,seq:0,trigger:null,readWith:null};
const TD_ADMIN='Task details are shown only to a signed-in administrator.';
const TD_UNUSABLE='The controller answered, but the task details could not be used.';
function taskFromAddress(){
  try{const match=/^#task=(.*)$/.exec(String((window.location&&window.location.hash)||''));if(!match)return null;const id=decodeURIComponent(match[1]);return TASK_ID.test(id)?id:null;}catch(error){return null;}
}
function tdShow(message){clear($('task-detail-body'));$('task-detail-message').textContent=message;}
function tdKnown(value){return value!==null&&value!==undefined&&value!=='';}
function tdPairs(pairs){return pairs.filter(pair=>tdKnown(pair[1])).map(pair=>pair[0]+': '+pair[1]);}
function tdWhen(value){return tdKnown(value)?clock(value):null;}
/* R24-TASK-POLISH: the controller records who did something as a principal (the local form is ``local:uid:<n>``, or ``local-uid-<n>`` in a ledger column); the panel says it in words and keeps the number, as it keeps the other ids */
function tdWho(actor){
  if(!tdKnown(actor))return null;const value=String(actor);let match;
  if((match=/^local[:-]uid[:-](\d+)$/.exec(value)))return 'a local account on this machine (user id '+match[1]+')';
  if(/^session[:-]/.test(value))return 'a person signed in with a password';
  if((match=/^machine[:-](.+)$/.exec(value)))return 'the machine '+match[1];
  return value;
}
const TD_INTENT_WORDS={'task.approve':'Approving the task','task.reject':'Rejecting the task','task.cancel':'Canceling the task','task.hold':'Holding the task','task.release_hold':'Releasing the hold','task.retry':'Retrying the task','task.retry_with_directions':'Retrying the task with directions','task.finalize_candidate':'Finishing the task'};
function tdRefusal(refused){      /* (``Approving the task failed.``; an action this page has no words for is named as ``The action task something new``) */
  const kind=tdKnown(refused.intent_type)?String(refused.intent_type):null;
  const what=kind===null?'An action':Object.prototype.hasOwnProperty.call(TD_INTENT_WORDS,kind)?TD_INTENT_WORDS[kind]:'The action '+kind.replaceAll('.',' ').replaceAll('_',' ');
  return what+(refused.outcome==='failed'?' failed.':refused.outcome==='refused'?' was refused.':tdKnown(refused.outcome)?' ended with the result '+words(refused.outcome)+'.':' did not go through.');
}
function tdStateWords(sentence){      /* (a state name inside a sentence reads as the page says that state elsewhere) */
  return tdKnown(sentence)?String(sentence).replace(/\b[A-Z][A-Z0-9_]{2,}\b/g,name=>Object.prototype.hasOwnProperty.call(labels,name)?labels[name].charAt(0).toLowerCase()+labels[name].slice(1):name):sentence;
}
function tdGroup(title,lines,none,marked){      /* (``marked``: the one line that is a controller sentence with commands in it) */
  const box=el('div','item');box.append(el('h3','',title));
  if(lines.length){const list=el('ul','plain');lines.forEach(entry=>list.append(entry===marked?markedWords('li','',entry):el('li','',entry)));box.append(list);}else if(none)box.append(el('p','quiet',none));
  $('task-detail-body').append(box);return box;
}
function tdBlock(box,label,value){if(tdKnown(value))box.append(el('p','item-label',label),el('pre','diff',value));}
function tdCut(box,flag,message){if(flag===true)box.append(el('p','quiet',message));}
function tdAttempt(attempt){
  if(!attempt)return tdGroup('Current attempt',[],'No attempt is recorded.');
  const lease=attempt.lease,run=attempt.run,job=attempt.machine_job;
  const lines=tdPairs([['Attempt',attempt.number],['Attempt id',attempt.attempt_id],['Status',ATTEMPT_WORDS[attempt.status]||words(attempt.status)],['Started',tdWhen(attempt.started_at)],['Ended',tdWhen(attempt.completed_at)],
    ['Base commit',attempt.base_sha],['Result commit',attempt.result_commit_sha]]);
  if(run)lines.push(...tdPairs([['Run',[run.runner_id,run.kind,words(run.state),tdKnown(run.exit_code)?'exit code '+run.exit_code:null,tdKnown(run.machine_id)?'machine '+run.machine_id:null].filter(tdKnown).join(', ')],
    ['Run started',tdWhen(run.started_at)],['Run last heard from',tdWhen(run.last_heartbeat)],['Run ended',tdWhen(run.completed_at)],['Run reason',run.reason]]));
  else lines.push('No run is recorded for this attempt.');
  if(lease)lines.push(...tdPairs([['Lease',[words(lease.state),tdKnown(lease.worker_id)?'worker '+lease.worker_id+(tdKnown(lease.worker_state)?' ('+words(lease.worker_state)+')':''):null,
    tdKnown(lease.machine_id)?'machine '+lease.machine_id:null].filter(tdKnown).join(', ')],['Lease ends',tdWhen(lease.expires_at)],['Worker last heard from',tdWhen(lease.last_heartbeat)]]));
  if(job)lines.push(...tdPairs([['Job on a machine',[words(job.state),tdKnown(job.machine_id)?'machine '+job.machine_id:null].filter(tdKnown).join(', ')],['Stop',tdKnown(job.stop_kind)?words(job.stop_kind):null],
    ['Proof of the stop',job.stop_proof],['Silent since',tdWhen(job.silent_at)],['Finished',tdWhen(job.finished_at)]]));
  return tdGroup('Current attempt',lines);
}
function tdHolds(holds){
  const lines=[];const hold=holds.task,pause=holds.work_project,waiting=holds.waiting;
  if(hold)lines.push(...tdPairs([['Task hold',words(hold.mode)],['Hold reason',hold.reason],['Held by',tdWho(hold.actor)],['Held since',tdWhen(hold.since)]]));
  if(pause)lines.push('The project is paused.',...tdPairs([['Pause reason',pause.reason],['Paused by',tdWho(pause.actor)],['Paused since',tdWhen(pause.since)]]));
  if(holds.repository_paused===true)lines.push('This repository is paused.');
  let why;
  if(waiting){const said=tdPairs([['Why it is waiting',sentenceWords(waiting.words)]]);why=said[0];lines.push(...said,...tdPairs([['Evidence',waiting.evidence]]));
    (waiting.blockers||[]).forEach(blocker=>lines.push('Waiting for: '+[blocker.title,blocker.task_id,blocker.state_words||stateLabel(blocker.state)].filter(tdKnown).join(', ')));}
  const box=tdGroup('Holds and waiting',lines,'No hold or wait is recorded.',why);
  tdCut(box,!!(waiting&&waiting.blockers_truncated),'More tasks are blocking this one than are listed.');
}
function tdProblem(problem){
  const stopped=problem.stopped,retry=problem.retry_decision,event=problem.event,refused=problem.refused_action;const lines=[];
  if(stopped)lines.push(...tdPairs([['Why it stopped',stopped.cause_label],['What happened',sentenceWords(stopped.what)],['Reason',sentenceWords(stopped.why)],['Failing check',stopped.failing_check]]));
  if(retry)lines.push(...tdPairs([['Retry decision',[words(retry.failure_class),words(retry.action),words(retry.status)].join(', ')],['Retry reason',retry.reason],['Decided',tdWhen(retry.created_at)]]));
  if(event)lines.push(...tdPairs([['Last failure record',words(event.event_type)],['Recorded',tdWhen(event.occurred_at)],['Recorded reason',event.reason]]));
  if(refused)lines.push(...tdPairs([['Last action that did not go through',tdRefusal(refused)],['Tried',tdWhen(refused.at)],['Why it did not',tdStateWords(refused.reason)]]));
  const box=tdGroup('Last problem',lines,'No problem is recorded.');
  if(stopped){tdBlock(box,'Check output',stopped.check_output);tdBlock(box,'What the worker said',stopped.worker_said);}
}
function tdRender(detail,collected){
  const task=detail.task,project=detail.project,step=detail.step,repository=detail.repository;
  clear($('task-detail-body'));
  tdGroup('Task',tdPairs([['Title',task.title],['Task id',task.task_id],['State',stateLabel(task.state)],['Risk',words(task.risk)],['Project',project?project.name+' ('+words(project.state)+')':'None recorded.'],
    ['Repository',repository.repository_id],['Step',step?step.name:'None recorded.'],['Plan',step?step.plan_id:null],['Request',detail.request_id],['Attempts used',task.attempts_used+' of '+task.attempts_allowed],
    ['Created',tdWhen(task.created_at)],['Last changed',tdWhen(task.updated_at)],['Read at',tdWhen(collected)]]));
  tdAttempt(detail.attempt);tdHolds(detail.holds);tdProblem(detail.problem);
  const steps=detail.next.help.map(entry=>sentenceWords(entry));
  if(!steps.length&&!tdKnown(detail.next.command)&&detail.holds.task&&tdKnown(detail.holds.task.next_step))steps.push(sentenceWords(detail.holds.task.next_step));      /* (a held task: the controller's own sentence for this kind of hold) */
  const next=tdGroup('What to do next',steps,tdKnown(detail.next.command)?'':'The controller names no next step.');
  tdBlock(next,'Command',detail.next.command);
  tdCut(tdGroup('Files it may write',detail.write_scope.items,'None recorded.'),detail.write_scope.truncated,'The list of files it may write is cut short.');
  const files=tdGroup('File locations',detail.files.items.map(file=>{const where=[tdKnown(file.machine_id)?'machine '+file.machine_id:null,tdKnown(file.attempt_number)?'attempt '+file.attempt_number:null].filter(tdKnown).join(', ');
    return file.label+': '+file.path+(where?' ('+where+')':'');}),'No file location is recorded.');
  tdCut(files,detail.files.truncated,'The list of file locations is cut short.');
  files.append(el('p','quiet','These are the locations in the controller\'s records. A file may have been removed since.'));
  $('task-detail-message').textContent='';
}
async function tdLoad(){
  const id=TD.id;const seq=++TD.seq;if(!id)return;
  tdShow('Loading the task details…');TD.readWith=savedToken();
  const stale=()=>seq!==TD.seq;
  let response;
  try{response=await apiGet('/api/v1/tasks/'+encodeURIComponent(id));}catch(error){if(!stale())tdShow('The controller did not answer, so the task details could not be read.');return;}
  if(stale())return;
  let body=null;try{body=await response.json();}catch(error){}
  if(stale())return;
  if(response.notController){tdShow(body&&body.message?body.message:TD_UNUSABLE);return;}
  if(response.status===401||response.status===403){tdShow(TD_ADMIN);return;}
  if(response.status===404){tdShow('The controller has no task with this id that you can read.');return;}
  if(!response.ok){tdShow('The task details could not be read (status '+response.status+').');return;}
  if(!body){tdShow(TD_UNUSABLE);return;}
  const detail=body.detail;
  if(!detail){tdShow(TD_ADMIN);return;}
  if(detail.unavailable){tdShow('The controller could not read the details of this task.');return;}
  try{if(detail.task.task_id!==id)throw new Error('another task');tdRender(detail,body.meta&&body.meta.collected_at);}catch(error){tdShow(TD_UNUSABLE);}
}
function tdHide(restore){
  const box=$('task-detail');if(TD.id===null)return;
  const link=taskHash(TD.id);const trigger=TD.trigger;TD.id=null;TD.trigger=null;TD.seq+=1;tdShow('');box.hidden=true;modalOff(box);
  const key=trigger&&typeof trigger.getAttribute==='function'?trigger.getAttribute('data-focus-key'):null;
  if(restore!==false)giveBack(trigger,null,()=>(/^(log-)?task-link:\d+$/.test(key||'')&&document.querySelector('[data-focus-key="'+key+'"]'))||document.querySelector('a[href="'+link+'"]'));      /* (the same entry's link if the list was drawn again, else any link to this task) */
}
function tdClose(restore){
  try{if(taskFromAddress()!==null&&window.history&&typeof window.history.replaceState==='function')window.history.replaceState(window.history.state||null,'',currentPath()+((window.location&&window.location.search)||''));}catch(error){}
  tdHide(restore);
}
function arriveAtTask(){
  const id=taskFromAddress();
  if(id===null){tdHide(true);return;}
  if(id===TD.id)return;      /* (hashchange and popstate both report one move) */
  const box=$('task-detail');const opening=TD.id===null;
  if(opening){const active=document.activeElement;TD.trigger=active&&active!==document.body?active:null;}
  TD.id=id;tdLoad();
  if(opening){box.hidden=false;modalOn(box,restore=>tdClose(restore));$('task-detail-heading').focus();}
}
$('task-detail-close').addEventListener('click',()=>tdClose(true));
$('task-detail').addEventListener('keydown',event=>{if(event.key==='Escape'){event.preventDefault();tdClose(true);}});
if(window.ForgeShell&&typeof window.ForgeShell.onVeil==='function')window.ForgeShell.onVeil(()=>{if(TD.id!==null&&window.ForgeShell.signedIn()===false){TD.seq+=1;tdShow(TD_ADMIN);}});
if(typeof window.addEventListener==='function'){
  window.addEventListener('hashchange',arriveAtTask);window.addEventListener('popstate',arriveAtTask);
  window.addEventListener('pagehide',()=>{if(TD.id!==null){TD.seq+=1;tdShow('');}});
  window.addEventListener('pageshow',event=>{if(event&&event.persisted&&TD.id!==null)tdLoad();});
}
arriveAtTask();
/* FC-37.6c1 (D-113): an address ending #card-<key> (the Agent Map links to #card-fleet) opens that card and scrolls to it, once for each arrival; the cards are in the page's markup, so nothing waits for a read */
function arriveAtCard(){try{const match=/^#card-([a-z0-9-]+)$/.exec(window.location&&typeof window.location.hash==='string'?window.location.hash:'');if(match)openCard(match[1]);}catch(error){}}
arriveAtCard();if(typeof window.addEventListener==='function'){window.addEventListener('hashchange',arriveAtCard);window.addEventListener('popstate',()=>{if(currentPath()!==lastApplied)applyAddress();});}
applyAddress();   /* FC-31.6a: the address names the view */
$('health-others-open').addEventListener('click',()=>openCard('health'));
$('tiles-note-open').addEventListener('click',()=>openCard('health'));
if(window.ForgeShell&&typeof window.ForgeShell.onHealthFailure==='function')window.ForgeShell.onHealthFailure(hcHealthFailed);
if(window.ForgeShell){window.ForgeShell.onHealth(renderHealth);window.ForgeShell.onTick(statusTick);}
else $('state').textContent='The safety bar script did not load, so this page cannot refresh. Reload the page.';
