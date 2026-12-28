'use strict';
/* FC-PX-9 W3 (D8): Environments, for signed-in administrators. This page decides nothing: the controller drafts, edits, confirms, queues and starts, and judges every request again. Confirming needs a fresh
   step-up (the account's own password and/or authenticator code, sent once to POST /api/v1/step-up; the single-use proof that answers goes in the confirm itself, bound to the preview digest). A password or code
   is only ever put in a request body, never in an address or in browser storage, and its field is cleared as soon as it is sent. The draft is held in this page's memory only: nothing is put in
   any browser storage, so a reload loses it (the page says so). No host path ever reaches this page and none is shown. Nothing is built from markup: text is always set as text. */
(function(){
const $=id=>document.getElementById(id);
const S={session:null,admin:null,account:null,repos:null,list:null,details:{},picks:{},typed:{},draft:null,saga:null,queued:null,selected:null,busy:false,lastRead:false,reading:false};
const START_REASON='Start the ready parts',QUEUE_REASON='Queue the confirmed environment';      /* S.typed holds a reason the person typed, by execution id (starting) or saga id (queuing), while the page is open */
const MAX_DETAILS=12,STATE_WORDS={
  QUEUED:['info','Queued','The part is not finished. This page has no more to say about it now.'],
  RUNNING:['info','Running','A worker has this part now.'],
  RUN_ENDED:['info','Run ended','The worker\'s run has ended, and the part is not finished yet.'],
  NOT_FINISHED:['warn','Not finished','The part is not finished.'],
  UNSATISFIED_PRECONDITION:['warn','Cannot start','The part cannot start yet.'],
  VERIFIED_NO_CHANGE:['ok','Checked, no change','The part ran and its checks found nothing to change.'],
  HUMAN_APPROVAL_REQUIRED:['warn','Needs your approval','The part finished and its change waits for your review.'],
  ACCEPTED:['ok','Accepted','The part was accepted.'],
  REPAIR_EXHAUSTED:['err','Repairs used up','The part could not be repaired in the attempts it was allowed.'],
  CANCELED:['err','Canceled','The part was canceled.'],
  UNKNOWN:['warn','Unknown','The controller does not know this part\'s state.'],
  STARTED:['info','Started','The environment is running.'],
  COMPLETED_NO_CHANGE:['ok','Completed, no change','The environment completed with nothing to change.'],
  FINISHED_SOME_CANCELED:['ok','Finished, some canceled','Every part has finished, and at least one was canceled.'],      /* ECO-D-292: derived by the controller from the part states */
  CONFIRMED:['act','Confirmed, not queued','Confirmed. Queue it to record its parts; nothing has started.']};
const DONE_STATES=new Set(['VERIFIED_NO_CHANGE','ACCEPTED','REPAIR_EXHAUSTED']);      /* a canceled part is counted on its own, not as finished */
const REVIEW_MISSING='No review ran for this part, so check the change yourself before you approve it.';
const WITHDRAW_REASON='Withdraw the start request';
const ENV_CANCELED='The whole environment was canceled. None of its parts will start.',PART_IN_CANCELED='The environment was canceled, so this part will not start.';
const NOTE_NO_SCOPE='This device does not have the work:submit permission. A small plan can still be edited and confirmed from it, but the controller refuses a request over 16 KiB from such a device, and a plan with several repositories or a long graph can be that large. If that happens nothing is changed and this page says so; use a device that has the permission and draft the plan again there. The command forgecommand environment confirm cannot take the draft in this page: it confirms only a preview made at the command line.';
const NOTE_TOO_LARGE='This device cannot send the draft back to the controller. Editing and confirming send the whole plan, which is larger than a normal request, and only a device with the work:submit permission may send that. Nothing was changed. Ask an administrator for a device that has it, and draft the plan again there. The command forgecommand environment confirm cannot take the draft in this page: it confirms only a preview made at the command line.';
const NO_FACTOR_PROVIDER='Your account signs in through an identity provider and has no password or authenticator here. It cannot be given one, so it cannot confirm on this page. Nothing was sent. Ask an administrator whose account has a password or authenticator to draft the plan on their own Environments page and confirm it there. They cannot open the draft in this page, so keep this page open while they copy your changes. The command forgecommand environment confirm cannot take the draft in this page either: it confirms only a preview made at the command line.';
const NO_FACTOR_OWN='Your account has no password or authenticator yet, so nothing was sent. Ask an administrator for a one-time setup code and choose a password with it on the sign-in page, using the link below. Then come back to this tab, select Refresh and confirm. The draft stays here. The command forgecommand environment confirm cannot take the draft in this page: it confirms only a preview made at the command line.';
const ACCOUNT_UNREAD='This page could not read your account, so it does not know whether to ask for a password or a code. Nothing was sent. Select Refresh, then confirm again. The draft stays here.';
function el(tag,className,value){const result=document.createElement(tag);if(className)result.className=className;if(value!==undefined&&value!==null)result.textContent=String(value);return result;}
function shell(){const door=window.ForgeShell;if(!door||!door.net||!door.act){const missing=new Error('The shared page script did not load, so nothing was sent. Reload the page.');missing.noShell=true;throw missing;}return door;}
async function reply(response){let body={};try{body=await response.json();}catch(error){body={};}return {status:response.status,body:body};}
async function get(path){return reply(await shell().get(path));}
async function postStepUp(payload){
  const door=shell();
  const response=await door.net.request('credential','/api/v1/step-up',{method:'POST',credentials:'omit',cache:'no-store',headers:door.headers({'Content-Type':'application/json'}),body:JSON.stringify(payload)});
  door.act.noteServerTime(response);
  return reply(response);
}
function messageOf(result,fallback){const body=result&&result.body||{};if(body.error&&typeof body.error==='object'&&body.error.message)return body.error.message;return body.message||fallback;}
function say(message){const target=$('env-message');if(target)target.textContent=message;}
function state(message){const target=$('state');if(target)target.textContent=message;}
function show(id,message){const node=$(id);node.textContent=message;node.hidden=false;}
/* a refused proof names only the factor the account has; both is the words for both */
function refusedProofWords(f,nothing){const once=' (an authenticator code works once, so wait for the next one). Make sure your authenticator shows the code for ForgeCommand and this device\'s clock is right';return f.password&&!f.code?'That password was not accepted. '+nothing+'. Check it and try again.':f.code&&!f.password?'That code was not accepted. '+nothing+'. Check it and try again'+once+'.':'That password or code was not accepted. '+nothing+'. Check them and try again'+once+'.';}
function hide(id){const node=$(id);node.textContent='';node.hidden=true;}
function button(label,kind,handler,aria){const result=el('button',kind||'',label);result.type='button';if(aria)result.setAttribute('aria-label',aria);result.addEventListener('click',()=>handler(result));return result;}
function words(value){return String(value===undefined||value===null?'':value);}
function when(value){const door=window.ForgeShell;const read=door&&typeof door.when==='function'?door.when(value,{exact:true}):null;return read===null||read===undefined?words(value):read;}
function short(value){return words(value).slice(0,12);}
/* an environment id is shown whole: a cut id is only its prefix and names nothing */
function ident(value){return words(value);}
function pill(tone,word){const door=window.ForgeShell;if(door&&typeof door.pill==='function')return door.pill(tone,word);const node=el('span','pill '+tone,word);return node;}
function sentence(value){const door=window.ForgeShell;return door&&typeof door.sentenceTime==='function'?door.sentenceTime(words(value)):words(value);}
/* a path never reaches this page; if one ever did, it is not drawn (O12) */
function clean(value){return words(value).replace(/(?:\/[A-Za-z0-9._@+~-]+){2,}/g,'a path');}
function hasScope(name){return !!(S.session&&Array.isArray(S.session.scopes)&&S.session.scopes.includes(name));}
function largeOk(){return S.session===null?true:hasScope('work:submit');}

/* ---- every write goes through the shell's envelope and send (its deadline, its clock, its kept key after an unknown outcome) ---- */
async function intent(name,target,params){
  const door=shell();
  let digest=null;
  try{      /* the precondition is read here, not through the shell's helper, so a refusal arrives in the controller's own words (for example "start an admin session first") */
    const pre=await get('/api/v1/intents/precondition?type='+encodeURIComponent(name)+'&target='+encodeURIComponent(target));
    if(pre.status!==200)return pre;
    digest=pre.body&&pre.body.precondition_digest?pre.body.precondition_digest:null;
  }catch(error){return {status:0,body:{},failure:error&&error.message?error.message:'The controller could not be reached, so nothing was sent.'};}
  const envelope=door.act.buildEnvelope(name,target,params,digest,door.act.randomKey());
  try{return await door.act.sendIntent(envelope);}
  catch(error){return {status:0,body:{},failure:door.act.unknownWords?door.act.unknownWords(error,'The controller did not answer, so it is not known whether this was done. Look at the list before you try again.'):'The controller did not answer. Look at the list before you try again.',unknown:true};}
}
/* the controller's own words for a refusal; a gate on large requests is explained, never left as a bare status */
function notController(result){return !!(window.ForgeAnswer&&window.ForgeAnswer.notController(result));}      /* R22: a refusal from a proxy in front (theme.js): no password or code is asked for again */
function refusal(result,fallback){
  if(result.failure)return result.failure;
  if(notController(result))return messageOf(result,fallback);      /* (R22: a proxy in front refused it, in the words of theme.js; none of the controller's cases below apply) */
  if(result.status===413)return NOTE_TOO_LARGE+' (The controller said: '+clean(messageOf(result,''))+')';
  if(result.status===401)return 'Your sign-in ended. Sign in again; nothing was changed.';
  if(result.status===403)checkSession();      /* the admin session may be what ran out */
  if(result.status===403)return clean(messageOf(result,'This device or account may not do that, so nothing was changed.'));
  if(result.status===412)return 'This changed while you were looking, so nothing was done. Refresh and try again.';
  const said=clean(messageOf(result,fallback));
  return /policy floor/.test(said)?said+' (The controller\'s own acceptance criteria and qualification requirements must stay in the plan: add to them, do not remove them.)':said;
}

/* ---- the list ---- */
function shownState(node){return node.state==='QUEUED'&&node.progress?node.progress:node.state;}      /* the ledger keeps a part QUEUED until its result is recorded; progress says where it stands */
function counts(nodes){const result={};nodes.forEach(node=>{const key=words(shownState(node));result[key]=(result[key]||0)+1;});return result;}
function progressWords(nodes){const have=counts(nodes),total=nodes.length;const done=nodes.filter(node=>DONE_STATES.has(node.state)).length;const parts=[done+' of '+total+' parts finished'];
  if(have.CANCELED)parts.push(have.CANCELED+' canceled');if(have.RUNNING)parts.push(have.RUNNING+' running');if(have.RUN_ENDED)parts.push(have.RUN_ENDED+' run ended but not finished');if(have.NOT_FINISHED)parts.push(have.NOT_FINISHED+' not finished for another reason');
  if(have.QUEUED)parts.push(have.QUEUED+' queued');if(have.UNSATISFIED_PRECONDITION)parts.push(have.UNSATISFIED_PRECONDITION+' cannot start');if(have.HUMAN_APPROVAL_REQUIRED)parts.push(have.HUMAN_APPROVAL_REQUIRED+' need your approval');return parts.join(', ')+'.';}
function toneOf(stateName){return (STATE_WORDS[stateName]||STATE_WORDS.UNKNOWN);}
function listRow(entry){
  const row=el('div','item');
  const head=el('div','pills');
  const executed=!!entry.execution_id;
  const detail=executed?S.details[entry.execution_id]:null;
  const known=executed?(detail&&detail.execution?detail.execution.state:(entry.state||null)):'CONFIRMED';      /* the list read carries each state too, so a row this page did not open still has its badge */
  const spec=toneOf(known||'UNKNOWN');
  head.append(pill(spec[0],executed&&known===null?'Not read yet':spec[1]));
  head.append(el('strong','env-id',ident(executed?entry.execution_id:entry.saga_id)));
  row.append(head);
  row.append(el('span','item-label',(executed?'Queued ':'Confirmed ')+when(entry.recorded_at)));      /* the read's time is the execution's for a queued one, the saga's otherwise */
  if(!executed)row.append(el('p','quiet','Confirmed but not queued, so nothing has started. Select Queue it on this row to record its parts, or use the command forgecommand environment execute.'));
  else if(detail&&Array.isArray(detail.nodes))row.append(el('p','',progressWords(detail.nodes)));
  else row.append(el('p','quiet','Open it to see its parts.'));
  if(executed){const buttons=el('div','buttons');buttons.append(button('Open','secondary',()=>openDetail(entry.execution_id),'Open environment '+entry.execution_id));row.append(buttons);}
  else{const buttons=el('div','buttons');buttons.append(button('Queue it','secondary',b=>queueExisting(entry.saga_id,b),'Queue confirmed environment '+entry.saga_id));row.append(buttons);}
  return row;
}
function renderList(){
  const box=$('env-list');box.replaceChildren();
  if(S.list===null){box.append(el('p','empty','The environments could not be read.'));return;}
  const unqueueable=S.unqueueable;      /* only the read's meta.confirmed_unqueueable, and only a whole number above zero */
  const unqueueableNote=()=>{if(typeof unqueueable==='number'&&Number.isInteger(unqueueable)&&unqueueable>0)box.append(el('p','quiet confirmed-unqueueable',unqueueable===1?'1 confirmed environment can never be queued, so it is not listed.':unqueueable+' confirmed environments can never be queued, so they are not listed.'));};
  const changed=S.catalogChanged;      /* only the read's meta.confirmed_catalog_changed, and only a whole number above zero */
  const changedCounted=typeof changed==='number'&&Number.isInteger(changed)&&changed>0;
  const changedNote=()=>{if(changedCounted)box.append(el('p','quiet confirmed-catalog-changed',changed===1?'1 confirmed environment cannot be queued because the checks the controller offers changed after it was confirmed, so it is not listed. Draft and confirm it again, or put the checks back as they were.':changed+' confirmed environments cannot be queued because the checks the controller offers changed after they were confirmed, so they are not listed. Draft and confirm them again, or put the checks back as they were.'));};
  if(!S.list.length){
    const counted=(typeof unqueueable==='number'&&Number.isInteger(unqueueable)&&unqueueable>0)||changedCounted;
    box.append(el('p','empty',counted?'No environment can be queued or opened yet.':'No environments yet. Draft one below.'));
    changedNote();
    unqueueableNote();
    if(counted)box.append(el('p','quiet','Draft one below.'));
    return;
  }
  S.list.forEach(entry=>box.append(listRow(entry)));
  const more=S.more;      /* only the read's meta.confirmed_more, and only a whole number above zero */
  if(typeof more==='number'&&Number.isInteger(more)&&more>0)box.append(el('p','quiet confirmed-more',more===1?'1 older confirmed environment is not shown. It can appear here when a listed one is queued.':more+' older confirmed environments are not shown. Some can appear here as listed ones are queued.'));
  changedNote();
  unqueueableNote();
}
async function fillDetails(){
  const wanted=S.list.filter(entry=>entry.execution_id).slice(0,MAX_DETAILS);
  await Promise.all(wanted.map(async entry=>{
    try{const result=await get('/api/v1/environments/'+encodeURIComponent(entry.execution_id)+'?limit=100');if(result.status===200&&result.body.data&&result.body.data.execution)S.details[entry.execution_id]=result.body.data;}catch(error){/* the row says it was not read */}
  }));
}

/* ---- detail: the parts in dependency order, why each waits, and Start ready parts ---- */
function inOrder(nodes){
  const byId={};nodes.forEach(node=>{byId[node.node_id]=node;});const out=[],done=new Set(),visiting=new Set();
  function visit(node){if(done.has(node.node_id)||visiting.has(node.node_id))return;visiting.add(node.node_id);(node.depends_on||[]).forEach(id=>{if(byId[id])visit(byId[id]);});visiting.delete(node.node_id);done.add(node.node_id);out.push(node);}
  nodes.slice().sort((a,b)=>words(a.node_id)<words(b.node_id)?-1:1).forEach(visit);
  return out;
}
/* ECO-D-238: the canceled parts a part waits on, directly or through other parts (the controller cancels such a part the next time it starts parts) */
function canceledCauses(nodes){
  const byId={};nodes.forEach(node=>{byId[node.node_id]=node;});const memo={};
  function reach(id,seen){
    if(memo[id])return memo[id];if(seen.has(id))return [];seen.add(id);const found=[];
    (byId[id]&&byId[id].depends_on||[]).forEach(dep=>{const other=byId[dep];if(!other)return;(other.state==='CANCELED'?[dep]:reach(dep,seen)).forEach(cause=>{if(!found.includes(cause))found.push(cause);});});
    memo[id]=found;return found;}
  const result={};nodes.forEach(node=>{if(node.state==='QUEUED'||node.state==='UNSATISFIED_PRECONDITION')result[node.node_id]=reach(node.node_id,new Set());});
  return result;
}
function canceledWords(cancel){return cancel.canceled_because_of?'Canceled because the part it waited on, '+words(cancel.canceled_because_of)+', was canceled.':'Canceled because a part it waited on was canceled.';}
function nodeRow(node,context){
  const spec=toneOf(shownState(node));
  const row=el('div','item node-row node-'+spec[0]);
  const head=el('div','pills');head.append(pill(spec[0],spec[1]),el('strong','',words(node.node_id)));row.append(head);
  if(node.depends_on&&node.depends_on.length)row.append(el('span','item-label','Waits for: '+node.depends_on.join(', ')));
  if(node.task_id){const link=el('a','','Open the task on the Agent Map');link.href='/agent-map#task='+encodeURIComponent(node.task_id);link.setAttribute('aria-label','Open the task of '+words(node.node_id)+' on the Agent Map');const line=el('span','item-label','Task: ');line.append(link);row.append(line);}
  const notYet=(node.state==='QUEUED'&&!['RUNNING','RUN_ENDED'].includes(node.progress))||node.state==='UNSATISFIED_PRECONDITION';
  const causes=context&&context.causes[node.node_id]||[];
  if(context&&context.canceled&&notYet)row.append(el('p','warning',PART_IN_CANCELED));
  else if(notYet&&causes.length)row.append(el('p','warning','It waits on a canceled part ('+causes.join(', ')+'), so the controller cancels it the next time it starts parts.'));
  else if(node.state==='QUEUED'&&node.why)row.append(el('p',node.waiting||node.progress==='NOT_FINISHED'?'warning':'',clean(node.why)));
  else if(node.state==='UNSATISFIED_PRECONDITION')row.append(el('p','warning','This part cannot start yet'+(node.blocker?' ('+clean(node.blocker)+')':'')+'. Fix what it names, then ask for the parts to start.'));
  else if(node.state==='CANCELED'&&node.cancel&&node.cancel.code==='DEPENDENCY_CANCELED')row.append(el('p','quiet',canceledWords(node.cancel)));      /* ECO-D-294 (b) */
  else row.append(el('p','quiet',spec[2]));
  if(node.review_missing)row.append(el('p','warning',REVIEW_MISSING));
  return row;
}
function renderDetail(){
  const panel=$('detail-panel'),body=$('detail-body');
  const data=S.selected?S.details[S.selected]:null;
  if(!data){panel.hidden=true;return;}
  panel.hidden=false;body.replaceChildren();
  const spec=toneOf(data.execution.state);
  const head=el('div','pills');head.append(pill(spec[0],spec[1]),el('strong','env-id',ident(S.selected)));body.append(head);
  body.append(el('span','item-label','Queued '+when(data.execution.recorded_at)));
  body.append(el('p','',progressWords(data.nodes)));
  const canceled=data.execution.state==='CANCELED',partsCanceled=data.nodes.filter(node=>node.state==='CANCELED').length;
  if(canceled)body.append(el('p','warning',ENV_CANCELED));      /* an old whole-environment cancel, or every part canceled one by one */
  else if(partsCanceled&&data.execution.state==='FINISHED_SOME_CANCELED')body.append(el('p','quiet',(partsCanceled===1?'One part was':partsCanceled+' parts were')+' canceled. The other parts have finished, so nothing more will start.'));
  else if(partsCanceled)body.append(el('p','warning',(partsCanceled===1?'One part was':partsCanceled+' parts were')+' canceled. The environment keeps running, and its other parts can still start.'));
  const request=data.advance_request;
  if(request&&request.words)body.append(el('p',request.state==='REQUESTED'?'warning':'quiet',sentence(request.words)));
  let needShown=false;
  const adminLine=box=>{if(needShown)return;needShown=true;
    const need=el('p'),needWords=el('span'),needLink=el('a');need.id='detail-admin';needWords.id='detail-admin-words';needLink.id='detail-admin-link';needLink.href='/admin';needLink.target='_blank';needLink.rel='opener';need.append(needWords,el('span','',' '),needLink);box.append(need);};
  if(request&&request.state==='REQUESTED'){      /* ECO-D-236: a request the controller has not taken yet can be taken back */
    const box=el('div','stack');adminLine(box);
    const label=el('label','','Reason (kept in the audit record, 1 to 500 characters)');label.setAttribute('for','withdraw-reason');box.append(label);
    const id=S.selected,key='withdraw:'+id,reason=el('textarea');reason.id='withdraw-reason';reason.rows=2;reason.maxLength=500;reason.value=S.typed[key]??WITHDRAW_REASON;reason.addEventListener('input',()=>{S.typed[key]=reason.value;});box.append(reason);
    box.append(el('p','quiet','Withdrawing removes the request if the controller has not taken it yet. Parts that are already running keep running.'));
    const error=el('p','error');error.id='withdraw-error';error.setAttribute('role','alert');error.hidden=true;box.append(error);
    const buttons=el('div','buttons');buttons.append(button('Withdraw the request','secondary',b=>withdraw(b),'Withdraw the start request for '+S.selected));box.append(buttons);body.append(box);
  }
  data.nodes_has_more&&body.append(el('p','warning','Only the first '+data.nodes.length+' parts are shown.'));
  const context={canceled:canceled,causes:canceledCauses(data.nodes)};
  inOrder(data.nodes).forEach(node=>body.append(nodeRow(node,context)));
  const ready=data.nodes.some(node=>node.state==='QUEUED'&&node.waiting===false);
  const open=data.execution.state==='STARTED'&&data.nodes.some(node=>node.state==='QUEUED');
  if(open){
    const box=el('div','stack');adminLine(box);
    const label=el('label','','Reason (kept in the audit record, 1 to 500 characters)');label.setAttribute('for','advance-reason');box.append(label);
    const id=S.selected,reason=el('textarea');reason.id='advance-reason';reason.rows=2;reason.maxLength=500;reason.value=S.typed[id]??START_REASON;reason.addEventListener('input',()=>{S.typed[id]=reason.value;});box.append(reason);
    box.append(el('p','quiet',ready?'Some parts are ready. Asking records a request; the controller starts them on its next pass and checks every safety switch again.':'No part is ready now. You can still ask; the controller starts whatever has become ready on its next pass.'));
    const error=el('p','error');error.id='advance-error';error.setAttribute('role','alert');error.hidden=true;box.append(error);
    const buttons=el('div','buttons');buttons.append(button('Start ready parts','',b=>advance(b),'Ask the controller to start the ready parts of '+S.selected));box.append(buttons);body.append(box);
  }
  if(needShown)renderAdmin();
}
async function openDetail(id){
  S.selected=id;
  const result=await get('/api/v1/environments/'+encodeURIComponent(id)+'?limit=100');
  if(result.status===200&&result.body.data&&result.body.data.execution)S.details[id]=result.body.data;
  else{say(refusal(result,'The controller could not show this environment.'));S.selected=null;}
  renderList();renderDetail();
  if(S.selected){const panel=$('detail-panel');panel.focus();if(panel.scrollIntoView)panel.scrollIntoView({block:'start'});}
}
async function advance(trigger){
  const id=S.selected;if(!id||S.busy)return;
  const reason=$('advance-reason').value.trim();hide('advance-error');
  if(!reason||reason.length>500){show('advance-error','Give a short reason, 1 to 500 characters. It is kept in the audit record.');return;}
  S.busy=true;trigger.disabled=true;
  try{
    const result=await intent('environment.advance',id,{execution_id:id,reason:reason});
    const body=result.body||{};
    if(body.idempotent_replay===true){say(body.message);await openDetail(id);return;}      /* an answer from the record of an earlier request: said as that, and the page read again */
    if(result.status===200&&body.outcome==='SUCCEEDED'){
      const out=body.result||{};say(out.words?clean(out.words):'Requested. The controller starts the ready parts on its next pass. Refresh to see what it started.');
      delete S.typed[id];await openDetail(id);
    }else show('advance-error',refusal(result,'The request was not accepted, so nothing was requested.'));
  }finally{S.busy=false;if(trigger.isConnected)trigger.disabled=false;}
}
/* ECO-D-236: the controller answers Withdrawn, Already taken or No request, each in its own words; the page shows them as said */
async function withdraw(trigger){
  const id=S.selected;if(!id||S.busy)return;
  const reason=$('withdraw-reason').value.trim();hide('withdraw-error');
  if(!reason||reason.length>500){show('withdraw-error','Give a short reason, 1 to 500 characters. It is kept in the audit record.');return;}
  S.busy=true;trigger.disabled=true;
  try{
    const result=await intent('environment.withdraw',id,{execution_id:id,reason:reason});
    const body=result.body||{};
    if(body.idempotent_replay===true){say(body.message);await openDetail(id);return;}
    if(result.status===200&&body.outcome==='SUCCEEDED'){
      const out=body.result||{};say(out.words?clean(out.words):'The controller answered. Refresh to see whether the request is still waiting.');
      delete S.typed['withdraw:'+id];await openDetail(id);
    }else show('withdraw-error',refusal(result,'The withdrawal was not accepted, so the request was left as it was.'));
  }finally{S.busy=false;if(trigger.isConnected)trigger.disabled=false;}
}

/* ---- new environment: pick -> draft -> review and edit -> confirm (step-up) -> queue ---- */
function renderRepos(){
  const box=$('repo-list');box.replaceChildren();
  if(S.repos===null){box.append(el('p','empty','The registered repositories could not be read.'));return;}
  if(!S.repos.length){box.append(el('p','empty','No repository is registered with the controller, so there is nothing to put in an environment.'));return;}
  S.repos.forEach((repo,index)=>{
    const id='repo-pick-'+index;const row=el('div','item pick');
    const input=el('input');input.type='checkbox';input.id=id;input.checked=!!S.picks[repo.repository_id];input.disabled=!repo.available;
    input.addEventListener('change',()=>{S.picks[repo.repository_id]=input.checked;});
    const label=el('label','',repo.repository_id+' (branch '+repo.default_branch+')');label.setAttribute('for',id);
    row.append(input,label);
    if(!repo.available)row.append(el('p','warning',clean(repo.reason||'This checkout cannot be used now.')));
    box.append(row);
  });
  if(S.reposNote)box.append(el('p','quiet',S.reposNote));
}
function specOf(preview){const payload=preview&&preview.payload||{};const spec=payload.environment_spec&&payload.environment_spec.payload||{};return {spec:spec,members:(payload.inspection&&payload.inspection.payload&&payload.inspection.payload.members)||[],editable:payload.editable||{}};}
function sameJson(a,b){return JSON.stringify(a)===JSON.stringify(b);}
function renderDraft(){
  const view=$('draft-view');
  if(!S.draft){view.hidden=true;return;}
  view.hidden=false;showFactorFields();
  const parts=specOf(S.draft.preview),spec=parts.spec;
  const box=$('draft-summary');box.replaceChildren();
  const facts=[['Plan digest',short(S.draft.digest)],['Repositories',String((spec.repositories||[]).length)],['Risk',words(spec.risk)],['Parts (nodes)',String((spec.nodes||[]).length)]];
  facts.forEach(([label,value])=>{const row=el('div','item');row.append(el('span','item-label',label),el('strong','',value));box.append(row);});
  (spec.repositories||[]).forEach(repo=>{const row=el('div','item');row.append(el('span','item-label',repo.repository_id+' as '+repo.member_id),el('p','','Scopes: '+(repo.scopes||[]).join(', ')),el('p','','Checks: '+(repo.checks||[]).join(', ')));box.append(row);});
  $('edit-risk').value=words(spec.risk);
  $('edit-criteria').value=(spec.acceptance_criteria||[]).join('\n');
  const members=$('edit-members');members.replaceChildren();
  parts.members.forEach(member=>{
    const current=(spec.repositories||[]).find(item=>item.member_id===member.member_id)||{scopes:[],checks:[]};
    const group=el('fieldset','stack');group.dataset.member=member.member_id;group.append(el('legend','',member.repository_id+' ('+member.member_id+')'));
    [['scopes','Scopes it may change',member.scopes||[],current.scopes],['checks','Checks it must pass (from the controller\'s check catalog)',member.checks||[],current.checks]].forEach(([kind,title,options,chosen])=>{
      const list=el('div','collection');list.dataset.kind=kind;list.append(el('span','item-label',title));
      options.forEach((option,index)=>{const id='edit-'+member.member_id+'-'+kind+'-'+index;const row=el('div','item pick');const input=el('input');input.type='checkbox';input.id=id;input.value=option;input.checked=(chosen||[]).includes(option);const label=el('label','',option);label.setAttribute('for',id);row.append(input,label);list.append(row);});
      group.append(list);});
    members.append(group);
  });
  const graph={nodes:spec.nodes||[],artifacts:spec.artifacts||[],service_nodes:spec.service_nodes||[],resource_nodes:spec.resource_nodes||[],qualification_requirements:spec.qualification_requirements||[],edges:{}};
  S.draft.graph=graph;$('edit-json').value=JSON.stringify(graph,null,2);
  S.draft.drawn=formText();
  renderScopeNote();
}
function renderScopeNote(){if(!largeOk())show('scope-note',NOTE_NO_SCOPE);else hide('scope-note');}
function formText(){return JSON.stringify([$('edit-risk').value,$('edit-criteria').value,Array.from(document.querySelectorAll('#edit-members input')).map(input=>input.checked),$('edit-json').value]);}
const GRAPH_TYPES={nodes:'list',artifacts:'list',service_nodes:'list',resource_nodes:'list',qualification_requirements:'list',edges:'map'};
/* the one validated JSON box: same fields the controller edits, each error names its field */
function parseGraph(){
  let value;try{value=JSON.parse($('edit-json').value);}catch(error){return {error:'The graph JSON is not valid JSON ('+error.message+'). Nothing was sent.'};}
  if(!value||typeof value!=='object'||Array.isArray(value))return {error:'The graph JSON must be one object with the fields below. Nothing was sent.'};
  const changes={};
  for(const key of Object.keys(value)){
    if(!(key in GRAPH_TYPES))return {error:'The graph field "'+key+'" cannot be edited here. Only '+Object.keys(GRAPH_TYPES).join(', ')+' can. Nothing was sent.'};
    const kind=GRAPH_TYPES[key],item=value[key];
    if(kind==='list'&&!Array.isArray(item))return {error:'"'+key+'" must be a list. Nothing was sent.'};
    if(kind==='map'&&(!item||typeof item!=='object'||Array.isArray(item)))return {error:'"'+key+'" must be an object from a node id to the list of node ids it waits for. Nothing was sent.'};
    if(key==='nodes'&&item.some(node=>!node||typeof node!=='object'||typeof node.node_id!=='string'))return {error:'Every entry of "nodes" must be an object with a node_id. Nothing was sent.'};
    if(key==='edges'&&Object.keys(item).some(name=>!Array.isArray(item[name])||item[name].some(entry=>typeof entry!=='string')))return {error:'Every entry of "edges" must list node ids as text. Nothing was sent.'};
    if(key==='edges'){if(Object.keys(item).length)changes.edges=item;}
    else if(!sameJson(item,S.draft.graph[key]))changes[key]=item;
  }
  return {changes:changes};
}
function collectChanges(){
  const parts=specOf(S.draft.preview),spec=parts.spec,changes={};
  const risk=$('edit-risk').value;if(risk!==spec.risk)changes.risk=risk;
  const criteria=$('edit-criteria').value.split('\n').map(line=>line.trim()).filter(Boolean);
  if(!criteria.length)return {error:'Give at least one acceptance criterion. Nothing was sent.'};
  if(!sameJson(criteria,spec.acceptance_criteria||[]))changes.acceptance_criteria=criteria;
  const scopes={},checks={};
  document.querySelectorAll('#edit-members fieldset').forEach(group=>{
    const member=group.dataset.member,current=(spec.repositories||[]).find(item=>item.member_id===member)||{scopes:[],checks:[]};
    ['scopes','checks'].forEach(kind=>{
      const chosen=Array.from(group.querySelectorAll('[data-kind="'+kind+'"] input:checked')).map(input=>input.value);
      if(!chosen.length)throw new Error('Choose at least one of the '+kind+' for '+member+'. Nothing was sent.');
      if(!sameJson(chosen.slice().sort(),(current[kind]||[]).slice().sort()))(kind==='scopes'?scopes:checks)[member]=chosen;
    });
  });
  if(Object.keys(scopes).length)changes.scopes=scopes;if(Object.keys(checks).length)changes.checks=checks;
  const graph=parseGraph();if(graph.error)return graph;
  Object.assign(changes,graph.changes);
  return {changes:changes};
}
/* does the form hold something that is not in the draft? A form left as it was drawn never does; input that cannot be read does */
function unapplied(){
  if(!S.draft||formText()===S.draft.drawn)return false;
  try{const collected=collectChanges();return !!(collected.error||Object.keys(collected.changes).length);}catch(error){return true;}
}
/* typing is paused while a request runs, with the reason in view, so nothing typed meanwhile is lost when the answer redraws the form; every finish path resumes it */
const PAUSE_IDS=['draft-prompt','edit-risk','edit-criteria','edit-json','confirm-reason','stepup-password','stepup-code','queue-reason'];
function pauseFields(){return PAUSE_IDS.map($).concat(Array.from(document.querySelectorAll('#edit-members input')));}
function pause(doing){pauseFields().forEach(node=>{node.disabled=true;});show('busy-note',doing+'. Typing is paused until it finishes.');}
function resume(){pauseFields().forEach(node=>{node.disabled=false;});hide('busy-note');}
/* an edit is unconfirmed once it is applied (S.draft.edited) or while it is only typed in the form */
function holdsEdits(){return !!S.draft&&(!!S.draft.edited||unapplied());}
window.addEventListener('beforeunload',event=>{if(!holdsEdits())return;event.preventDefault();event.returnValue='';});      /* the browser asks, in its own words, only while there are edits to lose */
function askReplace(){show('draft-replace-words','Drafting again replaces the draft below and drops the edits you made to it, applied or not. Nothing was sent. Select "Keep the draft" to go on editing and confirm it, or "Replace the draft" to draft again.');$('draft-replace').hidden=false;$('draft-go').hidden=true;}      /* D3: while the box is open it is the one next step; every way of closing it goes through hideReplace */
function hideReplace(){hide('draft-replace-words');$('draft-replace').hidden=true;$('draft-go').hidden=false;}
async function draftSubmit(event){
  event.preventDefault();hide('draft-error');hideReplace();if(S.busy)return;
  if(holdsEdits()){askReplace();return;}
  return runDraft();
}
async function runDraft(){
  hide('draft-error');if(S.busy)return;
  const ids=Object.keys(S.picks).filter(id=>S.picks[id]);
  if(!ids.length){show('draft-error','Choose at least one repository. Nothing was sent.');return;}
  const params={repository_ids:ids};const prompt=$('draft-prompt').value.trim();if(prompt)params.prompt=prompt;
  S.busy=true;$('draft-go').disabled=true;pause('Drafting');
  try{
    const result=await intent('environment.draft','new',params);
    if(result.body&&result.body.idempotent_replay===true){say(result.body.message+' A draft is shown only once: draft again to see it.');return;}      /* the record holds no preview to show */
    const once=result.body&&result.body.once;
    if(result.status===200&&result.body.outcome==='SUCCEEDED'&&once&&once.preview){
      S.draft={preview:once.preview,digest:once.preview_digest||result.body.result.preview_digest};S.saga=null;$('queue-box').hidden=true;
      say('Drafted. Nothing was changed. Review it below, edit it if you need to, then confirm.');renderDraft();$('draft-view').scrollIntoView&&$('draft-view').scrollIntoView({block:'start'});
    }else show('draft-error',refusal(result,'The controller could not draft this environment, so nothing was changed.'));
  }finally{S.busy=false;$('draft-go').disabled=false;resume();}
}
async function editSubmit(event){
  event.preventDefault();hide('edit-error');if(S.busy||!S.draft)return;
  let collected;try{collected=collectChanges();}catch(error){show('edit-error',error.message);return;}
  if(collected.error){show('edit-error',collected.error);return;}
  if(!Object.keys(collected.changes).length){show('edit-error','Nothing is different from the draft, so there is nothing to apply.');return;}
  S.busy=true;$('edit-go').disabled=true;pause('Applying the changes');
  try{
    const result=await intent('environment.edit',S.draft.preview.object_id,{preview:S.draft.preview,changes:collected.changes});
    if(result.body&&result.body.idempotent_replay===true){show('edit-error',result.body.message+' The draft below is the one from before those edits: select "Apply the changes" again to get the edited plan.');return;}      /* the record holds no edited preview to show */
    const once=result.body&&result.body.once;
    if(result.status===200&&result.body.outcome==='SUCCEEDED'&&once&&once.preview){
      S.draft={preview:once.preview,digest:once.preview_digest||result.body.result.preview_digest,edited:true};say('Edited. The plan has a new digest ('+short(S.draft.digest)+'); confirm applies to this version. Nothing else was changed.');renderDraft();
    }else show('edit-error',refusal(result,'The controller could not apply those edits, so the draft is unchanged.'));
  }finally{S.busy=false;$('edit-go').disabled=false;resume();}
}
function clearSecrets(){$('stepup-password').value='';$('stepup-code').value='';}
function factors(){return {password:!!(S.account&&S.account.password&&S.account.password.set),code:!!(S.account&&S.account.authenticator==='active')};}
/* Each step-up field is shown only when the account has that factor; an unread account shows both, and confirming says the account could not be read. Runs when the account loads and when the draft is drawn. */
function showFactorFields(){
  const have=S.account?factors():{password:true,code:true};
  $('stepup-password').hidden=!have.password;$('stepup-password-label').hidden=!have.password;
  const passwordWrap=$('stepup-password').parentNode;if(passwordWrap&&passwordWrap.className==='pw')passwordWrap.hidden=!have.password;      /* (the show/hide button goes with its field) */
  $('stepup-code').hidden=!have.code;$('stepup-code-label').hidden=!have.code;
  const only=have.password&&!have.code?'password':have.code&&!have.password?'code':'';      /* (both, or an account that was not read, keeps the words the page loads with) */
  $('new-intro').textContent=NEW_INTRO_START+NEW_INTRO_FACTOR[only]+NEW_INTRO_END;
  $('confirm-intro').textContent=CONFIRM_INTRO[only];$('confirm-go').textContent=CONFIRM_BUTTON[only];
}
const NEW_INTRO_START='Choose the registered repositories, draft a plan, check and edit it, then confirm it with ';
const NEW_INTRO_END='. Nothing starts until you queue it and ask for the parts to start.';
const NEW_INTRO_FACTOR={'':'your password or authenticator code',password:'your password',code:'your authenticator code'};
const CONFIRM_INTRO={
  '':"Confirming records this plan as the controller's authority for these repositories. It starts no work. It asks for your password or authenticator code, which is sent once and never stored.",
  password:"Confirming records this plan as the controller's authority for these repositories. It starts no work. It asks for your password, which is sent once and never stored.",
  code:"Confirming records this plan as the controller's authority for these repositories. It starts no work. It asks for your authenticator code, which is sent once and never stored."};
const CONFIRM_BUTTON={'':'Confirm with your password or code',password:'Confirm with your password',code:'Confirm with your code'};
async function confirmGo(){
  if(S.busy||!S.draft)return;hide('confirm-error');$('confirm-setup').hidden=true;
  if(unapplied()){show('confirm-error','The form above has changes that are not applied, and confirming would leave them out. Nothing was sent and nothing was confirmed. Select "Apply the changes", then confirm. "Discard the draft" throws away the whole draft.');return;}      /* before the step-up: the password stays typed */
  const reason=$('confirm-reason').value.trim();
  if(!reason||reason.length>500){show('confirm-error','Give a short reason, 1 to 500 characters. It is kept in the audit record.');return;}
  const have=factors();
  if(!S.account){show('confirm-error',ACCOUNT_UNREAD);return;}
  if(!have.password&&!have.code){const provider=!!S.account.provider;show('confirm-error',provider?NO_FACTOR_PROVIDER:NO_FACTOR_OWN);$('confirm-setup').hidden=provider;return;}
  const payload={purpose:'environment.confirm',target:S.draft.digest};
  if(have.password)payload.password=$('stepup-password').value;
  if(have.code)payload.code=$('stepup-code').value.trim();
  S.busy=true;$('confirm-go').disabled=true;pause('Confirming');
  try{
    let proved;
    try{proved=await postStepUp(payload);}catch(error){show('confirm-error','The controller could not be reached, so nothing was confirmed.');return;}
    clearSecrets();      /* the password and the code are gone from the page as soon as they are sent */
    if(proved.status===401&&!notController(proved)){show('confirm-error',refusedProofWords(have,'Nothing was confirmed and you are still signed in'));return;}
    if(proved.status!==200||!proved.body.step_up||!proved.body.step_up.proof){show('confirm-error',refusal(proved,'The confirmation was not accepted, so nothing was confirmed.'));return;}
    const result=await intent('environment.confirm',S.draft.digest,{preview:S.draft.preview,confirm:S.draft.digest,reason:reason,step_up:proved.body.step_up.proof});
    const body=result.body||{};
    if(body.idempotent_replay===true){      /* the record of an earlier confirmation: never shown as this one */
      if(body.earlier_outcome!=='SUCCEEDED'){show('confirm-error',body.message+' The record does not show that the earlier request succeeded, so the draft is still here. Look at the list before you confirm again.');await load();return;}
      S.draft=null;renderDraft();say(body.message+' If it was confirmed, it is in the list below, where you can queue it.');await load();return;}
    if(result.status===200&&body.outcome==='SUCCEEDED'&&body.result&&body.result.saga_id){
      S.saga=body.result;S.draft=null;renderDraft();
      $('queue-words').textContent='Confirmed: '+body.result.member_count+' repositor'+(body.result.member_count===1?'y':'ies')+' recorded as environment '+ident(body.result.saga_id)+'. Nothing has started and no work was queued yet.';
      $('queue-reason').value=QUEUE_REASON;$('queue-box').hidden=false;say('Confirmed. Queue it to record its parts; nothing starts until you ask for the parts to start.');
      await load();
    }else show('confirm-error',refusal(result,'The environment was not confirmed (status '+result.status+'). The confirmation may be spent: ask for it again.'));
  }finally{S.busy=false;$('confirm-go').disabled=false;resume();}
}
async function queueSaga(sagaId,reason,errorId,trigger){
  const fail=message=>{if(errorId)show(errorId,message);else say(message);};
  if(S.busy)return false;if(errorId)hide(errorId);
  if(!reason||reason.length>500){fail('Give a short reason, 1 to 500 characters. It is kept in the audit record.');return false;}
  S.busy=true;if(trigger)trigger.disabled=true;pause('Queuing');
  try{
    const result=await intent('environment.execute',sagaId,{saga_id:sagaId,reason:reason});
    const body=result.body||{};
    if(body.idempotent_replay===true){say(body.message);S.saga=null;$('queue-box').hidden=true;await load();return true;}      /* an answer from the record of an earlier request: said as that, and the page read again */
    if(result.status===200&&body.outcome==='SUCCEEDED'){
      const out=body.result||{};say((out.note?clean(out.note):'Queued. No work has started.')+' Open it in the list and use Start ready parts when you want it to begin.');
      delete S.typed[sagaId];S.saga=null;$('queue-box').hidden=true;await load();if(out.execution_id)await openDetail(out.execution_id);return true;
    }
    fail(refusal(result,'The environment was not queued, so nothing changed.'));return false;
  }finally{S.busy=false;if(trigger&&trigger.isConnected)trigger.disabled=false;resume();}
}
function queueExisting(sagaId,trigger){return queueSaga(sagaId,(S.typed[sagaId]||'').trim()||QUEUE_REASON,null,trigger);}      /* a reason typed in the Confirmed box goes with its environment */

/* ---- the admin session: every step here needs one, so the page says so where each step starts. S.admin is admin_page from GET /api/v1/session; without it only the rule is said. ---- */
const ADMIN_NEEDS='Drafting, editing, confirming, queuing, starting and withdrawing each need an admin session.',ADMIN_ENDS='It ends after 15 minutes without an admin request.';
function adminWords(){
  const page=S.admin;
  if(page&&page.needs_session===true){
    if(page.available===false)return {tone:'warning',words:ADMIN_NEEDS.slice(0,-1)+', and this sign-in cannot start one. '+clean(page.reason||''),link:null};
    if(page.session&&page.session.active)return {tone:'quiet',words:'An admin session was active for this sign-in when this page last checked. '+ADMIN_NEEDS+' '+ADMIN_ENDS,link:'Open the Admin page (opens in a new tab)'};
    return {tone:'warning',words:'No admin session is active for this sign-in. Start one before you type. '+ADMIN_NEEDS+' '+ADMIN_ENDS,link:'Start one on the Admin page (opens in a new tab, and this page stays open)'};
  }
  return {tone:'warning',words:ADMIN_NEEDS+' Start one before you type. '+ADMIN_ENDS,link:'Admin page (opens in a new tab, and this page stays open)'};
}
/* only words, tone and visibility change here, so what the person has typed and where the focus is stay as they are */
function renderAdmin(){
  const said=adminWords();
  ['new-admin','list-admin','detail-admin'].forEach(id=>{
    const line=$(id);if(!line)return;
    line.className=said.tone;$(id+'-words').textContent=said.words;
    const link=$(id+'-link');link.textContent=said.link||'';link.hidden=said.link===null;
  });
  $('list-admin').hidden=!(S.list&&S.list.some(entry=>!entry.execution_id));      /* only a list with a Queue it button needs its own line */
}
async function checkSession(){
  if(!S.lastRead||document.visibilityState==='hidden')return;
  try{const result=await get('/api/v1/session');if(result.status===200){S.session=result.body;S.admin=result.body.admin_page||null;}else S.admin=null;}
  catch(error){S.admin=null;}
  renderAdmin();
}
document.addEventListener('visibilitychange',checkSession);      /* back from the Admin tab */

/* ---- loading ---- */
function shellDoor(name){const door=window.ForgeShell;if(door&&typeof door[name]==='function')door[name]();}
async function load(){
  S.lastRead=false;S.reading=true;
  try{
    const list=await get('/api/v1/environments?limit=50');
    if(notController(list)){shellDoor('markFailed');state(list.body.message);return false;}      /* (R22-READ-REFUSALS) */
    if(list.status===401){shellDoor('markFailed');$('env-sections').hidden=true;$('token-panel').hidden=false;state('Sign in to see the environments.');return false;}
    if(list.status===403){shellDoor('markFailed');$('env-sections').hidden=true;$('denied-panel').hidden=false;state('This page is for administrators.');return false;}
    if(list.status!==200){shellDoor('markFailed');$('env-sections').hidden=true;state(refusal(list,'The controller refused to show the environments.'));return false;}
    S.list=Array.isArray(list.body.data)?list.body.data:[];
    S.more=list.body.meta&&typeof list.body.meta==='object'?list.body.meta.confirmed_more:undefined;
    S.unqueueable=list.body.meta&&typeof list.body.meta==='object'?list.body.meta.confirmed_unqueueable:undefined;
    S.catalogChanged=list.body.meta&&typeof list.body.meta==='object'?list.body.meta.confirmed_catalog_changed:undefined;
    const [session,account,repos]=await Promise.all([get('/api/v1/session'),get('/api/v1/account'),get('/api/v1/environments/repositories')]);
    S.session=session.status===200?session.body:S.session;S.admin=session.status===200?session.body.admin_page||null:null;S.account=account.status===200?account.body:null;
    S.repos=repos.status===200&&Array.isArray(repos.body.repositories)?repos.body.repositories:null;S.reposNote=repos.status===200?clean(repos.body.note||''):'';
    showFactorFields();
    await fillDetails();
    const refused=[session,account,repos].find(notController);
    $('token-panel').hidden=true;$('denied-panel').hidden=true;state(refused?refused.body.message:'');
    const door=window.ForgeShell,hold=door&&typeof door.holdFocus==='function'?door.holdFocus:()=>()=>{};
    const backs=['env-list'].map(id=>hold($(id)));
    renderList();renderRepos();renderDetail();renderAdmin();      /* the draft form is not redrawn: nothing read here is in it, and redrawing would drop what was typed */
    backs.forEach(back=>back(['refresh','main']));
    $('env-sections').hidden=false;
    renderScopeNote();
    if(S.repos===null||S.account===null){shellDoor('markFailed');return false;}
    S.lastRead=true;shellDoor('markUpdated');return true;
  }catch(error){shellDoor('markFailed');state('The controller did not answer. Select Refresh to try again.');return false;}
  finally{S.reading=false;}
}
$('draft-form').addEventListener('submit',draftSubmit);
$('edit-form').addEventListener('submit',editSubmit);
$('confirm-go').addEventListener('click',confirmGo);
$('queue-go').addEventListener('click',()=>{if(S.saga)queueSaga(S.saga.saga_id,$('queue-reason').value.trim(),'queue-error',$('queue-go'));});
$('queue-reason').addEventListener('input',()=>{if(S.saga)S.typed[S.saga.saga_id]=$('queue-reason').value;});
$('draft-replace-go').addEventListener('click',()=>{hideReplace();runDraft();});      /* the old draft stays until the new one arrives, so a refusal loses nothing */
$('draft-replace-keep').addEventListener('click',hideReplace);
$('draft-discard').addEventListener('click',()=>{hideReplace();S.draft=null;clearSecrets();renderDraft();say('The draft was discarded. Nothing was changed.');});
$('detail-close').addEventListener('click',()=>{S.selected=null;renderDetail();});
const refresh=$('refresh');if(refresh)refresh.addEventListener('click',()=>{load();});
load();
{const door=window.ForgeShell;if(door&&typeof door.onTick==='function')door.onTick(()=>S.lastRead||S.reading?true:load());}      /* retrying is true: read again only while the last read failed */
})();
