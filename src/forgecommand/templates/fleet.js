/* FC-43d2a: the Fleet card, its summary line, the requalify notice, progress, results and the confirmation sheet, shared by the pages that show the Fleet (Status now; Admin next).
   It uses only the shell (window.ForgeShell, window.ForgeCards) and the host object a page passes to ForgeFleet.mount(host); it never reads a page's own state.
   The page keeps the markup (ids fleet, fleet-inactive, requalify, rq-message, rq-sheet*, rq-confirm, rq-cancel) and the reads (/api/v1/fleet?limit=50, /api/v1/fleet-requalify); it hands the answers to renderFleet and setRequalify.
   host: { say(key,summary,level), cardBox(key,title,summary,options), panelCard(key), qualifications() (optional: the qualification kinds, for the Fleet's role lines), jobs() and openJobs() (optional: the job lists the reader may see, or null, and how to open their card), refreshHealth() (optional: called when the requalify notice changes) }. */
(function(){
'use strict';
const $=id=>document.getElementById(id);
let host=null;let fleetData=null;
function clear(target){target.replaceChildren();}
function el(tag,className,value){const result=document.createElement(tag);if(className)result.className=className;if(value!==undefined&&value!==null)result.textContent=String(value);return result;}
const text=value=>value===null||value===undefined||value===''?'Unknown':String(value);
function unknown(error,fallback){return error&&error.outcomeUnknown&&error.message?error.message:fallback;}
function clock(value,exact){const door=window.ForgeShell;const read=door&&typeof door.when==='function'?door.when(value,{exact:exact===true}):null;return read===null?'unknown time':read;}
function span(seconds){const total=Math.max(0,Math.floor(Number(seconds)||0));if(total<60)return total+' s';const minutes=Math.floor(total/60);if(minutes<60)return minutes+' min '+(total%60)+' s';const hours=Math.floor(minutes/60);if(hours<48)return hours+' h '+(minutes%60)+' min';return Math.floor(hours/24)+' days';}
function plural(count,one,many){return count+' '+(count===1?one:many);}
function words(value){if(typeof value!=='string'||!value)return 'unknown';const said=value.replaceAll('_',' ').toLowerCase();return said==='cancelled'?'canceled':said==='cancelling'?'canceling':said;}      /* R20: a stored two-L state is worded in American English; the value itself is unchanged */
function line(target,label,value,className){target.append(el('span','item-label '+(className||''),label),el('strong',className||'',value));}
/* FC-31.9g2 (r2): controller sentences mark commands with backticks; the shell draws them as code (plain text where the shell is absent) */
function codeEl(tag,className,value){const door=window.ForgeShell;return door&&typeof door.codeText==='function'?door.codeText(tag,className,value):el(tag,className,value);}
function bullets(target,label,lines){if(!lines.length)return;const block=el('div','sub');block.append(el('span','item-label',label));const list=el('ul','plain');lines.forEach(entry=>list.append(codeEl('li','',entry)));block.append(list);target.append(block);}
function say(key,summary,level,rootId){if(host)host.say(key,summary,level,rootId);}
function cardBox(key,title,summary,options){return host.cardBox(key,title,summary,options);}
function panelCard(key,rootId){return host.panelCard?host.panelCard(key,rootId):null;}
const RESULT_WORDS={PASS:'Passed',FAIL:'Failed'};
const FRESH_WORDS={AVAILABLE:'not expired, revoked or replaced',STALE:'Expired',UNAVAILABLE:'Not valid (failed, revoked or replaced)'};      /* the feed looks at the result, the expiry time and revoked or replaced events only (queries.py, route fleet), never at what dispatch accepts now */
/* ---- Fleet and qualification ---- */
function fleetCard(head,active){
  const box=cardBox('fleet/'+text(head.fleet_id),(active?'Active Fleet: ':'Fleet: ')+text(head.fleet_id),active?'active':words(head.event_type),{element:'article'});
  const card=box.body;
  line(card,'Version',text(head.manifest_digest).slice(0,12));
  line(card,'Deployment profile',head.deployment_profile_id);
  line(card,(active?'Activated':'Last change'),clock(head.recorded_at));
  line(card,'State',active?'Active':words(head.event_type));
  bullets(card,'Endpoints and their roles',(head.endpoints||[]).map(endpoint=>text(endpoint.endpoint_id)+' (capability '+text(endpoint.capability_id)+', tier '+text(endpoint.tier)+', max risk '+text(endpoint.max_risk)+', '+(Number.isInteger(endpoint.slots)?plural(endpoint.slots,'slot','slots'):text(endpoint.slots)+' slot(s)')+'): '+((endpoint.roles||[]).join(', ')||'no roles')));
  if(active)jobNote(card,head.endpoints||[]);
  if(active)endpointControls(card,head.endpoints||[]);
  return box.root;
}
/* RC-FLEET-JOB-LISTS (issue 166): a Fleet role that is also a job (connections.JOB_ROLES: role -> job id, with the job's name on the page) only puts this model server on that job's list.
   The note says so; for a reader the controller sends the job lists (host.jobs(), the operator's card), it also names what is first on each list and links to that card.  Text only. */
const JOB_ROLES={planner:['planner','Planner'],reviewer:['reviewer','Reviewer'],approval_recommender:['approval_recommender','Approval advice'],answer:['answerer','Answerer']};
function firstOnList(jobs,id){
  const job=(Array.isArray(jobs&&jobs.jobs)?jobs.jobs:[]).find(entry=>entry&&entry.job===id);if(!job)return null;
  const entries=Array.isArray(job.entries)?job.entries.slice().sort((a,b)=>Number(a.position)-Number(b.position)):[];
  const first=entries[0];return first?text(first.label)+' ('+text(first.connection_id)+')':'nobody';
}
function jobNote(card,endpoints){
  const held=new Set();endpoints.forEach(endpoint=>(endpoint.roles||[]).forEach(role=>held.add(role)));
  const roles=Object.keys(JOB_ROLES).filter(role=>held.has(role));if(!roles.length)return;
  const said=roles.length===1?roles[0]:roles.slice(0,-1).join(', ')+' and '+roles[roles.length-1];
  const block=el('div','sub');block.dataset.jobLists='true';
  block.append(el('p','quiet','The '+said+(roles.length===1?' role is a job':' roles are jobs')+'. A job asks the models on its own list in order, so a model server here does that job only when it is on the list and nothing before it can be used.'));
  const jobs=host&&typeof host.jobs==='function'?host.jobs():null;
  const firsts=jobs?roles.map(role=>[JOB_ROLES[role][1],firstOnList(jobs,JOB_ROLES[role][0])]).filter(entry=>entry[1]!==null):[];
  if(firsts.length){
    block.append(el('p','quiet','First on each list now: '+firsts.map(entry=>entry[0]+': '+entry[1]).join('; ')+'.'));
    const line=el('p','');const link=el('a','','Open Jobs and their model lists');link.setAttribute('href','#jobs-panel');
    if(typeof host.openJobs==='function')link.addEventListener('click',event=>{if(event&&(event.ctrlKey||event.metaKey||event.shiftKey||event.button>0))return;if(event&&typeof event.preventDefault==='function')event.preventDefault();host.openJobs();});
    line.append(link);block.append(line);
  }
  card.append(block);
}
/* FC-43e2: per endpoint, the hold and the running count, and the controls to prepare a model change (Prepare, Cancel) with the exact commands while it is prepared */
function plainRefusal(value){return typeof value==='string'?value.replace(/^[A-Z][A-Z_]+: /,''):'';}
function prepareCommands(endpointId){
  const block=el('div','sub');block.append(el('span','item-label','On the workstation, in this order'));
  const list=el('ul','plain');
  [['Change the model: ','forgecommand models edit MODEL-ID --model NEW-MODEL-NAME',' (MODEL-ID is the model connection that uses '+endpointId+'; "forgecommand models edit --help" lists the other settings)'],
   ['To give it up instead: ','forgecommand fleet release-hold '+endpointId+' --plan',' (then the same command with --confirm and the digest it prints)']].forEach(entry=>{const item=el('li','',entry[0]);item.append(el('code','',entry[1]),document.createTextNode(entry[2]));list.append(item);});
  block.append(list);return block;
}
/* FC-49r4c r4c5 (R12): where this model server's restarts, memory kills and swap are read from.  Only a page that passes host.telemetry (the Admin page, from its admin-only overview) shows the line and the button; Status passes none.
   host.telemetry: { source(id) (undefined = not read, null = not recorded, else {form,...}), change(id, control) } */
function telemetryWords(source){
  if(!source)return 'Not recorded';
  if(source.form==='machine')return 'service '+text(source.service)+' on the enrolled machine '+text(source.machine);
  return (source.system?'system':'user')+' service '+text(source.unit)+' on this machine'+(source.container?', which runs the container '+source.container:'');
}
function telemetryRow(block,id){
  const telemetry=host&&host.telemetry;
  if(!telemetry||typeof telemetry.source!=='function')return;
  const source=telemetry.source(id);
  if(source===undefined)return;
  line(block,'Telemetry source',telemetryWords(source));
  if(typeof telemetry.change!=='function')return;
  const row=el('div','buttons');row.append(rqButton('Change the telemetry source','secondary',control=>telemetry.change(id,control)));block.append(row);
}
/* Picture input for this model server (accepts_images).  Only a page that passes host.pictures (the Admin page, from its admin-only overview) shows the line and the button; Status passes none.
   host.pictures: { state(id) (undefined = not read, else {accepts_images,max_pictures,vision,on_this_machine}), change(id, on, control) } */
function picturesWords(state){
  if(state.accepts_images)return 'On, up to '+plural(Number(state.max_pictures)||1,'picture','pictures')+' per request (sent once its picture check has passed)';
  if(!state.on_this_machine)return 'Off (only a model server on this machine can read pictures)';
  return state.vision?'Off':'Off (it needs the vision role first)';
}
function picturesRow(block,id){
  const pictures=host&&host.pictures;
  if(!pictures||typeof pictures.state!=='function')return;
  const state=pictures.state(id);
  if(!state)return;
  line(block,'Reads pictures',picturesWords(state));
  if(typeof pictures.change!=='function')return;
  if(!state.accepts_images&&!state.on_this_machine)return;
  const row=el('div','buttons');row.append(rqButton(state.accepts_images?'Turn pictures off':'Turn pictures on','secondary',control=>pictures.change(id,!state.accepts_images,control)));block.append(row);
}
/* R21: after a model change that was neither activated nor rolled back, the controller sends the steps to restore the model server (only to an administrator on a device that can act); the page draws its strings as text, in order */
function restoreRows(block,id){
  const guides=RQ.data&&RQ.data.restore_guides;const steps=guides&&Object.prototype.hasOwnProperty.call(guides,id)?guides[id]:null;
  if(!Array.isArray(steps)||!steps.length)return;
  const part=el('div','sub');part.append(el('span','item-label','If the model change failed: restore the previous model'),el('p','quiet','You make these changes yourself on the workstation. ForgeCommand changes nothing on the model server.'));
  const list=el('ol','plain');list.dataset.restoreSteps=id;steps.forEach(step=>list.append(codeEl('li','',step)));part.append(list);block.append(part);
}
function endpointControls(card,endpoints){
  if(!endpoints.length)return;
  const preparable=canAct('fleet.prepare_change'),cancellable=canAct('fleet.release_hold');
  const wrap=el('div','sub');wrap.dataset.modelChange='true';wrap.append(el('span','item-label','Changing a model'));
  endpoints.forEach(endpoint=>{
    const id=text(endpoint.endpoint_id);const hold=endpoint.hold&&typeof endpoint.hold==='object'?endpoint.hold:null;
    const running=Number.isFinite(Number(endpoint.running))?Math.max(0,Math.floor(Number(endpoint.running))):null;
    const block=el('div','sub');block.dataset.endpoint=id;block.append(el('strong','',id));
    line(block,'Held',hold?text(hold.words)+(hold.set_at?' (since '+clock(hold.set_at)+')':''):'No');
    /* work on a machine's own model server is counted apart from the controller's own server; an older read has no such count, and a count of zero says nothing more, so the machine part shows only when it is above zero */
    const there=endpoint.running_on_machines!==undefined&&endpoint.running_on_machines!==null&&Number.isFinite(Number(endpoint.running_on_machines))?Math.max(0,Math.floor(Number(endpoint.running_on_machines))):null;
    line(block,'Running now',running===null?'Unknown':there===null||there===0?plural(running,'job','jobs'):plural(running,'job','jobs')+' here, '+plural(there,'job','jobs')+' on machines');
    if(typeof endpoint.not_dispatchable_reason==='string'&&endpoint.not_dispatchable_reason)block.append(el('p','quiet','Not used for work: '+endpoint.not_dispatchable_reason));   /* ECO-D-174: the controller's recorded reason, as text, the Status page's wording */
    const prepared=!!hold&&hold.reason_code==='PREPARING_CHANGE';
    if(prepared&&running===0)block.append(el('p','','Safe to swap: nothing is running on it and no new work is sent to it.'));
    else if(prepared)block.append(el('p','quiet','Not yet safe to swap: '+(running===null?'what is running on it is unknown':plural(running,'job','jobs')+' still running on it')+'. Running work is never stopped; wait for it to finish.'));
    if(prepared){
      block.append(prepareCommands(id));
      const eligibility=rqEligibility();
      if(eligibility&&eligibility.eligible&&canAct('fleet.requalify'))block.append(rqButton(rqLabel(eligibility),'',control=>openRequalify(control)));
      else block.append(el('p','quiet','After the swap, requalify and activate the Fleet (the notice above offers it once it is needed); then the hold ends.'));
    }
    const row=el('div','buttons');
    if(!hold&&preparable)row.append(rqButton('Prepare to change the model','secondary',control=>openPrepare(control,endpoint)));
    if(hold&&cancellable)row.append(rqButton(prepared?'Cancel the change':'Release the hold','secondary',control=>openRelease(control,endpoint)));
    if(row.children.length)block.append(row);
    if(preparable||cancellable)restoreRows(block,id);
    telemetryRow(block,id);
    picturesRow(block,id);
    wrap.append(block);
  });
  if(!preparable&&!cancellable)wrap.append(el('p','quiet','This device can look but cannot act, so it shows each model\'s state without the buttons. To hold a model before changing it, run "forgecommand fleet prepare-change ENDPOINT --plan" on the workstation, or ask a person to give this device the permission.'));
  card.append(wrap);
}
function openPrepare(trigger,endpoint){
  const id=text(endpoint.endpoint_id);
  openRqSheet({trigger:trigger,title:'Prepare to change the model on '+id,intent:'fleet.prepare_change',target:id,params:{},confirmLabel:'Prepare to change the model',
    intro:'This stops new work from being sent to this model. Work already running is not stopped and nothing on the workstation is changed. You then change the model yourself and requalify; Cancel ends the hold.',
    lines:[['Model server',id],['Running now',plural(Number(endpoint.running)||0,'job','jobs')]],notes:['Refused, with nothing changed, if it is not in the active Fleet or is already held.'],
    done:()=>'Prepared. No new work is sent to '+id+'. Running work finishes on its own; the page says when it is safe to swap.'});
}
function openRelease(trigger,endpoint){
  const id=text(endpoint.endpoint_id);
  openRqSheet({trigger:trigger,title:'Cancel the hold on '+id,intent:'fleet.release_hold',target:id,params:{},confirmLabel:'Cancel the hold',
    intro:'The controller looks at the model server again. Only if it is still the one the active Fleet qualified is the hold lifted and new work allowed again. Otherwise the hold stays and the reason is shown.',
    lines:[['Model server',id],['Hold',endpoint.hold?text(endpoint.hold.words):'None']],notes:[],
    done:()=>'The hold on '+id+' was lifted. New work is allowed again.'});
}
/* a failed Fleet read: what is not shown and why (both pages) */
function notShownWords(why){return 'Not shown: the Fleet could not be read. The Fleet, its qualification results, the hold and running work of each model, and the buttons to change a model are missing, not empty.'+(why?' '+why:'')+' It is tried again automatically; select Refresh to try now.';}
/* the one line next to the Fleet card's title: which Fleet is active and what the requalification is doing */
function updateFleetSummary(){
  const data=fleetData;const parts=[];let level='';
  if(data){
    const head=data.activation_head;const active=head&&head.event_type==='ACTIVATED'?head:null;
    if(active)parts.push('Fleet '+text(active.fleet_id)+' is active');
    else if(Array.isArray(data.activation_heads)&&data.activation_heads.length){parts.push('no Fleet is active');level='amber';}
    else parts.push('no Fleet recorded yet');
  }
  const job=rqJob();
  if(job){
    if(job.state==='READY_TO_ACTIVATE'){parts.push('requalification results need your decision');level='amber';}
    else if(job.active)parts.push('requalification in progress');
    else parts.push('last requalification: '+text(job.state_words));
  }
  say('fleet',parts.join(' · '),level);
}
function renderFleet(data){
  fleetData=data;const target=$('fleet');clear(target);const inactive=$('fleet-inactive');clear(inactive);
  const heads=Array.isArray(data.activation_heads)?data.activation_heads:[];const head=data.activation_head;
  const active=head&&head.event_type==='ACTIVATED'?head:null;
  if(!active)target.append(el('p','empty',heads.length?'No Fleet is active at the moment. Dispatch to qualified models needs an active Fleet.':'No Fleet has been recorded yet.'));
  else{
    target.append(fleetCard(active,true));
    const mine=(data.qualifications||[]).filter(record=>record.manifest_digest===active.manifest_digest);
    const seen=new Set();const lines=[];
    mine.forEach(record=>{const key=text(record.capability_id)+'|'+text(record.suite_id);if(seen.has(key))return;seen.add(key);
      const kind=qualifications().find(entry=>entry.capability_id===record.capability_id);
      lines.push(text(record.capability_id)+', '+text(record.suite_id)+' '+text(record.suite_version)+': '+(RESULT_WORDS[record.result]||words(record.result))+'; '+(FRESH_WORDS[record.freshness]||'state unknown')+'; expiry date '+clock(record.expires_at,true)+(kind?' (kind: '+text(kind.kind)+')':''));});
    const made=cardBox('fleet/qualification','Qualification of each role',lines.length?plural(lines.length,'result','results'):'none recorded',{element:'article',level:lines.length?'':'amber'});const box=made.body;
    if(lines.length){bullets(box,'Latest result for each model and suite',lines);box.append(el('p','quiet','These lines do not check the controller version or the agent tool, so a pass may stop counting for work after either one changes.'));}
    else box.append(el('p','empty','No qualification has been recorded for this Fleet.'));
    target.append(made.root);
  }
  updateFleetSummary();renderAgentTool();
  const others=heads.filter(entry=>entry!==active&&entry.fleet_id!==(active&&active.fleet_id));
  if(others.length){const details=el('details','options');details.append(el('summary','','Inactive Fleets ('+others.length+')'));const list=el('div','collection');others.forEach(entry=>list.append(fleetCard(entry,false)));details.append(list);inactive.append(details);}
}


/* ---- Stage 16f (D-029): requalify and activate the Fleet ---------------------------------------------------------------------
   One confirmed action: new work is paused, running work finishes (it is never stopped), each model of the active Fleet is requalified one at a
   time, and only after a person has seen the results is the new qualification activated. This page shows the notice, the progress and the results;
   every decision goes through the shell's one door (ForgeShell.act) with the state just read, and the controller re-checks all of it. */
const RQ={data:null,sheet:null,sig:'',panelSig:'',restoreSig:'null',elapsed:null};
const RQ_MODEL_WORDS={WAITING:'Waiting its turn',PASSED:'Passed',FAILED:'Failed',NOT_RUN:'Not run',CANCELED:'Stopped',INTERRUPTED:'Stopped'};
function shellDoor(){return window.ForgeShell||null;}
function canAct(intent){const door=shellDoor();return !!(door&&door.act&&typeof door.allowed==='function'&&door.allowed(intent));}
function rqSay(message){$('rq-message').textContent=message;}
function rqEligibility(){return (RQ.data&&RQ.data.eligibility)||null;}
function rqJob(){return (RQ.data&&RQ.data.job)||null;}
function qualifications(){const list=host&&host.qualifications?host.qualifications():[];return Array.isArray(list)?list:[];}
function refreshNow(){if(window.ForgeShell)window.ForgeShell.refreshNow();}
function modelLine(model){
  if(model.state==='RUNNING')return 'Running'+(model.role_total?', role '+Math.max(1,model.role_index||0)+' of '+model.role_total:'')+((model.current_roles&&model.current_roles.length)?' ('+model.current_roles.map(words).join(', ')+')':(model.current_role?' ('+words(model.current_role)+')':''));
  const base=RQ_MODEL_WORDS[model.state]||words(model.state);
  if(model.state==='PASSED')return base+', all '+(model.roles||[]).length+' role(s)';
  return model.state==='FAILED'&&model.reason?base+': '+model.reason:base;
}
/* FC-43d1c: a Fleet that was imported but never activated.  The button reads "Qualify and activate", and nothing says a previous Fleet is still active, because none ever was. */
const RQ_NOTHING_ACTIVATED='No Fleet was activated, so nothing can run on these models yet.';
function rqFirst(item){return !!item&&(item.code==='FIRST_ACTIVATION'||item.cause==='FIRST_ACTIVATION');}
function rqLabel(item){return rqFirst(item)?'Qualify and activate':'Requalify and activate';}
function rqButton(label,className,handler){const control=el('button',className,label);control.type='button';control.addEventListener('click',()=>handler(control));return control;}

/* the qualification row: the button when one button can fix the notice, otherwise why not and what to do */
/* the active job in words: running, being activated, or finished and waiting for a person (where = where its progress or results are shown) */
function rqActiveWords(job,where){
  if(job.state==='READY_TO_ACTIVATE')return 'The requalification finished. Its results wait for you: review them and press Activate '+where+'.';
  if(job.state==='ACTIVATING')return 'The new qualification is being activated. Its progress is '+where+'.';
  return 'A requalification is in progress. Its progress is '+where+'.';
}
function rqCompact(card,focusKey){
  const eligibility=rqEligibility();const job=rqJob();
  if(job&&job.active){card.append(el('p','',rqActiveWords(job,'under "Requalify the Fleet" in the "Fleet and qualification" card')));return;}
  if(!eligibility||eligibility.code==='NONE')return;
  card.append(codeEl('p','',eligibility.reason));
  if(eligibility.eligible){
    if(canAct('fleet.requalify')){const go=rqButton(rqLabel(eligibility),'',control=>openRequalify(control));if(focusKey)go.setAttribute('data-focus-key',focusKey);card.append(go);}
    else card.append(el('p','quiet','This device can look but cannot act, because its sign-in does not carry the permission to requalify the Fleet. A person gives it that permission on the workstation: run "forgecommand token list" to find this device\'s token id, then "forgecommand token grant <token id> --scope fleet:requalify" (command line guide, "Issue access to a device").'));
  }else bullets(card,'What to do',eligibility.steps||[]);
}

function openRequalify(trigger){
  const eligibility=rqEligibility();if(!eligibility||!eligibility.eligible)return;
  const names=(eligibility.endpoints||[]).map(entry=>entry.endpoint_id).join(', ');
  const first=rqFirst(eligibility);
  openRqSheet({trigger:trigger,title:rqLabel(eligibility),intent:'fleet.requalify',target:eligibility.fleet_id,params:{},confirmLabel:rqLabel(eligibility),
    intro:first?'This pauses new work, lets running work finish (it is never stopped), then qualifies each model one at a time. Nothing is activated until you have seen the results and confirm.'
      :'This pauses new work, lets running work finish (it is never stopped), then requalifies each model one at a time. Nothing is activated until you have seen the results and confirm. If a model fails, it stops taking work until it passes again, even if its earlier qualification had time left.',
    lines:[['Fleet',eligibility.fleet_id],['Why',eligibility.reason],['Models, one at a time',names]],
    notes:[first?'If anything fails or you cancel, '+RQ_NOTHING_ACTIVATED.charAt(0).toLowerCase()+RQ_NOTHING_ACTIVATED.slice(1)+' New work is allowed again as before.':'If anything fails or you cancel, the previous Fleet stays active and new work is allowed again as before.'],
    done:()=>'Requalification started. New work is paused while running work finishes; progress is shown here.'});
}
/* FC-48g2: the agent tool block of the Fleet card.  It shows what the controller reports (body.agent_tool, asked for only by Admin; Status never has it, so nothing is drawn there).
   The copy state is the controller's own check of the file on this machine; a copy held by a worker is not judged here.  Text only. */
function agentToolWords(copy){
  if(copy.copy_intact===true)return 'the copy is intact';
  if(copy.copy_intact===false)return 'the copy changed or is missing'+(copy.copy_problem?': '+copy.copy_problem:'');
  return 'held by a worker, not judged here';
}
function agentToolCandidateShown(view){
  const candidate=view&&view.candidate;if(!candidate||typeof candidate!=='object'||!candidate.sha256)return null;
  const known=(Array.isArray(view.active)?view.active:[]).some(entry=>entry&&entry.sha256&&entry.sha256===candidate.sha256);
  return known?null:candidate;
}
/* FC-48f6: the copy is its own reason to requalify, so the gate is the controller's candidate_eligibility, not the notice's eligibility (a fully qualified Fleet has none). */
function rqCandidateEligibility(){const view=RQ.data&&RQ.data.agent_tool;const found=view&&typeof view==='object'?view.candidate_eligibility:null;return found&&typeof found==='object'?found:null;}
function openQualifyCopy(trigger){
  const eligibility=rqCandidateEligibility();if(!eligibility||!eligibility.eligible)return;
  openRqSheet({trigger:trigger,title:'Qualify this copy',intent:'fleet.requalify',target:eligibility.fleet_id,params:{agent_tool_candidates:{controller:'source'}},confirmLabel:'Qualify this copy',
    intro:'The new copy of the agent tool is qualified in the background. It switches only after a person says yes; the current tool keeps running work until then.',
    lines:[['Fleet',eligibility.fleet_id],['Why',eligibility.reason]],
    notes:['If anything fails or you cancel, the current tool stays in use and new work is allowed again as before.'],
    done:()=>'Qualification of the new copy started. It switches only after you confirm; the current tool keeps running work.'});
}
function renderAgentTool(){
  const target=$('fleet');if(!target)return;
  const old=target.querySelector('[data-agent-tool]');if(old)old.remove();
  const view=RQ.data&&RQ.data.agent_tool;if(!view||typeof view!=='object')return;
  const box=el('div','sub');box.dataset.agentTool='true';
  box.append(el('strong','','Agent tool'));
  if(view.error){box.append(el('p','',"The agent tool state could not be read, so it is not known to be healthy: "+text(view.error)));target.append(box);return;}
  if(view.fleet_present===false&&view.fleet_note)box.append(el('p','quiet',view.fleet_note));
  const active=Array.isArray(view.active)?view.active:[];
  const rows=active.map(entry=>text(entry.adapter_id)+' version '+text(entry.version)+' ('+text(entry.short_sha256)+'), held by '+((entry.held_by||[]).join(', ')||'no machine')+': '+agentToolWords(entry));
  if(rows.length)bullets(box,'In use',rows);else box.append(el('p','quiet','No agent tool is recorded as in use.'));
  const candidate=agentToolCandidateShown(view);
  if(candidate){
    box.append(codeEl('p','','A new copy is available, not qualified: version '+text(candidate.version)+' ('+text(candidate.short_sha256)+'). '+text(candidate.summary)+(candidate.next_step?' '+candidate.next_step:'')));
    const eligibility=rqCandidateEligibility();const job=rqJob();
    if(canAct('fleet.requalify')&&eligibility&&eligibility.eligible&&!(job&&job.active))box.append(rqButton('Qualify this copy','',control=>openQualifyCopy(control)));
  }
  const previous=Array.isArray(view.previous)?view.previous:[];
  if(previous.length)bullets(box,'Earlier copies',previous.map(entry=>text(entry.adapter_id)+' version '+text(entry.version)+' ('+text(entry.short_sha256)+')'));
  if(previous.length&&view.rollback_command)box.append(el('p','quiet','To go back to an earlier copy: '+view.rollback_command));
  else if(view.previous_note)box.append(el('p','quiet',view.previous_note));
  if(!candidate&&view.candidate&&typeof view.candidate==='object'&&!view.candidate.sha256&&view.candidate.summary)box.append(codeEl('p','quiet',text(view.candidate.summary)+(view.candidate.next_step?' '+view.candidate.next_step:'')));
  target.append(box);
}
function openCancel(trigger,job){
  openRqSheet({trigger:trigger,title:'Cancel requalification',intent:'fleet.requalify_cancel',target:job.job_id,params:{},confirmLabel:'Cancel requalification',
    intro:rqFirst(job)?'This stops the check. '+RQ_NOTHING_ACTIVATED+' Running work is never touched, and new work is allowed again as before.':'This stops the requalification. The previous Fleet stays active, running work is never touched, and new work is allowed again as before.',
    lines:[['Fleet',job.fleet_id],['State',job.state_words]],notes:[],
    done:body=>body.message||(rqFirst(job)?'Canceling. '+RQ_NOTHING_ACTIVATED:'Canceling. The previous Fleet stays active.')});
}
function openActivate(trigger,job){
  const ready=job.ready;
  openRqSheet({trigger:trigger,title:'Activate Fleet '+ready.fleet_id+' now?',intent:'fleet.activate_requalified',target:job.job_id,params:{plan_digest:ready.plan_digest},confirmLabel:'Activate Fleet '+ready.fleet_id,
    intro:'Every role of every model passed. Activating makes the new qualification the one the controller uses. New work was allowed again when the checks ended; until you activate, it runs on the current Fleet.',
    lines:ready.models.map(model=>[model.endpoint_id,((model.qualification||{}).roles||[]).join(', ')+'; valid until '+clock((model.qualification||{}).expires_at,true)]),notes:[],
    done:body=>body.message||'Activated.'});
}
function openDecline(trigger,job){
  openRqSheet({trigger:trigger,title:'Not now',intent:'fleet.requalify_cancel',target:job.job_id,params:{},confirmLabel:'Do not activate',
    intro:rqFirst(job)?'The new results stay recorded as evidence, but nothing is activated. '+RQ_NOTHING_ACTIVATED+' New work is allowed again as before.':'The new results stay recorded as evidence, but nothing is activated. The previous Fleet stays active and new work is allowed again as before.',lines:[['Fleet',job.fleet_id]],notes:[],
    done:body=>body.message||'Not activated.'});
}

/* the progress panel: each model, the results sheet, Cancel */
function renderRequalify(){
  const target=$('requalify');clear(target);RQ.elapsed=null;
  const outer=panelCard('fleet');if(outer)outer.reset();
  const job=rqJob();
  if(!job){target.hidden=true;return;}
  target.hidden=false;
  const progress=cardBox('fleet/requalify',job.cause==='ROLES_ADDED'?'Qualify the new Fleet version '+text(job.fleet_id):'Requalify the Fleet',text(job.state_words),{element:'article',level:job.state==='READY_TO_ACTIVATE'?'amber':''});
  const card=progress.body;
  line(card,'State',job.state_words);line(card,'Fleet',job.fleet_id);line(card,'Started',clock(job.created_at));
  card.append(el('span','item-label',job.active?'Running for':'Took'));RQ.elapsed=el('strong','',span(job.elapsed_seconds));card.append(RQ.elapsed);
  card.append(codeEl('p','',job.message));
  (job.endpoints||[]).forEach(model=>{
    const block=el('div','sub');block.dataset.endpoint=model.endpoint_id;block.append(codeEl('strong','',model.endpoint_id+': '+modelLine(model)));
    const roles=(model.roles||[]).map(entry=>words(entry.role)+': '+(entry.result==='PASS'?'passed':entry.result==='FAIL'?'failed':'not yet'));
    if(roles.length){const list=el('ul','plain');roles.forEach(entry=>list.append(el('li','',entry)));block.append(list);}
    card.append(block);
  });
  if(job.active&&job.state!=='READY_TO_ACTIVATE'&&job.state!=='ACTIVATING'){
    if(job.cancel_requested)card.append(el('p','quiet','Canceling: the check in progress is being stopped.'));
    else if(canAct('fleet.requalify_cancel'))card.append(rqButton('Cancel requalification','secondary',control=>openCancel(control,job)));
  }
  target.append(progress.root);
  if(job.state==='READY_TO_ACTIVATE'&&job.ready){
    const ready=job.ready;const made=cardBox('fleet/activate','Activate Fleet '+ready.fleet_id+' now?','waiting for your decision',{element:'article',className:'item results',level:'amber'});
    const sheet=el('div');made.root.dataset.results='true';made.body.append(sheet);
    ready.models.forEach(model=>{const q=model.qualification||{};bullets(sheet,model.endpoint_id,['Roles that passed: '+((q.roles||[]).join(', ')||'none'),'Kind: '+text(q.kind),'Valid until '+clock(q.expires_at,true)]);});
    sheet.append(el('p','quiet',(rqFirst(job)?RQ_NOTHING_ACTIVATED+' ':'Until you decide, new work runs on the current Fleet. ')+'If nobody decides, this expires at '+clock(ready.expires_at,true)+' and nothing is activated.'));
    if(ready.needs_workstation)sheet.append(codeEl('p','',ready.needs_workstation));
    else{
      const row=el('div','buttons');
      if(canAct('fleet.activate_requalified'))row.append(rqButton('Activate Fleet '+ready.fleet_id+' now','',control=>openActivate(control,job)));
      if(canAct('fleet.requalify_cancel'))row.append(rqButton('Not now','secondary',control=>openDecline(control,job)));
      if(row.children.length)sheet.append(row);else sheet.append(el('p','quiet','This device can look but cannot act, so it cannot decide.'));
    }
    target.append(made.root);
    if(outer)outer.attention(made.root);                            /* waiting for a person: shown under the collapsed Fleet header */
    if(made.ctl)made.ctl.attention(sheet);                          /* and, inside it, the results and the buttons */
  }
}
function setRequalify(body){
  RQ.data=body&&typeof body==='object'?body:null;
  const job=rqJob();const eligibility=rqEligibility();
  const panel=JSON.stringify(job?Object.assign({},job,{elapsed_seconds:0,updated_at:''}):null);
  if(panel!==RQ.panelSig){RQ.panelSig=panel;renderRequalify();updateFleetSummary();}
  else if(RQ.elapsed&&job)RQ.elapsed.textContent=span(job.elapsed_seconds);
  renderAgentTool();
  const restore=JSON.stringify((RQ.data&&RQ.data.restore_guides)||null);
  if(restore!==RQ.restoreSig){RQ.restoreSig=restore;rerender();}   /* R21: the Fleet card holds the restore steps, and a page may read the Fleet less often than this */
  const sig=JSON.stringify([eligibility&&[eligibility.code,eligibility.eligible,eligibility.digest],job&&[job.job_id,job.state,job.active],canAct('fleet.requalify')]);
  if(sig!==RQ.sig){RQ.sig=sig;if(host&&host.refreshHealth)host.refreshHealth();}
}

/* the confirmation sheet: reads the state first, binds the decision to it, and says plainly what happened */
/* FC-37.6a (D-111): the shell's modal helper makes every sheet on this page modal (the page behind is inert, Tab stays inside); without it a sheet works as it always did.  A sheet gives focus back to the
   control that opened it; if a redraw has replaced that control meanwhile, to the message line of its panel. */
function modalOn(box,close){const door=window.ForgeShell&&window.ForgeShell.modal;if(door)door.open(box,close);}
function modalOff(box){const door=window.ForgeShell&&window.ForgeShell.modal;if(door)door.close(box);}
function giveBack(trigger,noteId,again){
  if(trigger&&typeof trigger.focus==='function'&&trigger.isConnected!==false){trigger.focus();return;}
  const twin=typeof again==='function'?again():null;if(twin&&typeof twin.focus==='function'){twin.focus();return;}      /* (a redraw replaced the control: its replacement, if there is one) */
  [noteId,'main'].some(id=>{const node=$(id);if(!node||typeof node.focus!=='function')return false;node.focus();return typeof node.isConnected!=='boolean'||document.activeElement===node;});      /* (an empty message line cannot take focus; the page itself always can) */
}
function rqSheetError(message){const target=$('rq-sheet-error');target.textContent=message;target.hidden=false;}
function closeRqSheet(restore){
  const previous=RQ.sheet;RQ.sheet=null;$('rq-sheet').hidden=true;modalOff($('rq-sheet'));
  if(restore&&previous)giveBack(previous.trigger,'rq-message');
}
async function openRqSheet(spec){
  closeRqSheet(false);const door=shellDoor();if(!door||!door.act)return;
  RQ.sheet={spec:spec,key:door.act.randomKey(),digest:null,busy:false,trigger:spec.trigger};
  $('rq-sheet-title').textContent=spec.title;$('rq-sheet-intro').textContent=spec.intro;
  const body=$('rq-sheet-body');clear(body);$('rq-sheet-error').hidden=true;$('rq-sheet-error').textContent='';
  $('rq-confirm').textContent=spec.confirmLabel;$('rq-confirm').disabled=true;
  body.append(el('p','quiet','Reading the current state from the controller…'));
  $('rq-sheet').hidden=false;modalOn($('rq-sheet'),restore=>closeRqSheet(restore));$('rq-sheet-title').focus();
  try{
    const wanted=spec.params&&spec.params.agent_tool_candidates?Object.keys(spec.params.agent_tool_candidates):[];   // FC-48f6 R1: the copy sheet's decision is bound to its candidate
    const reading=await door.act.readPrecondition(spec.intent,spec.target,wanted.length===1?{agent_tool_machine:wanted[0]}:undefined);
    if(!RQ.sheet||RQ.sheet.spec!==spec)return;
    RQ.sheet.digest=reading.precondition_digest;
    clear(body);(spec.lines||[]).forEach(entry=>line(body,entry[0],entry[1]));(spec.notes||[]).forEach(note=>body.append(el('p','quiet',note)));
    $('rq-confirm').disabled=false;
  }catch(error){clear(body);rqSheetError(error.message||'The controller could not be reached, so nothing was done.');}
}
async function confirmRqSheet(){
  const state=RQ.sheet;if(!state||state.busy)return;const spec=state.spec;const door=shellDoor();
  state.busy=true;$('rq-confirm').disabled=true;$('rq-sheet-error').hidden=true;
  const live=()=>RQ.sheet===state;      /* (FC-37.6a: the sheet may have been closed, by a bar switch, while this was on its way: the result is then said on the page, and nothing in a newer sheet is touched) */
  const fail=message=>{if(live()){rqSheetError(message);$('rq-confirm').disabled=false;}else rqSay(message);};
  try{
    const result=await door.act.sendIntent(door.act.buildEnvelope(spec.intent,spec.target,spec.params||{},state.digest,state.key));
    if(result.body.idempotent_replay===true){if(live())closeRqSheet(true);rqSay(result.body.message);refreshNow();return;}      /* (R1) an answer from the record of an earlier request: said as that, and the page read again */
    if(result.status===200&&result.body.outcome==='SUCCEEDED'){if(live())closeRqSheet(true);rqSay(spec.done(result.body.result||{}));refreshNow();return;}
    if(result.status===412){if(live())closeRqSheet(true);rqSay('This changed while you were looking. The page was refreshed; look at it again before you decide.');refreshNow();return;}
    if(result.status===401&&!(window.ForgeAnswer&&window.ForgeAnswer.notController(result))){if(live())closeRqSheet(false);rqSay('This controller no longer accepts the saved access token. Enter a new one on the page.');return;}
    if(result.status>=400&&result.status<500&&result.body&&result.body.error&&result.body.error.message){fail('The controller refused: '+plainRefusal(result.body.error.message));refreshNow();return;}
    fail(result.body.message||('The request was not accepted (status '+result.status+'). Nothing was done.'));
  }catch(error){
    fail(unknown(error,'The controller did not answer, so it is not known whether this was done. Look first: Cancel and check this page, then do it again. From this page, within 15 minutes and until the page is reloaded, the same request is treated as the same request; after a reload, in another tab or later it may run again.'));
  }finally{state.busy=false;}
}

function mount(page){
  host=page;
  const confirm=$('rq-confirm');if(confirm)confirm.addEventListener('click',confirmRqSheet);
  const cancel=$('rq-cancel');if(cancel)cancel.addEventListener('click',()=>closeRqSheet(true));
  const sheet=$('rq-sheet');if(sheet)sheet.addEventListener('keydown',event=>{if(event.key==='Escape'){event.preventDefault();closeRqSheet(true);}});
}
function rerender(){if(fleetData)renderFleet(fleetData);}
window.ForgeFleet={mount:mount,renderFleet:renderFleet,rerender:rerender,telemetryWords:telemetryWords,setRequalify:setRequalify,rqCompact:rqCompact,rqActiveWords:rqActiveWords,rqSay:rqSay,rqJob:rqJob,rqEligibility:rqEligibility,rqButton:rqButton,notShownWords:notShownWords};
})();
