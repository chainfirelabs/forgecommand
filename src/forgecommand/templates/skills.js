'use strict';
/* FC-25.2 (D-086): Skills and tool connections, for signed-in operators and administrators. This page decides nothing: every change is previewed by the controller, confirmed here, and checked
   again by the controller when it is sent. Approving a script over the network needs a fresh confirmation: the page asks for the account's own password and/or authenticator code, sends them once to
   POST /api/v1/step-up, and sends the single-use proof that answers in the approval itself. A password or code is only ever put in a request body: never in an address, in browser storage or in a
   message, and its field is cleared as soon as it is sent. A wrong password or code (a 401 from the step-up) is a wrong answer, not a signed-out session. Nothing is built from markup: text is
   always set as text. */
(function(){
const $=id=>document.getElementById(id);
const S={registry:null,offers:null,keys:null,account:null,repos:null,picks:{},sheet:null,busy:false,lastRead:false,reading:false};
function el(tag,className,value){const result=document.createElement(tag);if(className)result.className=className;if(value!==undefined&&value!==null)result.textContent=String(value);return result;}
/* FC-37.1: every call goes through the shared shell script (shell.js, loaded first on this page): its reads, its deadlines (a read 20 s, a write 60 s) and its clock, which is corrected by the controller's own
   time (the Date of every answer).  A page that cannot find it sends nothing. */
function shell(){const door=window.ForgeShell;if(!door||!door.net||!door.act){const missing=new Error('The shared page script did not load, so nothing was sent. Reload the page.');missing.noShell=true;throw missing;}return door;}
async function reply(response){let body={};try{body=await response.json();}catch(error){body={};}return {status:response.status,body:body,retry:response.headers&&response.headers.get?response.headers.get('Retry-After'):null};}
async function get(path){return reply(await shell().get(path));}      /* (the answer's Date also sets the shared clock, so a change can be confirmed straight after its preview) */
async function postStepUp(payload){
  const door=shell();
  const response=await door.net.request('credential','/api/v1/step-up',{method:'POST',credentials:'omit',cache:'no-store',headers:door.headers({'Content-Type':'application/json'}),body:JSON.stringify(payload)});
  door.act.noteServerTime(response);
  return reply(response);
}
function messageOf(result,fallback){const body=result&&result.body||{};if(body.error&&typeof body.error==='object'&&body.error.message)return body.error.message;return body.message||fallback;}
function say(message){const target=$('skills-message');if(target)target.textContent=message;}
function state(message){const target=$('state');if(target)target.textContent=message;}
function show(id,message){const node=$(id);node.textContent=message;node.hidden=false;}
/* a refused proof names only the factor the account has; both is the words for both */
function refusedProofWords(f,nothing){const once=' (an authenticator code works once, so wait for the next one). Make sure your authenticator shows the code for ForgeCommand and this device\'s clock is right';return f.password&&!f.code?'That password was not accepted. '+nothing+', and you are still signed in. Check it and try again.':f.code&&!f.password?'That code was not accepted. '+nothing+', and you are still signed in. Check it and try again'+once+'.':'That password or code was not accepted. '+nothing+', and you are still signed in. Check them and try again'+once+'.';}
function hide(id){const node=$(id);node.textContent='';node.hidden=true;}
function button(label,kind,handler){const result=el('button',kind||'',label);result.type='button';result.addEventListener('click',()=>handler(result));return result;}

/* ---- the two steps of every change: the controller's preview (no secret ever goes in it), then the change bound to it ---- */
async function preview(intent,target,params){
  const query='/api/v1/admin/preview?type='+encodeURIComponent(intent)+'&target='+encodeURIComponent(target)+'&params='+encodeURIComponent(JSON.stringify(params));
  return get(query);
}
function version(){return S.registry&&typeof S.registry.version==='number'?S.registry.version:0;}

/* ---- the confirm sheet (with the step-up fields when the controller says the change needs them) ---- */
async function review(spec){
  if(S.busy)return;
  const trigger=document.activeElement||null;      /* (FC-37.6a: the button that was used; the sheet gives focus back to it) */
  clearSheetFields();
  let result;
  try{result=await preview(spec.intent,spec.target,spec.params);}
  catch(error){say(error&&error.message&&(error.timedOut||error.noShell)?'The controller did not answer in time, so the change could not be checked. Nothing was sent. Try again in a moment.':'The controller could not be reached, so the change could not be checked. Nothing was sent.');return;}
  if(result.status===401&&!(window.ForgeAnswer&&window.ForgeAnswer.notController(result))){state('Your sign-in ended. Sign in again.');return;}
  if(result.status!==200){say(messageOf(result,'The controller could not prepare this change, so nothing was done.'));return;}
  const shown=result.body.preview||{};
  S.sheet={spec:spec,trigger:trigger,digest:result.body.precondition_digest,needsProof:!!(shown.step_up&&shown.step_up.required),blocked:shown.blocked||null};
  $('confirm-title').textContent=spec.title;
  $('confirm-intro').textContent=spec.intro||'';
  const list=$('confirm-changes');list.replaceChildren();
  (shown.changes||[]).forEach(line=>list.append(el('li','',line)));
  (shown.warnings||[]).forEach(line=>list.append(el('li','warning',line)));
  if(S.sheet.blocked)show('confirm-blocked',S.sheet.blocked);else hide('confirm-blocked');
  $('confirm-wide-wrap').hidden=!spec.widenChoice;
  $('stepup-form').hidden=!S.sheet.needsProof;
  const hasPassword=!!(S.account&&S.account.password&&S.account.password.set);
  const hasCode=!!(S.account&&S.account.authenticator==='active');
  $('stepup-password').hidden=!hasPassword;$('stepup-password-label').hidden=!hasPassword;
  const passwordWrap=$('stepup-password').parentNode;if(passwordWrap&&passwordWrap.className==='pw')passwordWrap.hidden=!hasPassword;      /* (the show/hide button goes with its field) */
  $('stepup-code').hidden=!hasCode;$('stepup-code-label').hidden=!hasCode;
  S.sheet.factors={password:hasPassword,code:hasCode};
  if(S.sheet.needsProof&&!hasPassword&&!hasCode){show('confirm-error','Your account has no password or authenticator that this page can ask for, so it cannot confirm an approval from the web. Approve the script at the workstation command line (forgecommand skill approve-command), or turn on an authenticator on your account page.');}
  else hide('confirm-error');
  $('confirm-go').disabled=!!S.sheet.blocked||(S.sheet.needsProof&&!hasPassword&&!hasCode);
  $('confirm-sheet').hidden=false;modalOn($('confirm-sheet'),restore=>closeSheet(restore));$('confirm-title').focus();
}
function clearSheetFields(){
  $('stepup-password').value='';$('stepup-code').value='';
}
/* FC-37.6a (D-111): the shell's modal helper makes the sheet modal (the page behind is inert, Tab stays inside); without it the sheet works as it always did.
   The sheet now gives focus back to the button that opened it (it did not before); if a redraw has replaced that button, to the page's message line. */
function modalOn(box,close){const door=window.ForgeShell&&window.ForgeShell.modal;if(door)door.open(box,close);}
function modalOff(box){const door=window.ForgeShell&&window.ForgeShell.modal;if(door)door.close(box);}
function closeSheet(restore){
  const previous=S.sheet;clearSheetFields();$('confirm-sheet').hidden=true;modalOff($('confirm-sheet'));S.sheet=null;
  if(restore!==true||!previous)return;
  const trigger=previous.trigger;
  if(trigger&&typeof trigger.focus==='function'&&trigger.isConnected!==false)trigger.focus();
  else['skills-message','main'].some(id=>{const node=$(id);if(!node||typeof node.focus!=='function')return false;node.focus();return typeof node.isConnected!=='boolean'||document.activeElement===node;});      /* (the button was replaced by a redraw: the page's message line, or the page itself when that line is empty) */
}
async function confirm(){
  const sheet=S.sheet;if(!sheet||S.busy)return;
  S.busy=true;$('confirm-go').disabled=true;hide('confirm-error');
  try{
    const params=Object.assign({},sheet.spec.params);
    if(sheet.spec.widenChoice&&$('confirm-wide').checked)params.scope='deployment';
    if(sheet.needsProof){
      const body={purpose:sheet.spec.intent,target:sheet.spec.target};
      if(sheet.factors.password)body.password=$('stepup-password').value;
      if(sheet.factors.code)body.code=$('stepup-code').value.trim();
      const proved=await postStepUp(body);
      clearSheetFields();                                   /* the password and the code are gone from the page as soon as they are sent */
      if(proved.status===401&&!(window.ForgeAnswer&&window.ForgeAnswer.notController(proved))){show('confirm-error',refusedProofWords(sheet.factors,'Nothing was approved'));return;}
      if(proved.status===429){show('confirm-error',messageOf(proved,'Too many attempts failed, so the next ones wait. Try again in a little while.'));return;}
      if(proved.status!==200){show('confirm-error',messageOf(proved,'The confirmation was not accepted, so nothing was approved.'));return;}
      params.step_up=proved.body.step_up.proof;
    }
    const digest=sheet.digest;
    let digestNow=digest;
    if(params.scope!==sheet.spec.params.scope){const again=await preview(sheet.spec.intent,sheet.spec.target,Object.assign({},sheet.spec.params,{scope:params.scope}));if(again.status!==200){show('confirm-error',messageOf(again,'The controller could not prepare this change.'));return;}digestNow=again.body.precondition_digest;}
    const door=shell();
    const sent=await door.act.sendIntent(door.act.buildEnvelope(sheet.spec.intent,sheet.spec.target,params,digestNow,door.act.randomKey()));      /* (the shared builder: server time, and the same key again after an unknown outcome) */
    if(sent.body&&sent.body.idempotent_replay===true){if(S.sheet===sheet)closeSheet(true);say(sent.body.message);await load();return;}      /* (R1) an answer from the record of an earlier request: said as that, and the page read again */
    if(sent.status===200&&sent.body.outcome==='SUCCEEDED'){if(S.sheet===sheet)closeSheet(true);say(sheet.spec.done||'Done.');await load();return;}
    if(sent.status===412){if(S.sheet===sheet)closeSheet(true);say('This changed while you were looking. It was reloaded; try again.');await load();return;}
    show('confirm-error',messageOf(sent,'The request was not accepted (status '+sent.status+'). Nothing was changed.'));
  }catch(error){show('confirm-error',error&&error.timedOut?error.message:(error&&error.noShell)?error.message:'The controller did not answer, so it is not known whether this was done. Look at the page (select Refresh) before you send it again.');}
  finally{S.busy=false;if(S.sheet)$('confirm-go').disabled=!!S.sheet.blocked;}
}

/* ---- what this reader is offered ---- */
/* The registry read carries ``reader``: facts about this reader only.  The page offers a change only where the controller would accept it, and says what to do where something is missing; the controller
   judges every change again.  A read without ``reader`` limits nothing.  D-052: a project's item with no stored key is an administrator account's only through its admin session (``own_edit``, when the
   controller sends it, is its word that this project needs none).  D-086: a stored key or a script approval needs no session, only the edit level on the item's project. */
const DEVICE_WORDS='This device is read-only, so nothing here can be changed from it. Use a full device of your account.';
function reader(){return (S.registry&&S.registry.reader)||null;}
function readOnly(){const facts=reader();return !!facts&&facts.can_send!==true;}
function projectOf(scope){return typeof scope==='string'&&scope.indexOf('project:')===0?scope.slice(8):'';}
/* What a change on an item of this scope still needs: '' nothing, 'device', 'edit' or 'session'.  ``need`` is 'project' (a project's item with no stored key), 'operator' (an item that names a key, or a
   script approval) or 'admin' (a starter, or an approval whose skill is no longer registered). */
function missing(need,scope){
  const facts=reader();if(!facts)return '';
  if(readOnly())return 'device';
  if(need==='admin')return facts.session_missing?'session':'';
  const project=projectOf(scope);if(!project)return '';
  const held=facts.projects&&Object.prototype.hasOwnProperty.call(facts.projects,project)?facts.projects[project]:null;
  if(!held||held.edit!==true)return 'edit';
  return need==='project'&&facts.session_missing&&held.own_edit!==true?'session':'';
}
function sessionWords(what){return 'To '+what+', start an admin session on the Admin page, then select Refresh.';}
function note(target,words){target.append(el('p','quiet',words));}
function deviceNote(target){if(readOnly())note(target,DEVICE_WORDS);}      /* (said once for each list: the device is the obstacle, whatever the account may do) */
function why(item,gap,editWords,what){if(gap==='edit')note(item,editWords);else if(gap==='session')note(item,sessionWords(what));}
function itemEditWords(scope){return 'You can see this but not change it. Changing it needs the edit level on '+projectOf(scope)+', or an administrator.';}

/* ---- rendering ---- */
/* FC-31.6e3a (D-124): the state pills, by exact match; anything else is neutral. The pill replaces the state word in the quiet line. */
const OFFER_PILL={passing:['ok','Fixtures passed'],none:['warn','Needs a fixture run'],not_passing:['warn','No current fixture pass']};
const SKILL_PILL={enabled:['ok','Enabled'],validated:['info','Validated'],registered:['','Not enabled'],disabled:['','Disabled']};
const APPROVAL_PILL={'active':['ok','Active'],'stale: the package changed':['warn','Package changed'],'stale: the skill is not registered':['warn','Skill not registered']};
/* FC-31.6f2 (D-127): ids and digests behind Technical details, below a rule, last in the item.  The shell keeps one details node per key, so a redraw keeps it open; without the helper the rule is empty (FC-31.6f4). */
function techBlock(key,rows){
  const wrap=el('div','tech-rule'),door=window.ForgeShell,fixed=rows.map(pair=>[pair[0],pair[1]===null||pair[1]===undefined||String(pair[1]).trim()===''?'Not recorded':String(pair[1])]);
  if(door&&typeof door.techDetails==='function')wrap.append(door.techDetails(key,fixed));
  return wrap;
}
function pick(table,value){return typeof value==='string'&&Object.prototype.hasOwnProperty.call(table,value)?table[value]:['','State not recognized'];}
function head(title,table,value){const row=el('div','pill-head');const found=pick(table,value);row.append(el('h3','',title),window.ForgeShell.pill(found[0],found[1]));return row;}
const STATUS={registered:'registered, not enabled',validated:'validated',enabled:'enabled',disabled:'disabled'};
/* FC-45c (D9, S8): a starter skill shipped with ForgeCommand.  It is off until an administrator turns it on, and turning it on needs a choice that is never preselected: the whole installation, or one project.
   The page decides nothing: the button opens the same preview and confirm sheet as every other change (skills.add_starter), and the controller judges it again when it is sent.  There is no Dismiss for a starter. */
const STARTER_BADGE=['','Off'];
function starterTarget(pick){return pick.who==='deployment'?'deployment':pick.who==='project'&&pick.project?'project:'+pick.project:'';}
function starterCard(offer){
  const item=el('div','item starter'),row=el('div','pill-head');
  row.append(el('h3','',offer.name||offer.id),window.ForgeShell.pill(STARTER_BADGE[0],STARTER_BADGE[1]));item.append(row);
  item.append(el('p','quiet','Starter skill · from ForgeCommand'));
  if(offer.description)item.append(el('p','',offer.description));
  const plain=typeof offer.words==='string'&&offer.words.indexOf('Written by the ForgeCommand team')===0;
  if(offer.words&&!(plain&&!offer.can_enable))item.append(el('p',offer.can_enable?'quiet':'',offer.words));
  const gap=offer.can_enable?missing('admin'):'';
  if(!offer.can_enable){
    if(plain||!offer.words)item.append(el('p','quiet','An administrator can turn this on.'));
  }else if(gap){why(item,gap,'','turn this on');}
  else{
    const pick=S.picks[offer.id]||(S.picks[offer.id]={who:'',project:''});
    const go=button('Turn on','',()=>{const to=starterTarget(pick);if(!to)return;review({intent:'skills.add_starter',target:offer.id,params:{based_on:version(),target:to},title:'Turn on '+(offer.name||offer.id),
      intro:to==='deployment'?'Turning it on gives it to every agent task in this installation. It grants no permission.':'Turning it on gives it to agent tasks in the project '+pick.project+' only. It grants no permission.',done:'The skill '+(offer.name||offer.id)+' is on.'});});
    const sync=()=>{go.disabled=!starterTarget(pick);};
    const choose=el('label','','Give it to: ');choose.setAttribute('for','starter-who-'+offer.id);
    const who=el('select','');who.id='starter-who-'+offer.id;
    [['','Choose…'],['deployment','The whole installation'],['project','One project']].forEach(pair=>{const option=el('option','',pair[1]);option.value=pair[0];who.append(option);});
    who.value=pick.who;item.append(choose,who);
    const projectLabel=el('label','','Project: ');projectLabel.setAttribute('for','starter-project-'+offer.id);
    const project=el('select','');project.id='starter-project-'+offer.id;
    const none=el('option','','Choose a project…');none.value='';project.append(none);
    (S.repos||[]).forEach(name=>{const option=el('option','',name);option.value=name;project.append(option);});
    project.value=pick.project;
    const showProject=()=>{projectLabel.hidden=project.hidden=pick.who!=='project';};
    who.addEventListener('change',()=>{pick.who=who.value;if(pick.who!=='project')pick.project='';showProject();sync();});
    project.addEventListener('change',()=>{pick.project=project.value;sync();});
    item.append(projectLabel,project);showProject();
    if(pick.who==='project'&&!(S.repos&&S.repos.length))item.append(el('p','quiet','No project could be listed, so only the whole installation can be chosen.'));
    const actions=el('div','buttons');actions.append(go);item.append(actions);sync();
  }
  item.append(techBlock('skills:starter:'+offer.id,[['Skill id',offer.id],['Version',offer.version]]));
  return item;
}
function renderOffers(){
  const target=$('offers');target.replaceChildren();
  const data=S.offers;
  if(!data){target.append(el('p','empty','The offers could not be read.'));return;}
  deviceNote(target);
  if(!data.offers.length){target.append(el('p','empty',data.words||'No agent-created skill is waiting.'));return;}
  data.offers.forEach(offer=>{
    if(offer.kind==='starter'){target.append(starterCard(offer));return;}
    const item=el('div','item');
    item.append(head(offer.name||offer.id,OFFER_PILL,offer.evidence&&offer.evidence.state));
    item.append(el('p','quiet',(offer.installation_wide?'Installation-wide':'Limited to '+String(offer.scope).replace('project:','the project '))+' · '+(STATUS[offer.status]||offer.status)));
    const checks=offer.validation.state==='passed'?'Its checks passed.':offer.validation.state==='failed'?'Some of its checks did not pass: '+offer.validation.checks.filter(c=>c.verdict!=='PASS').map(c=>c.words||c.adapter_kind).join(' '):'It has not been checked yet.';
    item.append(el('p','',checks));
    item.append(el('p',offer.can_enable?'':'quiet',offer.words));
    const runs=offer.evidence.runs||[],passing=run=>run.result==='PASS'&&run.current===true;      /* a run that failed or is not for this package stays visible: it may be the only place a failure is stated */
    runs.filter(run=>!passing(run)).forEach(run=>item.append(el('p','quiet','Fixture '+run.fixture+' · '+run.adapter_kind+' · '+run.result+' · '+run.when+(run.current?'':' · not for this package'))));
    const gap=missing('project',offer.scope);
    if(gap)why(item,gap,'Enabling it needs the edit level on '+projectOf(offer.scope)+', or an administrator.','enable this skill here');
    else{
      const row=el('div','buttons');
      const enable=button('Enable','',()=>review({intent:'skills.change',target:offer.id,params:{based_on:version(),status:'enabled'},title:'Enable '+offer.id,intro:'Enabling lets steps be given this skill where it is assigned.',widenChoice:true,done:'The skill '+offer.id+' is enabled.'}));
      enable.disabled=!offer.can_enable;row.append(enable);
      item.append(row);
    }
    item.append(techBlock('skills:offer:'+offer.id,[['Skill id',offer.id],['Package',offer.package]].concat(runs.filter(passing).map(run=>['Fixture '+run.fixture,run.adapter_kind+' · '+run.when]))));
    target.append(item);
  });
}
function renderSkills(){
  const target=$('skills');target.replaceChildren();
  const skills=(S.registry&&S.registry.skills)||[];
  deviceNote(target);
  if(!skills.length)target.append(el('p','empty','No skills are registered.'));
  skills.forEach(skill=>{
    const item=el('div','item');
    item.append(head(skill.name||skill.id,SKILL_PILL,skill.status));
    item.append(el('p','quiet',(skill.scope_words||skill.scope)+' · from '+(skill.origin||'unknown')));
    const gap=missing('project',skill.scope);
    if(gap)why(item,gap,itemEditWords(skill.scope),'change this skill');
    else{
      const row=el('div','buttons');
      if(skill.status==='enabled')row.append(button('Disable','secondary',()=>review({intent:'skills.change',target:skill.id,params:{based_on:version(),status:'disabled'},title:'Disable '+skill.id,done:'The skill '+skill.id+' is disabled.'})));
      else if(skill.origin!=='agent-created')row.append(button('Enable','',()=>review({intent:'skills.change',target:skill.id,params:{based_on:version(),status:'enabled'},title:'Enable '+skill.id,done:'The skill '+skill.id+' is enabled.'})));
      row.append(button('Remove','secondary',()=>review({intent:'skills.remove',target:skill.id,params:{based_on:version()},title:'Remove '+skill.id,done:'The skill '+skill.id+' was removed.'})));
      item.append(row);
    }
    item.append(techBlock('skills:skill:'+skill.id,[['Skill id',skill.id],['Package',skill.package]]));
    target.append(item);
  });
  /* Adding a skill from a file: the controller's own sentence where this sign-in may not upload one (the read-only device has said its own above). */
  const facts=reader(),noUpload=facts&&!readOnly()&&facts.upload_refusal?String(facts.upload_refusal):'';
  if(noUpload)note(target,noUpload);
  $('add-open').hidden=readOnly()||!!noUpload;
}
/* A script approval is offered only for a skill this reader may approve; the form goes when that leaves none. */
function approvable(){return ((S.registry&&S.registry.skills)||[]).filter(skill=>!missing('operator',skill.scope));}
function renderApproveForm(target){
  const skills=(S.registry&&S.registry.skills)||[],offered=approvable();
  const select=$('approve-skill');select.replaceChildren();
  offered.forEach(skill=>{const option=el('option','',skill.id);option.value=skill.id;select.append(option);});
  $('approve-form').hidden=readOnly()||(skills.length>0&&!offered.length);
  if(readOnly()||offered.length===skills.length)return;
  note(target,offered.length?'The list below leaves out skills limited to a project you cannot edit. To approve a script of one, ask for the edit level on its project, or ask an administrator.'
    :'To approve a script of a skill listed here, ask for the edit level on its project, or ask an administrator.');
}
function renderApprovals(){
  const target=$('approvals');target.replaceChildren();
  const list=(S.registry&&S.registry.command_approvals)||[];
  deviceNote(target);
  if(!list.length)target.append(el('p','empty','No script is approved.'));
  list.forEach(entry=>{
    const item=el('div','item');
    item.append(head(entry.skill+': '+entry.asset,APPROVAL_PILL,entry.status));
    item.append(el('p','quiet','Approved by '+entry.approved_by));
    item.append(el('p','',(entry.arguments||[]).join(' | ')));
    const skill=((S.registry&&S.registry.skills)||[]).find(one=>one.id===entry.skill);
    const gap=skill?missing('operator',skill.scope):missing('admin');
    if(gap)why(item,gap,'Revoking it needs the edit level on '+projectOf(skill&&skill.scope)+', or an administrator.','revoke this approval');
    else{
      const row=el('div','buttons');
      row.append(button('Revoke','secondary',()=>review({intent:'skills.revoke_command',target:entry.skill,params:{based_on:version(),approval:entry.id},title:'Revoke the approval of '+entry.asset,done:'The approval was revoked.'})));
      item.append(row);
    }
    item.append(techBlock('skills:approval:'+entry.id,[['Approval id',entry.id]]));
    target.append(item);
  });
  renderApproveForm(target);
}
function renderConnections(){
  const target=$('connections-list');target.replaceChildren();
  const list=(S.registry&&S.registry.connections)||[];
  deviceNote(target);
  $('connection-form').hidden=readOnly();      /* (a connection added here is for the whole installation: any operator's, from a device that can send changes) */
  if(!list.length)target.append(el('p','empty','No tool connections are registered.'));
  list.forEach(connection=>{
    const item=el('div','item');
    item.append(head(connection.name||connection.id,SKILL_PILL,connection.status));
    item.append(el('p','quiet',(connection.scope_words||connection.scope)+' · '+connection.kind_words+(connection.host?' at '+connection.host:'')+(connection.has_key?' · uses a stored key':'')));
    if(connection.declared_count)item.append(el('p','quiet',connection.declared_count+(connection.declared_count===1?' accepted tool':' accepted tools')+', '+(connection.marked_count||0)+' marked read-only. Only an administrator can mark a tool as read-only.'));
    const gap=missing(connection.has_key?'operator':'project',connection.scope);
    if(gap)why(item,gap,itemEditWords(connection.scope),'change this connection');
    else{
      const row=el('div','buttons');
      row.append(button(connection.status==='enabled'?'Disable':'Enable','secondary',()=>review({intent:'mcp.change',target:connection.id,params:{based_on:version(),status:connection.status==='enabled'?'disabled':'enabled'},title:(connection.status==='enabled'?'Disable ':'Enable ')+connection.id,done:'The connection was changed.'})));
      row.append(button('Remove','secondary',()=>review({intent:'mcp.remove',target:connection.id,params:{based_on:version()},title:'Remove '+connection.id,done:'The connection was removed.'})));
      item.append(row);
    }
    item.append(techBlock('skills:connection:'+connection.id,[['Connection id',connection.id]]));
    target.append(item);
  });
}
/* FC-31.6n: the note below the key picker; for a reader who can use Admin it points to Admin's stored-keys card, for others it keeps the plain words */
function renderKeyNote(){
  const keys=(S.keys&&S.keys.keys)||[],door=window.ForgeShell,session=door&&typeof door.session==='function'?door.session():null;
  const admin=!!(session&&session.admin_page&&session.admin_page.available===true),note=$('conn-key-note');
  note.replaceChildren();
  if(keys.length){note.append('A key is sent only to its allowed hosts, and its value is never shown. An administrator stores keys.');}
  else note.append('No stored key is available. An administrator stores keys (forgecommand secrets add).');
  if(admin){const link=el('a','','Store one on the Admin page');link.setAttribute('href','/admin#card-keys');note.append(' ',link);}
}
function renderKeys(){
  const select=$('conn-key');select.replaceChildren();
  const none=el('option','','No key');none.value='';select.append(none);
  const keys=(S.keys&&S.keys.keys)||[];
  keys.forEach(key=>{const option=el('option','',key.name+': allowed for '+(key.hosts||[]).join(', '));option.value=key.name;select.append(option);});
  renderKeyNote();
}
/* FC-31.6f2 (D-127): each list is rebuilt with replaceChildren, which detaches a focused Technical details summary; the shell reads focus first and puts it back on the same node, as the summary is kept per key. */
if(window.ForgeShell&&typeof window.ForgeShell.onHealth==='function')window.ForgeShell.onHealth(()=>{if($('conn-key-note'))renderKeyNote();});   /* (the session arrives with the shell's first cycle, after the page's own first draw) */
function renderAll(){
  const door=window.ForgeShell,hold=door&&typeof door.holdFocus==='function'?door.holdFocus:()=>()=>{};
  const backs=['offers','skills','approvals','connections-list'].map(id=>hold($(id)));
  renderOffers();renderSkills();renderApprovals();renderConnections();renderKeys();
  backs.forEach(back=>back(['refresh','main']));
  $('skills-sections').hidden=false;
}

/* ---- the forms ---- */
function templatesOf(text){return String(text).split('\n').map(line=>line.trim()).filter(Boolean).map(line=>line.split(/\s+/));}
function approveSubmit(event){
  event.preventDefault();hide('approve-error');
  const skill=$('approve-skill').value,asset=$('approve-asset').value.trim(),shapes=templatesOf($('approve-arguments').value);
  if(!skill||!asset||!shapes.length){show('approve-error','Choose the skill, the script path and at least one argument shape (for example {path}).');return;}
  const params={based_on:version(),asset:asset,arguments:shapes};
  const note=$('approve-note').value.trim();if(note)params.note=note;
  review({intent:'skills.approve_command',target:skill,params:params,title:'Approve the script '+asset,intro:'Approving lets an agent run this exact script of this exact package in a sandbox with no network.',done:'The script was approved.'});
}
function connectionSubmit(event){
  event.preventDefault();hide('conn-error');
  const id=$('conn-id').value.trim(),name=$('conn-name').value.trim(),url=$('conn-url').value.trim(),key=$('conn-key').value;
  if(!id||!name||!url){show('conn-error','Give the id, the name and the address.');return;}
  const params={based_on:version(),name:name,kind:'external-http',url:url,scope:'deployment'};
  if(key)params.auth_key=key;
  review({intent:'mcp.add',target:id,params:params,title:'Add the tool connection '+id,intro:'The connection is available to the whole installation. A stored key is sent only to its allowed hosts.',done:'The connection '+id+' was added.'});
}

/* ---- loading ---- */
/* FC-31.6e2c (D-170): a failed read, whole or in part, is told to the shell (markFailed) so the header never says "Updated" over it; the shell's ticker below reads again only while the last read failed */
function shellDoor(name){const door=window.ForgeShell;if(door&&typeof door[name]==='function')door[name]();}
async function load(){
  S.lastRead=false;S.reading=true;
  try{
    const registry=await get('/api/v1/skills/registry');
    const inFront=result=>!!(window.ForgeAnswer&&window.ForgeAnswer.notController(result));      /* (R22-READ-REFUSALS) */
    if(inFront(registry)){shellDoor('markFailed');state(registry.body.message);return false;}
    if(registry.status===401){shellDoor('markFailed');$('skills-sections').hidden=true;$('token-panel').hidden=false;state('Sign in to see the skills and tools.');return false;}
    if(registry.status===403){shellDoor('markFailed');$('skills-sections').hidden=true;$('denied-panel').hidden=false;state('This page is for operators.');return false;}
    if(registry.status!==200){shellDoor('markFailed');$('skills-sections').hidden=true;state(messageOf(registry,'The controller refused to show the skills and tools.'));return false;}
    S.registry=registry.body;
    const [offers,keys,account,repos]=await Promise.all([get('/api/v1/skills/offers'),get('/api/v1/keys/names'),get('/api/v1/account'),get('/api/v1/repositories?limit=50')]);
    S.repos=repos.status===200&&Array.isArray(repos.body.data)?repos.body.data.map(row=>String(row.repository_id)):null;      /* (the projects this reader may read; a failed read only leaves the project choice empty) */
    S.offers=offers.status===200?offers.body:null;S.keys=keys.status===200?keys.body:null;S.account=account.status===200?account.body:null;
    $('token-panel').hidden=true;$('denied-panel').hidden=true;
    const hasPassword=!!(S.account&&S.account.password&&S.account.password.set),hasCode=!!(S.account&&S.account.authenticator==='active');      /* (an account that was not read, or one with both, keeps the words the page loads with) */
    $('approve-factor-words').textContent=hasPassword&&!hasCode?'your password':hasCode&&!hasPassword?'your authenticator code':'your password or authenticator code';
    const refused=[offers,keys,account,repos].find(inFront);
    state(refused?refused.body.message:'');
    renderAll();
    if(S.offers===null||S.keys===null||S.account===null){shellDoor('markFailed');return false;}
    S.lastRead=true;shellDoor('markUpdated');
    return true;
  }catch(error){shellDoor('markFailed');state('The controller did not answer. Select Refresh to try again.');return false;}
  finally{S.reading=false;}
}
/* ---- PX-1e: add a one-file skill from the app.  The file is staged (POST /api/v1/uploads, purpose skills.add) only when Review is selected, then previewed; Confirm sends skills.add with the upload and the plan digest. A refused confirm keeps the staged file, so a retry reuses it.
   ADD_MODES is the one switch point: a folder mode can be added later as another entry. ---- */
const ADD_MODES={file:{accept:'.md',purpose:'skills.add',stage:async file=>{
  const door=shell(),response=await door.net.request('credential','/api/v1/uploads',{method:'POST',credentials:'omit',cache:'no-store',headers:door.headers({'Content-Type':'application/octet-stream','X-ForgeCommand-Upload-Purpose':'skills.add','X-ForgeCommand-Upload-Name':encodeURIComponent(String(file.name||'SKILL.md')).slice(0,200)}),body:file});
  door.act.noteServerTime(response);
  const result=await reply(response);
  if(result.status!==200||!result.body.upload_id)throw new Error(messageOf(result,'The file was not accepted (status '+result.status+'). Nothing was changed.'));
  return result.body;}}};
const ADD_MODE='file';
const A={file:null,staged:null,plan:null,trigger:null,leftOut:null};
function addError(message){if(message)show('add-error',message);else hide('add-error');}
function addReset(){A.plan=null;$('add-preview').hidden=true;$('add-go').disabled=true;$('add-facts').replaceChildren();$('add-excerpt').textContent='';addError('');}
function addOpen(){
  A.trigger=document.activeElement||null;A.file=null;A.staged=null;$('add-form').reset();addReset();
  const scope=$('add-scope');scope.replaceChildren();
  const wide=el('option','','The whole installation');wide.value='deployment';scope.append(wide);
  const gaps=[];      /* (only projects this reader may add a skill to are listed; one sentence says what the others need) */
  (S.repos||[]).forEach(id=>{const gap=missing('project','project:'+id);if(gap){gaps.push(gap);return;}const one=el('option','','Only the project '+id);one.value='project:'+id;scope.append(one);});
  if(!A.leftOut){A.leftOut=el('p','quiet');$('add-form').append(A.leftOut);}
  A.leftOut.textContent=gaps.includes('session')?sessionWords('add a skill for a project that is not in the list'):gaps.length?'A project you cannot edit is not in the list. To add a skill for it, ask for the edit level on it, or ask an administrator.':'';
  A.leftOut.hidden=!gaps.length;
  $('add-sheet').hidden=false;modalOn($('add-sheet'),restore=>addClose(restore));$('add-title').focus();
}
function addClose(restore){
  $('add-sheet').hidden=true;modalOff($('add-sheet'));A.plan=null;
  if(restore!==false&&A.trigger&&typeof A.trigger.focus==='function'&&A.trigger.isConnected!==false)A.trigger.focus();
}
async function addReview(event){
  event.preventDefault();if(S.busy)return;addReset();
  const file=$('add-file').files&&$('add-file').files[0],id=$('add-id').value.trim(),name=$('add-name').value.trim();
  if(!file){addError('Choose the skill file first.');return;}
  if(!id||!name){addError('Give the short id and the name.');return;}
  S.busy=true;$('add-review').disabled=true;
  try{
    if(A.file!==file||!A.staged){A.staged=null;A.staged=await ADD_MODES[ADD_MODE].stage(file);A.file=file;}      /* (a retry reuses the staged file) */
    const params={based_on:version(),name:name,provenance:{kind:'imported-file',ref:String(file.name||'SKILL.md').slice(0,120)},scope:$('add-scope').value,upload_id:A.staged.upload_id,upload_sha256:A.staged.sha256};
    const result=await preview('skills.add',id,params);
    if(result.status===401&&!(window.ForgeAnswer&&window.ForgeAnswer.notController(result))){addError('Your sign-in ended. Sign in again.');return;}
    if(result.status!==200){addError(messageOf(result,'The controller could not prepare this change, so nothing was done.'));return;}
    const shown=result.body.preview||{},pack=shown.package||{},up=shown.upload||{};
    const facts=$('add-facts');
    [['File',(up.name||file.name)+' ('+(up.size!==undefined?up.size:file.size)+' bytes)'],['It would be added as',id+' ('+name+')'],['Package digest (would be)',pack.digest||'Not recorded']].forEach(row=>facts.append(el('li','',row[0]+': '+row[1])));
    (shown.changes||[]).forEach(line=>facts.append(el('li','',line)));
    (shown.warnings||[]).forEach(line=>facts.append(el('li','warning',line)));
    $('add-excerpt').textContent=(pack.excerpt||[]).join('\n');
    $('add-preview').hidden=false;
    if(shown.blocked){addError(shown.blocked);return;}
    A.plan={id:id,params:params,digest:result.body.precondition_digest,plan:shown.plan_digest,label:shown.confirm_label};
    if(!A.plan.plan){A.plan=null;addError('The controller gave no plan to confirm. Nothing was changed.');return;}
    $('add-go').textContent=shown.confirm_label||'Confirm';$('add-go').disabled=false;
  }catch(error){addError(error&&error.message?error.message:'The controller did not answer, so nothing was sent.');}
  finally{S.busy=false;$('add-review').disabled=false;}
}
async function addConfirm(){
  const plan=A.plan;if(!plan||S.busy)return;
  S.busy=true;$('add-go').disabled=true;addError('');
  try{
    const door=shell();
    const sent=await door.act.sendIntent(door.act.buildEnvelope('skills.add',plan.id,Object.assign({},plan.params,{plan_digest:plan.plan}),plan.digest,door.act.randomKey()));
    if(sent.body&&sent.body.idempotent_replay===true){addClose(true);say(sent.body.message);await load();return;}      /* (an answer from the record of an earlier request: said as that, and the page read again) */
    if(sent.status===200&&sent.body.outcome==='SUCCEEDED'){addClose(true);say('The skill '+plan.id+' was added.');await load();return;}
    if(sent.status===412){addClose(true);say('This changed while you were looking. It was reloaded; try again.');await load();return;}
    addError(messageOf(sent,'The request was not accepted (status '+sent.status+'). Nothing was changed.'));plan&&(A.plan=plan);$('add-go').disabled=false;      /* (a refused confirm keeps the staged file for a retry) */
  }catch(error){addError(error&&error.timedOut?error.message:'The controller did not answer, so it is not known whether this was done. Select Refresh to look before you send it again.');}
  finally{S.busy=false;}
}
$('add-file').accept=ADD_MODES[ADD_MODE].accept;
{const box=$('add-preview').style||{},code=$('add-excerpt').style||{};box.overflowWrap='anywhere';box.minInlineSize='0';code.whiteSpace='pre-wrap';code.overflowWrap='anywhere';}      /* (long digests and lines wrap at phone width) */
$('add-open').addEventListener('click',addOpen);
$('add-form').addEventListener('submit',addReview);
$('add-go').addEventListener('click',addConfirm);
$('add-cancel').addEventListener('click',()=>addClose(true));
$('add-sheet').addEventListener('keydown',event=>{if(event.key==='Escape'){event.preventDefault();addClose(true);}});
['add-file','add-id','add-name','add-scope'].forEach(id=>$(id).addEventListener('change',addReset));
$('approve-form').addEventListener('submit',approveSubmit);
$('connection-form').addEventListener('submit',connectionSubmit);
$('confirm-go').addEventListener('click',confirm);
$('confirm-cancel').addEventListener('click',()=>closeSheet(true));
$('confirm-sheet').addEventListener('keydown',event=>{if(event.key==='Escape'){event.preventDefault();closeSheet(true);}});
const refresh=$('refresh');if(refresh)refresh.addEventListener('click',()=>{load();});
load();
{const door=window.ForgeShell;if(door&&typeof door.onTick==='function')door.onTick(()=>S.lastRead||S.reading?true:load());}      /* retrying is true: read again only while the last read failed */
})();
