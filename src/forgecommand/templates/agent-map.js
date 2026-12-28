'use strict';
/* FC-22.2 (D-063), FC-22.3 (D-064) and FC-22.4 (D-067): the Agent Map page.
   It draws GET /api/v1/agent-map as an interactive map: nodes and edges, a hover summary, a detail panel, filters, pan, zoom, fit and drag. Arranging it changes no work.
   It sends the two layout intents (ui.layout.save, ui.layout.reset), which remember where this person put the nodes, and, only after a confirmation sheet, the intents of the work actions:
   request.direction (Steer), task.hold, task.release_hold, task.cancel (Cancel the task), task.retry_with_directions (Respond) and changeset.stop (Stop the set), each with the attempt the node stands for.
   The controller decides everything again: it checks the person's access, the precondition digest and that the attempt is still current. The page only offers an action when the shell says the
   sign-in may send it and the node's evidence fits it.
   Every piece of text from the read model is set as text (textContent), never as markup, and nothing is built from a string of HTML. The automatic layout is plain JavaScript and
   deterministic: columns by kind, one barycentre pass against the previous column to reduce crossings, ties broken by id. Saved positions override it for the nodes they name.
   FC-22.4: the controller decides each node's condition (node.condition, from the closed set in CONDITIONS) and the words for it (node.condition_words); this page only draws them. A condition is never
   shown by colour alone: each has its own glyph in the badge, a ring or outline that differs in shape, and the words under the node. A corrected plan is a separate badge (node.badge) in words.
   FC-33.3 (D-109): every node is a card (a rounded rectangle with a kind icon, the name, a neutral kind word and a status line with its own icon). The page asks for schema 1.1 of the map, in which the
   controller itself says which agents are DISCONNECTED; those are hidden until the person chooses Show disconnected, and the count is always shown. The Controller card is drawn by this page from the
   state the safety bar already reads; it is not in the map answer, cannot be moved, selected or saved, and its lines to the agents are only drawing. Every size and edge end below comes from a card's
   measured rectangle. */
(function(){
const $=id=>document.getElementById(id);
const NS='http://www.w3.org/2000/svg';
const ANON='a task in a project not shared with you';
const PAGE='agent-map';
const POLL_MS=10000,MAX_POLL_MS=60000,SAVE_WAIT_MS=2000,K_MIN=0.25,K_MAX=4,DRAG_SLOP=4,MAX_POSITIONS=600,MAX_SINCE_DAYS=89;
const SCHEMA='1.2';      /* FC-33.3 and P10-01: the page asks for the answer that carries DISCONNECTED and NO_ACTIVITY; a client that does not ask gets 1.0, unchanged */
const NUDGE_STEP=16,NUDGE_BIG=64,NUDGE_ANNOUNCE_EVERY=5,NUDGE_PAUSE_MS=1500;
const COLUMN_OF={connection:0,capability:0,request:1,work_set:1,plan:2,task:3,attempt:4,machine:5};
/* the card: 240 wide; its height is its content (a status line wraps to at most two lines, then ends in an ellipsis); a card of a task you may not read is a smaller plain card. Positions are card centres. */
const CARD_W=240,CARD_H=88,LINE_H=15,ANON_W=190,ANON_H=53,TEXT_X=48,STATUS_X=68,NAME_ROOM=6,MENU_IN=8,MENU_EDGE=4,SIDE_PAD=14,TAG_ROOM=10,CLEAR=4,STUB_LENGTH=44;
const COL_WIDTH=310,ROW_HEIGHT=140,MARGIN_X=150,MARGIN_Y=250,CONTROLLER_Y=70,STEP=70,MAX_STEPS=80;
const AGENT_KINDS=/^(connection|capability|machine)$/;
const KIND_WORDS={connection:'Configured agent (job connection)',capability:'Configured agent (worker capability)',machine:'Machine',request:'Request',plan:'Plan',task:'Task',work_set:'Set of work',attempt:'Attempt'};
const SUBTITLES={connection:'Agent · job connection',capability:'Agent · worker capability',machine:'Machine',request:'Request',plan:'Plan',task:'Task',work_set:'Set of work',attempt:'Attempt'};      /* (neutral kind words only: a model or a vendor is in the detail panel, never on a card) */
const EDGE_WORDS={request_plan:'made the plan',plan_task:'has the task',depends_on:'waits for',planned_by:'wrote',task_attempt:'has the attempt',runs_on:'runs on',uses:'uses',reviewed_by:'reviewed',set_task:'has the task'};      /* each reads from the node the line starts at to the node it ends at: planned_by and reviewed_by start at the job */
const SAFE_LINK=/^(\/review\/rq-[0-9a-f]{16}|\/work#needs-heading|\/work\/pj-[0-9a-f]{16}\/m-[0-9a-f]{16})$/;
const IDENTITY=[['repository_id','Project'],['request_id','Request'],['plan_id','Plan'],['set_id','Set of work'],['group_id','Group'],['attempt_id','Attempt'],['attempt_number','Attempt number'],
  ['dispatch_id','Dispatch'],['lease_id','Lease'],['worker_id','Worker'],['model_identity','Model'],['adapter_kind','Kind of tool'],['machine_id','Machine'],['capability_id','Capability'],
  ['endpoint_id','Endpoint'],['role','Job'],['connection_ids','Connections']];
const TIMES=[['created_at','Created'],['started_at','Started'],['updated_at','Last updated'],['completed_at','Completed'],['last_contact_at','Last contact'],['last_activity_at','Last activity']];
const HOVER_FIELDS=['repository_id','model_identity','adapter_kind','machine_id','capability_id','attempt_number'];
/* What each condition looks like when it is not colour: a glyph, a ring (a shape) and the words of the legend. The names, the glyphs and the words are the table of docs/agent-map-api.md (the state table)
   and docs/guides/agent-map.md (Color and Icon Mapping); the colours are theme tokens in agent-map.css, chosen by the class 'cond-<name>'. The controller decides which condition a node is in.
   FC-33.3: IDLE is green with a tick, BLOCKED is violet (its own colour, --state-blocked, used by no other state: P2-10) with a thick outline, and DISCONNECTED (schema 1.1) is a grey dashed outline with a plug; a condition with an icon is drawn as that shape. */
const CONDITIONS={
  RUNNING:{name:'Running',glyph:'▶',ring:'active',words:'A step is being worked on (blue, with a moving dashed ring).'},
  NO_ACTIVITY:{name:'No activity',glyph:'!',ring:null,means:'It is still running but has shown no sign of work for a while, so it may be stuck.',words:'No activity for a while - it may be stuck. Open the task and choose Cancel there to stop it. If Cancel is refused because the run has ended, an administrator can choose Declare the run ended (a red dashed outline with an exclamation mark).'},
  HOLD_REQUESTED:{name:'Hold requested',glyph:'‖',ring:'hold',words:'Hold requested: the running step finishes, nothing further starts (blue, with an amber ring and a pause mark).'},
  HELD:{name:'Held',glyph:'‖',ring:'hold',words:'Waiting: held by a person (gray, with an amber ring and a pause mark).'},
  BLOCKED:{name:'Blocked',glyph:'!',ring:null,means:'It cannot go on by itself and needs a person\'s help.',words:'Blocked: it cannot go on by itself and needs a person\'s help; the cause is shown (violet, a thick filled outline with an exclamation mark).'},
  STOP_REQUESTED:{name:'Stop requested',glyph:'!',ring:null,words:'Stop requested: not yet confirmed (a red dashed outline with an exclamation mark).'},
  STOP_UNCONFIRMED:{name:'Unable to confirm the stop',glyph:'?',ring:null,words:'Unable to confirm the stop: the worker has not been proven stopped (a red dotted outline with a question mark).'},
  STOPPED:{name:'Stopped',glyph:'!',ring:'stopped',means:'A person stopped it.',words:'Stopped: a person stopped it, and who stopped it when that is recorded (red, a filled outline inside a second ring).'},
  REVIEW_REQUIRED:{name:'Review required',glyph:'!',ring:'review',words:'Review required: a corrected plan is waiting for confirmation (orange, with a dashed ring and an exclamation mark).'},
  NEEDS_PERSON:{name:'Needs a person',glyph:'!',ring:'person',means:'It is waiting for your decision or approval.',words:'Needs a person: it is waiting for your decision or approval (orange, with a solid ring and an exclamation mark).'},
  APPROVED_NOT_PUBLISHED:{name:'Approved, not published',glyph:'☑',ring:'approved',words:'Approved by a person and waiting for publication, which is off in SHADOW mode, so nobody needs to act (green, with a checked box inside a solid ring).'},
  WAITING:{name:'Waiting',glyph:'…',ring:null,words:'Waiting for its turn or for a worker (a gray dotted outline).'},
  DONE:{name:'Done',glyph:'✓',ring:null,words:'Finished and accepted (green, with a check mark).'},
  FAILED:{name:'Failed',glyph:'×',ring:null,words:'Failed a controller check, with no recorded cause (red, with a cross).'},
  IDLE:{name:'Idle',glyph:'✓',ring:null,words:'A configured agent or machine with nothing running on it (green, with a check mark).'},
  ACTIVE_AGENT:{name:'In use',glyph:'▶',ring:'active',words:'A configured agent or machine with a step running on it (blue, with a moving dashed ring).'},
  UNAVAILABLE:{name:'Not available',glyph:'–',ring:null,words:'A configured agent that is unavailable, not known or not checked yet (a gray dashed outline; red while work in progress depends on it).'},
  DISCONNECTED:{name:'Disconnected',glyph:'plug',icon:'plug',ring:null,words:'An agent or machine that is not answering (a gray dashed outline with a plug). With no work in progress it is hidden unless you choose Show disconnected; while work in progress depends on it, it is always shown, in red.'},
  UNKNOWN:{name:'Not recognized',glyph:'?',ring:null,words:'State not recognized (gray, with a question mark).'}};
const CONDITION_ORDER=['RUNNING','NO_ACTIVITY','HOLD_REQUESTED','HELD','BLOCKED','STOP_REQUESTED','STOP_UNCONFIRMED','STOPPED','REVIEW_REQUIRED','NEEDS_PERSON','APPROVED_NOT_PUBLISHED','WAITING','DONE','FAILED','IDLE','ACTIVE_AGENT','UNAVAILABLE','DISCONNECTED','UNKNOWN'];
/* the Controller card (FC-33.3, S3 and S6): the state is worked out here from the same health answer the safety bar reads, with its own words; an answer that is missing or not understood is "Unknown", never a safe-sounding word.
   Precedence: emergency stop, then paused, then draining, then online. */
const CONTROLLER_STATES={
  EMERGENCY_STOP:{words:'Emergency stop',glyph:'!',cls:'ctl-stop'},
  PAUSED_DRAINING:{words:'Paused, workers draining',glyph:'‖',cls:'ctl-paused'},
  PAUSED:{words:'Paused',glyph:'‖',cls:'ctl-paused'},
  DRAINING:{words:'Draining',glyph:'‖',cls:'ctl-draining'},
  ONLINE:{words:'Online',glyph:'✓',cls:'ctl-online'},
  UNKNOWN:{words:'Unknown',glyph:'?',cls:'ctl-unknown'}};
const CONTROLLER_NAME='Controller',CONTROLLER_SUB='Owns the records';
const CONTROLLER_LINES=4;      /* its status line may carry the bar's "last known" words, so the card may be two lines taller; the place kept for it is always the tallest */
/* a corrected plan that waits for a person, is being prepared or ran out (node.badge): a small label in words beside the condition, never a colour alone */
const BADGES={REVIEW_REQUIRED:{text:'Review',words:'A corrected plan is waiting for confirmation.'},REPLANNING:{text:'Replanning',words:'A corrected plan is being prepared.'},
  PLAN_EXPIRED:{text:'Plan expired',words:'The corrected plan expired before it was confirmed (plans last 30 minutes).'}};
const STOP_STATES=/^(FAILED|STALLED|BLOCKED|BLOCKED_REMOTE_CONNECTIVITY|POLICY_BLOCKED|REMOTE_DIVERGENCE|CANCELED|CANCEL_REQUESTED|DISPATCH_FAILED|MACHINE_ABANDONED|REWORK|RESULT_REJECTED)$/;
const ENDED_STATES=/^(ACCEPTED|READY_FOR_MANUAL_PUBLICATION|FAILED|CANCELED)$/;
const RUNNING_STATES=/^(LEASED|RUNNING)$/;
const NO_RESPOND_STATES=/^(ACCEPTED|READY_FOR_MANUAL_PUBLICATION|CANCELED)$/;
const SET_ENDED=/^(CANCELLED|COMPLETE)$/;
const UNKNOWN_CAUSE_WORDS="The controller's records do not say why this task stopped, so it will not guess whether to re-plan it or retry it. Read the details, then cancel it. If you believe the cause was temporary, use Retry on the task's Work page instead (Respond needs a known cause).";
const AGENT_LINKS=[['/status#jobs-panel','Jobs and their model lists on the Status page'],['/status#card-fleet','Fleet and qualification on the Status page']];
const MAX_STEER=20000,MAX_RESPOND=1000;
const STUB_WORDS='agent disconnected';
const STALE_WORDS=' (last known; the controller did not answer just now)';      /* the safety bar's own words for a state it could not refresh */
const ARRIVAL_ZOOM=0.75,ARRIVAL_WORDS='The map starts at the top, zoomed in so the words can be read; select Fit to view to see all of it.';
const SEPARATED_WORDS='Some cards overlapped, so they were moved apart on this page. Select Reset layout to return to the automatic arrangement.';

/* ---- the automatic layout: pure, deterministic, no browser needed ---- */
function byId(a,b){return a.id<b.id?-1:(a.id>b.id?1:0);}
function autoLayout(nodes,edges){
  const columns=new Map();
  nodes.forEach(node=>{const column=COLUMN_OF[node.kind];const index=column===undefined?COLUMN_OF.task:column;if(!columns.has(index))columns.set(index,[]);columns.get(index).push(node);});
  const used=Array.from(columns.keys()).sort((a,b)=>a-b);
  const neighbours=new Map();nodes.forEach(node=>neighbours.set(node.id,[]));
  edges.forEach(edge=>{if(neighbours.has(edge.from)&&neighbours.has(edge.to)){neighbours.get(edge.from).push(edge.to);neighbours.get(edge.to).push(edge.from);}});
  const order=new Map();const sorted=[];let previous=null;
  used.forEach(index=>{
    const list=columns.get(index).slice().sort(byId);
    if(previous){
      const centre=new Map();
      list.forEach(node=>{
        const places=neighbours.get(node.id).filter(other=>previous.has(other)).map(other=>order.get(other));
        centre.set(node.id,places.length?places.reduce((total,place)=>total+place,0)/places.length:Infinity);
      });
      list.sort((a,b)=>{const x=centre.get(a.id),y=centre.get(b.id);if(x!==y)return x<y?-1:1;return byId(a,b);});
    }
    list.forEach((node,place)=>order.set(node.id,place));
    previous=new Set(list.map(node=>node.id));sorted.push(list);
  });
  const tallest=sorted.reduce((most,list)=>Math.max(most,list.length),0);
  const positions={};
  sorted.forEach((list,column)=>list.forEach((node,place)=>{
    positions[node.id]={x:Math.round(MARGIN_X+column*COL_WIDTH),y:Math.round(MARGIN_Y+(place+(tallest-list.length)/2)*ROW_HEIGHT)};
  }));
  return positions;
}
function finite(value){return typeof value==='number'&&Number.isFinite(value);}
function effectivePositions(nodes,auto,saved){
  const result={};
  nodes.forEach(node=>{
    const mine=saved&&Object.prototype.hasOwnProperty.call(saved,node.id)?saved[node.id]:null;
    result[node.id]=mine&&finite(mine.x)&&finite(mine.y)?{x:mine.x,y:mine.y}:auto[node.id];
  });
  return result;
}
/* ---- card geometry: pure. A size is {w,h,tag}; a centre is {x,y}; a rectangle is {x0,y0,x1,y1}. ---- */
function cardSize(lines,anonymous,tag){return anonymous?{w:ANON_W,h:ANON_H+(lines>1?LINE_H:0),tag:false}:{w:CARD_W,h:CARD_H+(lines>1?LINE_H:0),tag:!!tag};}      /* (for a plain card `lines` is the lines of its name: one or two) */
function rectOf(at,size){return {x0:at.x-size.w/2,y0:at.y-size.h/2,x1:at.x+size.w/2,y1:at.y+size.h/2};}
function extentOf(at,size){const r=rectOf(at,size);return {x0:r.x0-CLEAR,y0:r.y0-CLEAR-(size.tag?TAG_ROOM:0),x1:r.x1+CLEAR,y1:r.y1+CLEAR};}      /* (the card, its ring and focus outline, and the plan badge that sits on its top edge) */
function overlaps(a,b){return a.x0<b.x1&&b.x0<a.x1&&a.y0<b.y1&&b.y0<a.y1;}
function leaves(size,dx,dy){const tx=dx?size.w/2/Math.abs(dx):Infinity,ty=dy?size.h/2/Math.abs(dy):Infinity;return Math.min(tx,ty);}      /* the share of the way from a centre to another point at which the line leaves the card's rectangle */
function edgeGeometry(a,sizeA,b,sizeB){
  const dx=b.x-a.x,dy=b.y-a.y,flat={d:'M'+round(a.x)+' '+round(a.y)+' L'+round(a.x)+' '+round(a.y),mx:round(a.x),my:round(a.y),x1:a.x,y1:a.y,x2:a.x,y2:a.y,drawn:false};
  if(!dx&&!dy)return flat;
  const ta=leaves(sizeA,dx,dy),tb=leaves(sizeB,dx,dy);
  if(ta+tb>=1)return flat;      /* (the two cards touch or overlap along this line: there is no line to draw) */
  const x1=a.x+dx*ta,y1=a.y+dy*ta,x2=b.x-dx*tb,y2=b.y-dy*tb;
  return {d:'M'+round(x1)+' '+round(y1)+' L'+round(x2)+' '+round(y2),mx:round((x1+x2)/2),my:round((y1+y2)/2),x1:x1,y1:y1,x2:x2,y2:y2,drawn:true};
}
function stubGeometry(a,size,toward){      /* a short line that leaves the card's edge in the direction of an agent that is hidden */
  let dx=toward.x-a.x,dy=toward.y-a.y;if(!dx&&!dy)dx=1;
  const t=leaves(size,dx,dy),length=Math.hypot(dx,dy)||1,ux=dx/length,uy=dy/length;
  const x1=a.x+dx*t,y1=a.y+dy*t,x2=x1+ux*STUB_LENGTH,y2=y1+uy*STUB_LENGTH;
  return {d:'M'+round(x1)+' '+round(y1)+' L'+round(x2)+' '+round(y2),x:round(x2),y:round(y2),ux:ux,uy:uy};
}
function round(value){return Math.round(value*10)/10;}
/* Where every card goes (FC-33.3, S4). A saved centre is kept only when its card does not overlap another card; cards that do are moved, in a fixed order (saved ones first, then the rest, each by id), to their
   automatic place when that is free, otherwise to the nearest free place below. Nothing is saved by this; "Reset layout" returns every card to the automatic arrangement. `fixed` lists rectangles nothing may cover. */
function resolveLayout(nodes,auto,saved,sizeOf,fixed){
  const savedAt=node=>{const mine=saved&&Object.prototype.hasOwnProperty.call(saved,node.id)?saved[node.id]:null;return mine&&finite(mine.x)&&finite(mine.y)?{x:mine.x,y:mine.y}:null;};
  const ordered=nodes.slice().sort(byId),withSaved=ordered.filter(node=>savedAt(node)&&node.anonymous!==true),rest=ordered.filter(node=>!(savedAt(node)&&node.anonymous!==true));
  const placed=(fixed||[]).slice(),pos={},moved=[];
  withSaved.concat(rest).forEach(node=>{
    const size=sizeOf(node),first=(node.anonymous!==true&&savedAt(node))||auto[node.id]||{x:MARGIN_X,y:MARGIN_Y};
    const free=at=>{const box=extentOf(at,size);return !placed.some(other=>overlaps(box,other));};
    let at=first;
    if(!free(at)){
      const tries=[];
      if(auto[node.id])tries.push(auto[node.id]);
      for(let shift=0;shift<3;shift++)for(let step=1;step<=MAX_STEPS;step++)tries.push({x:first.x+shift*(CARD_W+STUB_LENGTH),y:first.y+step*STEP});
      const found=tries.find(free);
      if(found)at=found;
    }
    if(at.x!==first.x||at.y!==first.y)moved.push(node.id);
    pos[node.id]={x:Math.round(at.x),y:Math.round(at.y)};
    placed.push(extentOf(pos[node.id],size));
  });
  return {pos:pos,moved:moved.sort()};
}
function controllerCentre(auto){      /* fixed: the middle of the automatic layout, at the top; it never depends on where a person has put anything */
  const ids=Object.keys(auto);let low=Infinity,high=-Infinity;
  ids.forEach(id=>{low=Math.min(low,auto[id].x);high=Math.max(high,auto[id].x);});
  return ids.length?{x:Math.round((low+high)/2),y:CONTROLLER_Y}:{x:MARGIN_X,y:CONTROLLER_Y};
}
function controllerFootprint(auto){      /* the place the Controller card may fill, tallest case: nothing is ever put there (drops, nudges, separation, fit) */
  const at=controllerCentre(auto);return extentOf({x:at.x,y:at.y+LINE_H*(CONTROLLER_LINES-1)/2},{w:CARD_W,h:CARD_H+LINE_H*(CONTROLLER_LINES-1),tag:false});
}
function controllerStateOf(health){
  if(!health||typeof health!=='object')return 'UNKNOWN';
  const switches=health.switches;if(!switches||typeof switches!=='object')return 'UNKNOWN';
  const flags=[switches.emergency_stop,switches.paused,switches.workers_drain];
  if(!flags.every(value=>value===true||value===false))return 'UNKNOWN';
  if(switches.emergency_stop)return 'EMERGENCY_STOP';
  if(switches.paused)return switches.workers_drain?'PAUSED_DRAINING':'PAUSED';
  return switches.workers_drain?'DRAINING':'ONLINE';
}
window.AgentMapLayout={autoLayout:autoLayout,effectivePositions:effectivePositions,resolveLayout:resolveLayout,edgeGeometry:edgeGeometry,cardSize:cardSize,rectOf:rectOf,extentOf:extentOf,overlaps:overlaps,
  controllerCentre:controllerCentre,controllerFootprint:controllerFootprint,controllerStateOf:controllerStateOf,conditionOf:conditionOf,CONDITIONS:CONDITIONS,BADGES:BADGES,CONTROLLER_STATES:CONTROLLER_STATES,SUBTITLES:SUBTITLES,KIND_WORDS:KIND_WORDS,
  CARD_W:CARD_W,CARD_H:CARD_H,LINE_H:LINE_H,ANON_W:ANON_W,ANON_H:ANON_H,SCHEMA:SCHEMA};

/* ---- small helpers ---- */
function savedToken(){try{const value=window.sessionStorage.getItem('forgecommand.token');if(value)return value;}catch(error){}try{return window.localStorage.getItem('forgecommand.token')||'';}catch(error){return '';}}   /* this tab first; a remembered sign-in lives in this browser */
function authHeaders(extra){const headers=Object.assign({},extra||{});const token=savedToken();if(token)headers.Authorization='Bearer '+token;return headers;}
/* FC-37.1 (U9): reads go through the shared shell script when it is there, so each has the shared deadline and a stalled answer takes the failure path. */
async function apiGet(path){const door=window.ForgeShell;if(door&&typeof door.get==='function')return door.get(path);return fetch(path,{credentials:'omit',cache:'no-store',headers:authHeaders({})}).then(response=>window.ForgeAnswer?window.ForgeAnswer.read(path,{},response):response);}
function unknown(error,fallback){return error&&error.outcomeUnknown&&error.message?error.message:fallback;}      /* a send that ended without an answer: the outcome is unknown, in the shell's words */
function el(tag,className,value){const node=document.createElement(tag);if(className)node.className=className;if(value!==undefined&&value!==null)node.textContent=String(value);return node;}
function svg(tag,attributes,value){const node=document.createElementNS(NS,tag);Object.keys(attributes||{}).forEach(name=>node.setAttribute(name,String(attributes[name])));if(value!==undefined&&value!==null)node.textContent=String(value);return node;}
function hiddenTab(){return typeof document!=='undefined'&&document.visibilityState==='hidden';}
function clock(value){const door=window.ForgeShell;const read=door&&typeof door.when==='function'?door.when(value):null;return read===null?'an unknown time':read;}      /* FC-31.6g1 (D-129): the shell's one clock, in the viewer's time zone */
function plural(count,one,many){return count+' '+(count===1?one:many);}
function safeLink(value){return typeof value==='string'&&SAFE_LINK.test(value)?value:null;}
function refusalNote(target,body){const door=window.ForgeShell;if(door&&typeof door.drawRefusal==='function')door.drawRefusal(target,body);}      /* R24-TASK-LINKS: the fix line and the task link of an administrator's refusal, drawn by the shell */
function say(message,body){const target=$('map-note');if(target){target.textContent=message||'';refusalNote(target,body);}}
function headline(message){const target=$('map-state');if(target)target.textContent=message;}
function later(callback,delay){return setTimeout(callback,delay);}
function dayText(date){const two=n=>(n<10?'0':'')+n;return date.getFullYear()+'-'+two(date.getMonth()+1)+'-'+two(date.getDate());}      /* FC-31.6g1 (D-129): a day of the viewer's own calendar (local getters) */
function dayStart(day){const [y,m,d]=day.split('-').map(Number);return new Date(y,m-1,d).toISOString();}      /* the instant that day begins here, still with a zone */

/* ---- state: the condition the controller sent, its words and its glyph ---- */
function conditionOf(node){
  /* the condition the controller sent; a value this page does not know is drawn as not recognised, never guessed; a node with none (a plan, a request, a set of work) has no condition */
  if(!node||typeof node.condition!=='string'||!node.condition)return null;
  return Object.prototype.hasOwnProperty.call(CONDITIONS,node.condition)?node.condition:'UNKNOWN';
}
function badgeOf(node){return node&&typeof node.badge==='string'&&Object.prototype.hasOwnProperty.call(BADGES,node.badge)?node.badge:null;}
function slug(condition){return condition.toLowerCase().replaceAll('_','-');}
function isStopped(node){return !!(node&&(node.cause||STOP_STATES.test(typeof node.state==='string'?node.state:'')));}
function subjectWords(node){      /* FC-22.6: names the skill or connection behind "An assigned capability is unavailable" (never colour alone); empty when the map does not name one */
  const subject=node&&node.cause==='CAPABILITY_UNAVAILABLE'&&node.cause_subject;
  if(!subject||typeof subject.id!=='string'||!subject.id||!/^(skill|connection|folder)$/.test(subject.kind))return '';
  if(subject.kind==='folder')return typeof subject.name==='string'&&subject.name?'Shared folder '+subject.name+' is unavailable':'Shared folder ID '+subject.id+' is unavailable';      /* (a grant made before it had names has none, so the id is said then; a folder is in no registry) */
  return (subject.kind==='skill'?'Skill':'Connection')+' '+(typeof subject.name==='string'&&subject.name?subject.name+' ('+subject.id+')':subject.id+' (no longer in the registry)')+' is unavailable';
}
function causeWords(node){const named=subjectWords(node);return node.cause_label?node.cause_label+(named?'. '+named:''):named;}
function stateText(value){      /* R20: a stored state as words; a two-L state is worded in American English, the value itself is unchanged */
  const said=String(value).replaceAll('_',' ').toLowerCase();
  return said==='cancelled'?'canceled':said==='cancelling'?'canceling':said;
}
function wordsOf(node){
  if(typeof node.condition_words==='string'&&node.condition_words)return node.condition_words;      /* the controller's own words for the condition (and for a badge beside it) */
  return typeof node.words==='string'&&node.words?node.words:(typeof node.state==='string'&&node.state?'State: '+stateText(node.state):'');
}
/* a person sees a task by its name; the raw id is copied from the node's menu */
function taskName(node){return node&&node.label&&node.label!==node.task_id?String(node.label):'Unnamed task';}
function taskNameById(id){return taskName(M.nodes.find(other=>other.kind==='task'&&!other.anonymous&&other.task_id===id));}
function labelOf(node){return node.anonymous?ANON:String(node.label||node.id);}
function describe(node){
  const parts=[(KIND_WORDS[node.kind]||'Item')+': '+labelOf(node)];
  const words=wordsOf(node);if(words)parts.push(words);
  const condition=conditionOf(node);if(condition)parts.push('('+CONDITIONS[condition].name+')');
  const badge=badgeOf(node);if(badge&&!/\bcorrected plan\b/.test(words))parts.push(BADGES[badge].words);
  if(node.cause_label&&words.indexOf(node.cause_label)<0)parts.push(node.cause_label);
  const named=subjectWords(node);if(named)parts.push(named);
  if(M.stubs.has(node.id))parts.push('Its agent is disconnected and hidden');
  return parts.join('. ');
}

/* ---- the page's state ---- */
const M={filter:'current',since:'',project:'',data:null,nodes:[],edges:[],byId:new Map(),auto:{},saved:{},version:0,layoutKnown:false,pos:{},view:{x:0,y:0,k:1},fitted:false,selected:null,
  els:new Map(),idOf:new Map(),edgeRecs:[],menu:null,drag:null,nudge:null,pan:null,pointers:new Map(),pinch:null,timer:null,failures:0,busy:false,again:false,pendingData:null,projects:new Set(),extra:new Set(),
  menuButtons:[],bundleTrigger:null,saveTimer:null,dirty:false,saving:false,list:false,capSeq:0,layoutFor:null,lastOkAt:null,sheet:null,
  size:new Map(),shown:[],hiddenIds:new Set(),stubs:new Map(),showDisc:false,ctlAt:null,ctlSize:null,arrivalNote:false,headBase:'',ctlRecs:[],separated:[],sepKey:'',discText:''};

/* ---- fetching ---- */
function mapQuery(){
  const parts=['filter='+encodeURIComponent(M.filter)];
  if(M.filter!=='current'&&M.since)parts.push('since='+encodeURIComponent(dayStart(M.since)));
  if(M.project)parts.push('project='+encodeURIComponent(M.project));
  parts.push('schema='+SCHEMA);      /* (P10-01: the answer that carries NO_ACTIVITY) */
  return parts.join('&');
}
function layoutQuery(){return 'page='+PAGE+'&project='+encodeURIComponent(M.project);}
function delay(){return Math.min(MAX_POLL_MS,POLL_MS*Math.pow(2,Math.min(M.failures,3)));}
function schedule(){
  if(M.timer){clearTimeout(M.timer);M.timer=null;}
  if(hiddenTab())return;
  M.timer=later(()=>{M.timer=null;load();},delay());
}
async function loadLayout(){
  M.layoutKnown=false;
  try{
    const response=await apiGet('/api/v1/ui-layouts?'+layoutQuery());
    if(response.notController){say((await response.json()).message);return false;}      /* (R22-READ-REFUSALS) */
    if(response.status===404){say('That project is not known to you, so no layout is saved for it.');return false;}
    if(!response.ok)throw new Error('layout unavailable');
    const body=await response.json();
    M.saved=body&&body.positions&&typeof body.positions==='object'?body.positions:{};
    M.version=Number.isInteger(body.version)?body.version:0;M.layoutKnown=true;M.layoutFor=M.project;
    return true;
  }catch(error){
    M.saved={};M.version=0;
    say('Your saved layout could not be read, so the map is arranged automatically and moves are not saved until it can be.');
    return false;
  }
}
async function loadProjects(){
  try{
    const response=await apiGet('/api/v1/capabilities/projects');if(!response.ok)return;
    const body=await response.json();
    (Array.isArray(body.projects)?body.projects:[]).forEach(item=>{if(item&&typeof item.project==='string'){M.extra.add(item.project);M.projects.add(item.project);}});
    fillProjects();
  }catch(error){}
}
/* FC-31.6e2c (D-170): a failed read is told to the shell, so the header never says "Updated" over it, and the disconnected count is not claimed from a map that was never read */
function readFailed(){if(window.ForgeShell&&typeof window.ForgeShell.markFailed==='function')window.ForgeShell.markFailed();renderDiscNote();}
async function load(manual){
  if(M.busy){M.again=true;return;}
  M.busy=true;let ok=false;
  try{
    if(M.layoutFor!==M.project||!M.layoutKnown&&manual)await loadLayout();
    const response=await apiGet('/api/v1/agent-map?'+mapQuery());
    if(response.notController){headline('The map could not be read.');say((await response.json()).message);M.failures+=1;readFailed();return;}      /* (R22-READ-REFUSALS) */
    if(response.status===401){headline('Sign in to see the map.');say('You are not signed in, or your sign-in ended. Sign in again to see the map.');M.failures+=1;readFailed();return;}
    if(response.status===403){headline('The map is not available to these credentials.');say('These credentials cannot read the map. Ask an administrator for access.');M.failures+=1;readFailed();return;}
    if(response.status===404){
      const body=await response.json().catch(()=>({}));
      say(body.message||'That project is not known to you.');M.project='';$('map-project').value='';M.failures=0;ok=true;M.again=true;return;
    }
    if(!response.ok)throw new Error('map unavailable');
    const body=await response.json();
    if(!body||!Array.isArray(body.nodes)||!Array.isArray(body.edges))throw new Error('map unusable');
    M.failures=0;ok=true;M.lastOkAt=Date.now();
    if(M.drag||M.menu)M.pendingData=body;else apply(body);      /* (not while a person is dragging or has a menu open: the picture is redrawn once they are done) */
    if(window.ForgeShell&&typeof window.ForgeShell.markUpdated==='function')window.ForgeShell.markUpdated();
  }catch(error){
    M.failures+=1;readFailed();
    headline(M.data?'The map did not refresh; showing the last one received. It may be out of date.':'The map could not be loaded. It will be tried again.');
  }finally{
    M.busy=false;
    if(M.again){M.again=false;load();return;}
    schedule();
  }
  return ok;
}

/* ---- applying an answer ---- */
function apply(body){
  M.data=body;M.nodes=body.nodes.filter(node=>node&&typeof node.id==='string');
  const known=new Set(M.nodes.map(node=>node.id));
  M.edges=body.edges.filter(edge=>edge&&known.has(edge.from)&&known.has(edge.to));
  M.byId=new Map(M.nodes.map(node=>[node.id,node]));
  /* the picker is rebuilt from each answer: the projects the reader may read now (FC-22.6; a project that is no longer readable is dropped), and those of the nodes in view; an answer without the list falls back to what the capabilities read gave */
  M.projects=new Set(Array.isArray(body.projects)?body.projects.filter(name=>typeof name==='string'&&name):Array.from(M.extra));
  M.nodes.forEach(node=>{if(node.repository_id)M.projects.add(node.repository_id);});
  fillProjects();
  M.auto=autoLayout(M.nodes,M.edges);
  relayout();
  render();
  const shownNodes=M.nodes.length;
  let text='';
  if(body.truncated)text='Some work is not shown: the map holds at most 500 nodes and 2,000 connections, so choose a project or a shorter period to see the rest.';
  M.headBase=text;
  $('map-empty').hidden=shownNodes>0;
  if(M.selected&&!M.els.has(M.selected))closePanel(false);
  else if(M.selected)renderPanel(M.byId.get(M.selected),false);
  if(!M.fitted&&shownNodes){arrive();M.fitted=true;}
  showHeadline();
  if(M.asked)openAsked();
}
function showHeadline(){headline(M.headBase);const arrival=$('map-arrival');if(arrival)arrival.textContent=M.arrivalNote?ARRIVAL_WORDS:'';}
function viewTouched(){if(M.arrivalNote){M.arrivalNote=false;showHeadline();}}      /* (once the person zooms, pans or fits, the map is not "just as it started" and the sentence goes) */
/* sizes, what is shown, and where each card goes: one place, so drawing, edges, fit, keys and the list all use the same rectangles */
function isDisconnected(node){return !!(node&&AGENT_KINDS.test(String(node.kind))&&node.condition==='DISCONNECTED');}
/* P10-02 (ECO-D-071): an agent that is DISCONNECTED or UNAVAILABLE while a live attempt uses it is always shown, in red (the controller's words say why); only a disconnected agent with no
   live work is hidden.  Live is the controller's rule (agent_map.LIVE_ATTEMPT_STATUSES); a hidden task's shape is linked to an agent only while its attempt is live. */
const LIVE_ATTEMPT_STATES=['DISPATCHING','LEASED','RUNNING'];
function isDependedOn(node){
  if(!node||!AGENT_KINDS.test(String(node.kind))||!/^(DISCONNECTED|UNAVAILABLE)$/.test(String(node.condition)))return false;
  return M.edges.some(edge=>{
    if(edge.to!==node.id||!/^(runs_on|uses)$/.test(String(edge.kind)))return false;
    const from=M.byId.get(edge.from);
    return !!from&&(from.anonymous===true||(from.kind==='attempt'&&LIVE_ATTEMPT_STATES.indexOf(String(from.state))>=0));
  });
}
function isHideable(node){return isDisconnected(node)&&!isDependedOn(node);}
function relayout(){
  computeSizes();
  const out=resolveLayout(M.nodes,M.auto,M.saved,node=>M.size.get(node.id),M.nodes.length?[controllerFootprint(M.auto)]:[]);
  M.pos=out.pos;
  M.separated=out.moved.filter(id=>Object.prototype.hasOwnProperty.call(M.saved||{},id));      /* (the note is for a card a person put somewhere that had to be changed; a card that was never placed by hand and is only given another free place needs no note) */
  const key=M.separated.join('|');
  if(M.separated.length&&key!==M.sepKey)say(SEPARATED_WORDS);
  M.sepKey=key;
}
function fillProjects(){
  const select=$('map-project');if(!select)return;
  const names=Array.from(M.projects);if(M.project&&!M.projects.has(M.project))names.push(M.project);
  names.sort();
  select.replaceChildren();
  const all=el('option','','All projects');all.value='';select.append(all);
  names.forEach(name=>{const option=el('option','',name);option.value=name;select.append(option);});
  select.value=M.project;
}

/* ---- drawing ---- */
function setClass(node,names){node.setAttribute('class',names.filter(Boolean).join(' '));}
const PLUG='M12 22v-5M9 8V2M15 8V2M18 8v5a6 6 0 0 1-12 0V8z';
const ESTIMATE={label:8.3,sub:6.2,words:6.6,anon:6.2};
/* The width of a piece of text in the page's own font (cached). A page with no layout engine (a test page, a hidden view) gets an estimate, which is never kept. */
let probe=null;const WIDTHS=new Map();
function probeNode(){
  if(probe)return probe;
  const host=$('map-viewport');if(!host)return null;
  probe=svg('text',{class:'map-measure',x:0,y:0,'aria-hidden':'true'});host.append(probe);return probe;
}
function measure(text,kind){
  const key=kind+'|'+text;if(WIDTHS.has(key))return WIDTHS.get(key);
  let width=null;const node=probeNode();
  if(node&&typeof node.getComputedTextLength==='function'){try{node.setAttribute('class','map-measure map-'+kind);node.textContent=text;width=node.getComputedTextLength();}catch(error){width=null;}}
  if(!(finite(width)&&width>0))return text.length*ESTIMATE[kind];
  if(WIDTHS.size>5000)WIDTHS.clear();
  WIDTHS.set(key,width);return width;
}
function fitText(text,room,kind){      /* the longest start of the text that fits, with an ellipsis when it was cut */
  const value=String(text===undefined||text===null?'':text);
  if(measure(value,kind)<=room)return value;
  let low=1,high=value.length;
  while(low<high){const mid=Math.ceil((low+high)/2);if(measure(value.slice(0,mid).trimEnd()+'\u2026',kind)<=room)low=mid;else high=mid-1;}
  return value.slice(0,low).trimEnd()+'\u2026';
}
function wrapLines(text,room,kind,most){      /* at most `most` lines; the last one ends in an ellipsis when there was more */
  let rest=String(text===undefined||text===null?'':text).replace(/\s+/g,' ').trim();const lines=[];
  while(rest&&lines.length<most){
    if(measure(rest,kind)<=room){lines.push(rest);rest='';break;}
    let low=1,high=rest.length;
    while(low<high){const mid=Math.ceil((low+high)/2);if(measure(rest.slice(0,mid),kind)<=room)low=mid;else high=mid-1;}
    let cut=low;const space=rest.lastIndexOf(' ',cut);
    if(space>0&&cut<rest.length&&rest.charAt(cut)!==' ')cut=space;
    lines.push(rest.slice(0,cut).trimEnd());rest=rest.slice(cut).trimStart();
  }
  if(rest){const last=lines.pop()||'';lines.push(fitText((last?last+' ':'')+rest,room,kind));}
  return lines;
}
function computeSizes(){      /* each card's own rectangle, from its text: this is the one size that drawing, edges, fit, overlap and the keys use */
  M.size=new Map();
  M.nodes.forEach(node=>{
    const anonymous=node.anonymous===true,words=wordsOf(node),style=conditionOf(node);
    if(anonymous){
      const first=style?34:SIDE_PAD;      /* (where its status words start, from the card's left edge: after the status icon when there is one) */
      const lines=words?[fitText(words,ANON_W-first-12,'words')]:[],names=wrapLines(labelOf(node),ANON_W-SIDE_PAD-NAME_ROOM,'anon',2);
      M.size.set(node.id,Object.assign(cardSize(names.length,true,false),{name:names[0]||'',names:names,sub:'',lines:lines,first:first}));
      return;
    }
    const first=style?STATUS_X:TEXT_X;
    const lines=words?wrapLines(words,CARD_W-first-SIDE_PAD,'words',2):[];
    M.size.set(node.id,Object.assign(cardSize(lines.length,false,!!badgeOf(node)),{name:fitText(labelOf(node),CARD_W-TEXT_X-SIDE_PAD-NAME_ROOM,'label'),sub:fitText(SUBTITLES[node.kind]||'Item',CARD_W-TEXT_X-SIDE_PAD,'sub'),lines:lines,first:first}));
  });
}
function iconShapes(kind){
  switch(kind){
    case 'connection':return [['circle',{cx:-6,cy:0,r:3.5}],['circle',{cx:6,cy:0,r:3.5}],['line',{x1:-2.5,y1:0,x2:2.5,y2:0}]];
    case 'capability':return [['rect',{x:-6,y:-6,width:12,height:12,rx:2}],['line',{x1:-3,y1:-9,x2:-3,y2:-6}],['line',{x1:3,y1:-9,x2:3,y2:-6}],['line',{x1:-3,y1:6,x2:-3,y2:9}],['line',{x1:3,y1:6,x2:3,y2:9}]];
    case 'machine':return [['rect',{x:-8,y:-7,width:16,height:10,rx:1.5}],['line',{x1:0,y1:3,x2:0,y2:7}],['line',{x1:-4,y1:8,x2:4,y2:8}]];
    case 'request':return [['path',{d:'M-8 -6h16v10h-9l-4 4v-4h-3z'}]];
    case 'work_set':return [['rect',{x:-8,y:-3,width:10,height:10,rx:1.5}],['rect',{x:-2,y:-8,width:10,height:10,rx:1.5}]];
    case 'plan':return [['line',{x1:-2,y1:-5,x2:8,y2:-5}],['line',{x1:-2,y1:0,x2:8,y2:0}],['line',{x1:-2,y1:5,x2:8,y2:5}],['circle',{cx:-6,cy:-5,r:1}],['circle',{cx:-6,cy:0,r:1}],['circle',{cx:-6,cy:5,r:1}]];
    case 'task':return [['rect',{x:-7,y:-7,width:14,height:14,rx:2}],['path',{d:'M-4 0l3 3l5 -6'}]];
    case 'attempt':return [['path',{d:'M-4 -7l10 7l-10 7z'}]];      /* (the white triangle: an attempt, and nothing else) */
    case 'controller':return [['rect',{x:-8,y:-8,width:16,height:6,rx:1.5}],['rect',{x:-8,y:2,width:16,height:6,rx:1.5}],['line',{x1:-4,y1:-5,x2:-3.9,y2:-5}],['line',{x1:-4,y1:5,x2:-3.9,y2:5}]];
    default:return [['circle',{cx:0,cy:0,r:4}]];
  }
}
function drawIcon(kind){
  const group=svg('g',{class:'map-icon','aria-hidden':'true'});
  iconShapes(kind).forEach(([tag,attributes])=>group.append(svg(tag,attributes)));
  return group;
}
function sortedForTabOrder(nodes){
  return nodes.slice().sort((a,b)=>{
    const ca=COLUMN_OF[a.kind],cb=COLUMN_OF[b.kind];
    if(ca!==cb)return ca-cb;
    const pa=M.pos[a.id],pb=M.pos[b.id];
    if(pa.y!==pb.y)return pa.y-pb.y;
    return byId(a,b);
  });
}
function nodeClasses(node){
  const condition=conditionOf(node),badge=badgeOf(node);
  return ['map-node','kind-'+node.kind,condition?'cond-'+slug(condition):'',badge?'badge-'+slug(badge):'',node.anonymous===true?'map-anon':'',M.selected===node.id?'map-selected':'',isDependedOn(node)?'map-depended':''];
}
function drawGlyph(style,x,y){      /* the status icon: a circle with the condition's mark (a plug for a disconnected agent), never colour alone */
  const mark=svg('g',{class:'map-state-badge',transform:'translate('+x+' '+y+')'});
  mark.append(svg('circle',{r:7.5}));
  if(style.icon==='plug')mark.append(svg('path',{class:'map-plug',d:PLUG,transform:'translate(-6 -6) scale(.5)'}));
  else mark.append(svg('text',{y:3.5,'text-anchor':'middle'},style.glyph));
  return mark;
}
function drawCard(holder,geo,head,style,anonymous,kind){      /* what is the same on a node and on the Controller card; every coordinate is from the card's own top left */
  const w=geo.w,h=geo.h,left=-w/2,top=-h/2;
  holder.append(svg('rect',{class:'map-disc',x:left,y:top,width:w,height:h,rx:anonymous?8:12}));
  if(style&&style.ring&&!anonymous)holder.append(svg('rect',{class:'map-ring map-ring-'+style.ring,x:left-4,y:top-4,width:w+8,height:h+8,rx:15}));
  if(anonymous){
    geo.names.forEach((line,index)=>holder.append(svg('text',{class:'map-label map-label-anon',x:left+SIDE_PAD,y:top+22+index*LINE_H},line)));
    const base=top+h-12;
    if(style)holder.append(drawGlyph(style,left+SIDE_PAD+7,base-4));
    geo.lines.forEach(line=>holder.append(svg('text',{class:'map-words',x:left+geo.first,y:base},line)));
    return;
  }
  const icon=drawIcon(kind);icon.setAttribute('transform','translate('+(left+25)+' '+(top+25)+') scale(1.25)');holder.append(icon);
  holder.append(svg('text',{class:'map-label',x:left+TEXT_X,y:top+30},geo.name));
  holder.append(svg('text',{class:'map-sub',x:left+TEXT_X,y:top+49},geo.sub));
  if(style)holder.append(drawGlyph(style,left+TEXT_X+7,top+66));
  geo.lines.forEach((line,index)=>holder.append(svg('text',{class:'map-words',x:left+geo.first,y:top+70+index*LINE_H},line)));
}
function drawNode(node){
  const condition=conditionOf(node),style=condition?CONDITIONS[condition]:null,badge=badgeOf(node);
  const anonymous=node.anonymous===true,geo=M.size.get(node.id);
  const holder=svg('g',{});
  setClass(holder,nodeClasses(node));
  holder.setAttribute('tabindex','0');holder.setAttribute('role','button');holder.setAttribute('aria-label',describe(node)+(M.selected===node.id?' (details open)':''));
  holder.setAttribute('aria-haspopup','menu');
  drawCard(holder,geo,null,style,anonymous,node.kind);
  if(badge){      /* (a corrected plan: a small label in words, on the card's top edge) */
    const label=BADGES[badge].text,width=label.length*6+10;
    const tag=svg('g',{class:'map-plan-badge badge-'+slug(badge),transform:'translate('+(geo.w/2-26-width)+' '+(-geo.h/2)+')'});
    tag.append(svg('rect',{x:0,y:-9,width:width,height:16,rx:8}),svg('text',{x:width/2,y:3,'text-anchor':'middle'},label));
    holder.append(tag);
  }
  return holder;
}
function drawMenuButton(node){
  const button=svg('g',{class:'map-menu-button',role:'button',tabindex:'0','aria-haspopup':'menu','aria-label':'Menu for '+labelOf(node)});
  button.append(svg('circle',{r:9}),svg('text',{y:4,'text-anchor':'middle'},'\u22ef'));
  return button;
}
function currentHealth(){const door=window.ForgeShell;try{return door&&typeof door.health==='function'?door.health():null;}catch(error){return null;}}
function healthFailed(){const door=window.ForgeShell;try{return !!(door&&typeof door.healthFailed==='function'&&door.healthFailed());}catch(error){return false;}}
function renderController(){      /* the Controller card: read-only, in a place of its own, never in the map's layout, never selected, moved or saved */
  const layer=$('map-controller');if(!layer)return;
  layer.replaceChildren();M.ctlAt=null;M.ctlSize=null;
  if(!M.nodes.length)return;
  const base=controllerCentre(M.auto),key=controllerStateOf(currentHealth()),state=CONTROLLER_STATES[key];
  const stale=key!=='UNKNOWN'&&healthFailed();      /* (the last answer is kept, as the bar keeps it, and said to be the last one; with no answer ever it is Unknown) */
  const words=state.words+(stale?STALE_WORDS:''),lines=wrapLines(words,CARD_W-STATUS_X-SIDE_PAD,'words',CONTROLLER_LINES),h=CARD_H+LINE_H*(Math.max(1,lines.length)-1);
  const at={x:base.x,y:base.y+(h-CARD_H)/2};
  M.ctlAt=at;M.ctlSize={w:CARD_W,h:h,tag:false};
  const holder=svg('g',{transform:'translate('+at.x+' '+at.y+')',role:'group','aria-label':CONTROLLER_NAME+'. '+CONTROLLER_SUB+'. '+words+'.'});
  setClass(holder,['map-controller',state.cls,stale?'ctl-stale':'']);
  const geo={w:CARD_W,h:h,name:CONTROLLER_NAME,sub:CONTROLLER_SUB,lines:lines,first:STATUS_X};
  drawCard(holder,geo,null,{glyph:state.glyph,ring:null},false,'controller');
  layer.append(holder);
}
function bundleGroups(){
  const groups=new Map();
  M.edges.forEach(edge=>{const key=edge.bundle||(edge.from+'|'+edge.to);if(!groups.has(key))groups.set(key,[]);groups.get(key).push(edge);});
  return groups;
}
function computeShown(){      /* the disconnected agents are hidden until the person chooses to see them; a card that depends on a hidden agent keeps a short stub to say so */
  const hide=M.showDisc?new Set():new Set(M.nodes.filter(isHideable).map(node=>node.id));
  M.hiddenIds=hide;M.shown=M.nodes.filter(node=>!hide.has(node.id));M.stubs=new Map();
  M.edges.forEach(edge=>{
    const from=hide.has(edge.from),to=hide.has(edge.to);if(from===to)return;
    const keep=from?edge.to:edge.from,gone=from?edge.from:edge.to;
    if(!M.stubs.has(keep))M.stubs.set(keep,[]);
    if(M.stubs.get(keep).indexOf(gone)<0)M.stubs.get(keep).push(gone);
  });
}
function render(){
  const focusedId=M.idOf.get(document.activeElement)||null;
  closeMenu(false);hideTip();
  computeShown();
  const nodesLayer=$('map-nodes'),edgesLayer=$('map-edges'),badgesLayer=$('map-badges'),linesLayer=$('map-controller-lines');
  nodesLayer.replaceChildren();edgesLayer.replaceChildren();badgesLayer.replaceChildren();linesLayer.replaceChildren();
  M.els=new Map();M.idOf=new Map();M.edgeRecs=[];
  renderController();
  bundleGroups().forEach(group=>{
    const first=group[0];
    if(M.hiddenIds.has(first.from)||M.hiddenIds.has(first.to))return;
    const bundled=group.length>3&&group.every(edge=>(edge.bundle_count||1)>3);
    (bundled?[first]:group).forEach(edge=>{
      const path=svg('path',{});
      setClass(path,['map-edge','edge-'+edge.kind,(M.byId.get(edge.from).anonymous||M.byId.get(edge.to).anonymous)?'map-edge-anon':'']);
      path.setAttribute('marker-end','url(#map-arrow)');
      edgesLayer.append(path);
      const record={edge:edge,path:path,badge:null,group:bundled?group:null};
      if(bundled){
        const badge=svg('g',{class:'map-count',role:'button',tabindex:'0','aria-label':'This line stands for '+group.length+(group.every(edge=>edge.kind==='reviewed_by')?' recorded reviews of one task':' connections between the same two cards')+'. Show them.'});
        badge.append(svg('circle',{r:11}),svg('text',{y:4,'text-anchor':'middle'},group.length));
        badge.addEventListener('click',()=>openBundle(group,badge));
        badge.addEventListener('keydown',event=>{if(event.key==='Enter'||event.key===' '){event.preventDefault();openBundle(group,badge);}});
        badgesLayer.append(badge);record.badge=badge;
      }
      M.edgeRecs.push(record);
    });
  });
  Array.from(M.stubs.keys()).sort().forEach(id=>{      /* (a short dashed line and the words "agent disconnected": the agent is hidden, the dependence is not) */
    const path=svg('path',{});setClass(path,['map-edge','map-edge-stub']);edgesLayer.append(path);
    const label=svg('text',{class:'map-stub-label'},STUB_WORDS);edgesLayer.append(label);
    M.edgeRecs.push({stub:true,id:id,gone:M.stubs.get(id),path:path,label:label});
  });
  if(M.ctlAt)M.shown.filter(node=>AGENT_KINDS.test(String(node.kind))).sort(byId).forEach(node=>{      /* (the Controller card's lines to the agents: only drawing) */
    const path=svg('path',{});setClass(path,['map-edge','map-edge-controller']);linesLayer.append(path);M.edgeRecs.push({ctl:true,id:node.id,path:path});
  });
  sortedForTabOrder(M.shown).forEach(node=>{
    const holder=drawNode(node);
    holder.addEventListener('pointerdown',event=>nodePointerDown(event,node.id));
    holder.addEventListener('pointerenter',()=>showTip(node.id));
    holder.addEventListener('pointerleave',hideTip);
    holder.addEventListener('focus',()=>showTip(node.id));
    holder.addEventListener('blur',hideTip);
    holder.addEventListener('contextmenu',event=>{event.preventDefault();openMenu(node.id,holder,event);});
    holder.addEventListener('keydown',event=>nodeKey(event,node.id,holder));
    nodesLayer.append(holder);
    const menuButton=drawMenuButton(node);
    menuButton.addEventListener('click',event=>{if(event.stopPropagation)event.stopPropagation();toggleMenu(node.id,menuButton);});
    menuButton.addEventListener('pointerdown',event=>{if(event.stopPropagation)event.stopPropagation();});
    menuButton.addEventListener('keydown',event=>{if(event.key==='Enter'||event.key===' '){event.preventDefault();if(event.stopPropagation)event.stopPropagation();toggleMenu(node.id,menuButton);}});
    nodesLayer.append(menuButton);
    M.els.set(node.id,{node:holder,menu:menuButton});M.idOf.set(holder,node.id);M.idOf.set(menuButton,node.id);
  });
  placeAll();applyView();renderDiscNote();
  if(M.list)renderList();
  if(focusedId&&M.els.has(focusedId)&&M.drag===null){const target=M.els.get(focusedId).node;if(typeof target.focus==='function')target.focus();}
}
function placeNode(id){
  const parts=M.els.get(id),at=M.pos[id],geo=M.size.get(id);if(!parts||!at||!geo)return;
  parts.node.setAttribute('transform','translate('+at.x+' '+at.y+')');
  parts.menu.setAttribute('transform','translate('+round(at.x+geo.w/2-MENU_IN)+' '+round(at.y-geo.h/2+MENU_IN)+')');      /* (on the card's top right corner: it takes no room from the name) */
}
function placeEdge(record){
  if(record.stub){
    const at=M.pos[record.id],geo=M.size.get(record.id);if(!at||!geo)return;
    const gone=record.gone.map(id=>M.pos[id]).filter(Boolean);
    const toward=gone.length?{x:gone.reduce((sum,item)=>sum+item.x,0)/gone.length,y:gone.reduce((sum,item)=>sum+item.y,0)/gone.length}:{x:at.x+1,y:at.y};
    const shape=stubGeometry(at,geo,toward);
    record.path.setAttribute('d',shape.d);
    record.label.setAttribute('x',round(shape.x+shape.ux*6));record.label.setAttribute('y',round(shape.y+shape.uy*6+(shape.uy>0.5?10:(shape.uy<-0.5?-4:4))));
    record.label.setAttribute('text-anchor',shape.ux>0.5?'start':(shape.ux<-0.5?'end':'middle'));
    return;
  }
  if(record.ctl){
    const a=M.ctlAt,b=M.pos[record.id],sb=M.size.get(record.id);if(!a||!b||!sb||!M.ctlSize)return;
    record.path.setAttribute('d',edgeGeometry(a,M.ctlSize,b,sb).d);
    return;
  }
  const a=M.pos[record.edge.from],b=M.pos[record.edge.to],sa=M.size.get(record.edge.from),sb=M.size.get(record.edge.to);if(!a||!b||!sa||!sb)return;
  const shape=edgeGeometry(a,sa,b,sb);
  record.path.setAttribute('d',shape.drawn?shape.d:'');
  if(record.badge)record.badge.setAttribute('transform','translate('+shape.mx+' '+shape.my+')');
}
function placeAll(){
  Array.from(M.els.keys()).forEach(placeNode);
  M.edgeRecs.forEach(placeEdge);
}
function applyView(){
  const view=M.view,text='translate('+round(view.x)+' '+round(view.y)+') scale('+round(view.k*1000)/1000+')';
  $('map-viewport').setAttribute('transform',text);
  const dots=$('map-dots');if(dots)dots.setAttribute('patternTransform',text);
}

/* ---- pan, zoom, fit ---- */
function stageSize(){
  const canvas=$('map-canvas');
  const box=canvas&&typeof canvas.getBoundingClientRect==='function'?canvas.getBoundingClientRect():null;
  const width=(box&&box.width)||canvas.clientWidth||1000,height=(box&&box.height)||canvas.clientHeight||600;
  return {width:width,height:height,left:(box&&box.left)||0,top:(box&&box.top)||0};
}
function clampK(value){return Math.min(K_MAX,Math.max(K_MIN,value));}
function zoomAt(factor,cx,cy){
  const size=stageSize(),view=M.view;
  const px=cx===undefined?size.width/2:cx,py=cy===undefined?size.height/2:cy;
  const k=clampK(view.k*factor);if(k===view.k)return;
  viewTouched();
  view.x=px-(px-view.x)*(k/view.k);view.y=py-(py-view.y)*(k/view.k);view.k=k;applyView();
}
function fitView(){      /* the view that shows the rectangles of the cards that are shown (and the Controller card), badges and all; a hidden agent is not counted */
  const boxes=Array.from(M.els.keys()).filter(id=>M.pos[id]&&M.size.get(id)).map(id=>extentOf(M.pos[id],M.size.get(id)));
  if(M.ctlAt&&boxes.length)boxes.push(extentOf(M.ctlAt,M.ctlSize));
  if(!boxes.length)return null;
  const minX=Math.min(...boxes.map(box=>box.x0)),maxX=Math.max(...boxes.map(box=>box.x1)),minY=Math.min(...boxes.map(box=>box.y0)),maxY=Math.max(...boxes.map(box=>box.y1));
  const pad=30,width=maxX-minX+pad*2,height=maxY-minY+pad*2,size=stageSize();
  const k=clampK(Math.min(size.width/width,size.height/height,1.5));
  return {k:k,x:(size.width-(maxX+minX)*k)/2,y:(size.height-(maxY+minY)*k)/2};
}
function fit(){M.view=fitView()||{x:0,y:0,k:1};applyView();}
/* How the map opens (on arrival, after a change of what is shown, and after Reset layout): at Fit to view when that is big enough to read (at least ARRIVAL_ZOOM), otherwise at that zoom, at the top of the map and
   centred on the Controller card, so the words can be read. Fit to view still shows everything. Nothing about the view is kept or saved, and a refresh never calls this. */
function arrive(){
  M.arrivalNote=false;
  const whole=fitView();
  if(!whole||whole.k>=ARRIVAL_ZOOM||!M.ctlAt){fit();return;}
  const size=stageSize(),top=extentOf(M.ctlAt,M.ctlSize),k=ARRIVAL_ZOOM;
  M.view={k:k,x:size.width/2-M.ctlAt.x*k,y:16-top.y0*k};applyView();
  M.arrivalNote=true;
}
function backgroundDown(event){
  M.pointers.set(event.pointerId,{x:event.clientX,y:event.clientY});
  const canvas=$('map-canvas');if(typeof canvas.setPointerCapture==='function'&&event.pointerId!==undefined){try{canvas.setPointerCapture(event.pointerId);}catch(error){}}
  if(M.pointers.size===2){const [a,b]=Array.from(M.pointers.values());M.pinch={distance:Math.hypot(a.x-b.x,a.y-b.y),k:M.view.k};M.pan=null;return;}
  M.pan={x:event.clientX,y:event.clientY,vx:M.view.x,vy:M.view.y};
}
function canvasMove(event){
  if(M.pointers.has(event.pointerId))M.pointers.set(event.pointerId,{x:event.clientX,y:event.clientY});
  if(M.pinch&&M.pointers.size>=2){
    const [a,b]=Array.from(M.pointers.values()),distance=Math.hypot(a.x-b.x,a.y-b.y);
    if(M.pinch.distance>0){const size=stageSize();zoomAt(clampK(M.pinch.k*distance/M.pinch.distance)/M.view.k,(a.x+b.x)/2-size.left,(a.y+b.y)/2-size.top);}
    return;
  }
  if(M.drag){nodeMove(event);return;}
  if(M.pan){viewTouched();M.view.x=M.pan.vx+(event.clientX-M.pan.x);M.view.y=M.pan.vy+(event.clientY-M.pan.y);applyView();}
}
function canvasUp(event){
  M.pointers.delete(event.pointerId);
  if(M.pointers.size<2)M.pinch=null;
  if(M.drag){nodeUp(event);return;}
  if(M.pointers.size===0)M.pan=null;
}
function wheel(event){
  event.preventDefault();
  const size=stageSize();
  zoomAt(Math.exp(-(event.deltaY||0)*0.0015),(event.clientX||0)-size.left,(event.clientY||0)-size.top);
}

/* ---- dragging a node; a short click selects it ---- */
function nodePointerDown(event,id){
  if(event.button!==undefined&&event.button!==0)return;
  if(event.stopPropagation)event.stopPropagation();
  M.pointers.set(event.pointerId,{x:event.clientX,y:event.clientY});
  const canvas=$('map-canvas');if(typeof canvas.setPointerCapture==='function'&&event.pointerId!==undefined){try{canvas.setPointerCapture(event.pointerId);}catch(error){}}
  const at=M.pos[id];
  M.drag={id:id,startX:event.clientX,startY:event.clientY,x:at.x,y:at.y,moved:false,pointer:event.pointerId,fixed:M.byId.get(id).anonymous===true};      /* (a shape for a task you may not read is placed automatically: its id changes with every answer, so it cannot be saved) */
}
function nodeMove(event){
  const drag=M.drag;if(!drag||(event.pointerId!==undefined&&drag.pointer!==undefined&&event.pointerId!==drag.pointer))return;
  const dx=event.clientX-drag.startX,dy=event.clientY-drag.startY;
  if(drag.fixed||(!drag.moved&&Math.hypot(dx,dy)<DRAG_SLOP))return;
  drag.moved=true;hideTip();
  putNode(drag.id,Math.round(drag.x+dx/M.view.k),Math.round(drag.y+dy/M.view.k));
}
function clearOfController(id,x,y){      /* a card dropped or nudged onto the Controller card ends just below it, with the margin the separation uses; the Controller card is never covered */
  const size=M.size.get(id),foot=M.ctlAt?controllerFootprint(M.auto):null;
  if(!size||!foot||!overlaps(extentOf({x:x,y:y},size),foot))return {x:x,y:y,moved:false};
  return {x:x,y:Math.ceil(foot.y1+CLEAR+(size.tag?TAG_ROOM:0)+size.h/2),moved:true};
}
function putNode(id,x,y){
  M.pos[id]={x:x,y:y};
  placeNode(id);
  M.edgeRecs.forEach(record=>{
    if(record.stub||record.ctl){if(record.id===id)placeEdge(record);return;}
    if(record.edge.from===id||record.edge.to===id||(record.group&&record.group.some(edge=>edge.from===id||edge.to===id)))placeEdge(record);
  });
}
function nodeUp(event){
  const drag=M.drag;if(!drag)return;
  M.drag=null;M.pointers.delete(event.pointerId);
  if(drag.moved){
    const clear=clearOfController(drag.id,M.pos[drag.id].x,M.pos[drag.id].y);if(clear.moved)putNode(drag.id,clear.x,clear.y);
    M.saved[drag.id]={x:M.pos[drag.id].x,y:M.pos[drag.id].y};
    scheduleSave();
  }else select(drag.id,true);      /* (a pointer selection keeps the focus on the node) */
  if(M.pendingData){const body=M.pendingData;M.pendingData=null;apply(body);}
}

/* ---- saving the layout: after a drag ends, at most one save every two seconds ---- */
function canSave(){return !!(window.ForgeShell&&window.ForgeShell.act&&(typeof window.ForgeShell.allowed!=='function'||window.ForgeShell.allowed('ui.layout.save')))&&M.layoutKnown;}
function scheduleSave(){
  M.dirty=true;
  if(!canSave()){say('Your arrangement is kept while this page is open, but it cannot be saved right now.');return;}
  if(M.saveTimer)clearTimeout(M.saveTimer);
  M.saveTimer=later(()=>{M.saveTimer=null;flushSave();},SAVE_WAIT_MS);
}
function positionsToSave(){
  const present=Object.keys(M.saved).filter(id=>M.byId.has(id)),others=Object.keys(M.saved).filter(id=>!M.byId.has(id));
  const keep=present.concat(others).slice(0,MAX_POSITIONS),out={};
  keep.forEach(id=>{out[id]=M.saved[id];});
  Object.keys(M.saved).forEach(id=>{if(!(id in out))delete M.saved[id];});
  return out;
}
async function flushSave(){
  if(M.saving){scheduleSave();return;}
  if(!M.dirty||!canSave())return;
  M.saving=true;
  try{
    const act=window.ForgeShell.act;
    const params={positions:positionsToSave(),expected_version:M.version};
    if(M.project)params.project=M.project;
    const result=await act.sendIntent(act.buildEnvelope('ui.layout.save',PAGE,params,null,act.randomKey()));
    const body=result.body||{};
    if(body.idempotent_replay===true){say(body.message+' Your arrangement is kept on this page and will be saved with your next move.');}      /* (R1) an answer from the record of an earlier save: nothing was saved by this try, and the arrangement stays marked as unsaved */
    else if(result.status===200&&body.outcome==='SUCCEEDED'&&body.result){M.version=Number.isInteger(body.result.version)?body.result.version:M.version+1;M.dirty=false;say('Layout saved.');}
    else if(result.status===409){
      say(body.message||'Your layout changed in another window; reload to see it.');
      await loadLayout();relayout();M.dirty=false;render();
    }
    else if(result.status===404){say(body.message||'That project is not known to you, so the layout was not saved.');}
    else if(window.ForgeAnswer&&window.ForgeAnswer.notController(result)){say(body.message);}      /* (R22: a proxy in front refused it, in the words of theme.js) */
    else if(result.status===401||result.status===403){say('This sign-in cannot save a layout. Your arrangement is kept while this page is open.');}
    else say((body.error&&body.error.message)||body.message||'The layout could not be saved. Your arrangement is kept while this page is open.');
  }catch(error){say(unknown(error,'The layout could not be saved because the controller did not answer. It will be saved with your next move.'));}
  finally{M.saving=false;}
}
async function resetLayout(){
  if(M.saveTimer){clearTimeout(M.saveTimer);M.saveTimer=null;}
  M.dirty=false;
  const act=window.ForgeShell&&window.ForgeShell.act;
  let note='The layout was reset to the automatic arrangement.';
  if(!(act&&(typeof window.ForgeShell.allowed!=='function'||window.ForgeShell.allowed('ui.layout.reset'))))note='The layout was reset on this page only, because this sign-in cannot change saved layouts.';
  else{
    try{
      const params={};if(M.project)params.project=M.project;
      const result=await act.sendIntent(act.buildEnvelope('ui.layout.reset',PAGE,params,null,act.randomKey()));
      if(result.body&&result.body.idempotent_replay===true)note='The layout was reset on this page. '+result.body.message;
      else if(!(result.status===200&&result.body&&result.body.outcome==='SUCCEEDED'))note='The layout was reset on this page, but the controller did not confirm that the saved layout was deleted.';
    }catch(error){note=unknown(error,'The layout was reset on this page, but the controller did not answer, so the saved layout may still exist.');}
  }
  M.saved={};M.version=0;M.layoutKnown=true;M.layoutFor=M.project;
  relayout();
  if(M.nodes.length)render();
  arrive();showHeadline();say(note);
}

/* ---- hover summary ---- */
function showTip(id){
  const node=M.byId.get(id),tip=$('map-tip'),at=M.pos[id];if(!node||!tip||!at||M.drag)return;
  tip.replaceChildren();
  tip.append(el('strong','',KIND_WORDS[node.kind]||'Item'),el('p','',labelOf(node)));
  const words=wordsOf(node);if(words)tip.append(el('p','',words));
  const meant=conditionOf(node);if(meant&&CONDITIONS[meant].means)tip.append(el('p','',CONDITIONS[meant].name+' means '+CONDITIONS[meant].means.charAt(0).toLowerCase()+CONDITIONS[meant].means.slice(1)));      /* P2-10: what the condition means, in the same words as the key */
  if(!node.anonymous){
    HOVER_FIELDS.forEach(field=>{if(node[field]!==undefined&&node[field]!==null)tip.append(el('p','quiet',labelFor(field)+': '+String(node[field])));});
    if(node.cause_label)tip.append(el('p','',causeWords(node)));
    if(node.last_activity_at)tip.append(el('p','quiet','Last activity: '+clock(node.last_activity_at)));
  }
  tip.hidden=false;
  const geo=M.size.get(id)||{w:CARD_W,h:CARD_H};
  if(tip.style){
    const right=Math.round(M.view.x+(at.x+geo.w/2)*M.view.k+8);
    let left=right;
    /* F18: the tip keeps its own width (CSS); beside the stage's right edge it is placed to the left of the card instead of being squeezed into the space that is left */
    const stage=$('map-stage'),room=stage&&stage.clientWidth,width=tip.offsetWidth;
    if(room>0&&width>0&&right+width>room)left=Math.max(4,Math.round(M.view.x+(at.x-geo.w/2)*M.view.k-8-width));
    tip.style.left=left+'px';tip.style.top=Math.round(M.view.y+(at.y-geo.h/2)*M.view.k)+'px';
  }
}
function hideTip(){const tip=$('map-tip');if(tip)tip.hidden=true;}
function labelFor(field){const found=IDENTITY.find(entry=>entry[0]===field);return found?found[1]:field;}

/* ---- keyboard: Tab reaches every node (in column order); the arrow keys move to a neighbour; Enter or Space opens the details; Escape closes ---- */
function neighbour(id,direction){
  const here=M.pos[id];if(!here)return null;
  let best=null,bestScore=Infinity;
  Array.from(M.els.keys()).forEach(other=>{      /* (only the cards that are shown: a hidden agent is not in the keyboard order) */
    if(other===id)return;
    const at=M.pos[other],dx=at.x-here.x,dy=at.y-here.y;
    const along=direction==='ArrowRight'?dx:direction==='ArrowLeft'?-dx:direction==='ArrowDown'?dy:-dy;
    const across=direction==='ArrowRight'||direction==='ArrowLeft'?Math.abs(dy):Math.abs(dx);
    if(along<=0)return;
    const score=along+across*2;
    if(score<bestScore||(score===bestScore&&best!==null&&other<best)){best=other;bestScore=score;}
  });
  return best;
}
function focusNode(id){const parts=M.els.get(id);if(parts&&typeof parts.node.focus==='function')parts.node.focus();}
function nudge(id,key,big){
  const node=M.byId.get(id),at=M.pos[id];
  if(!node||node.anonymous||!at)return false;      /* (a shape for a task you may not read is never moved) */
  const step=big?NUDGE_BIG:NUDGE_STEP,delta={ArrowLeft:[-1,0],ArrowRight:[1,0],ArrowUp:[0,-1],ArrowDown:[0,1]}[key];
  putNode(id,at.x+delta[0]*step,at.y+delta[1]*step);
  const clear=clearOfController(id,M.pos[id].x,M.pos[id].y);if(clear.moved)putNode(id,clear.x,clear.y);
  M.saved[id]={x:M.pos[id].x,y:M.pos[id].y};
  scheduleSave();      /* (the same path as the end of a drag: the same ui.layout.save, which says why when it cannot be saved) */
  const now=Date.now(),state=M.nudge&&M.nudge.id===id?M.nudge:(M.nudge={id:id,steps:0,said:0,last:0});
  state.steps+=1;
  if(canSave()&&(clear.moved||state.steps===1||state.steps-state.said>=NUDGE_ANNOUNCE_EVERY||now-state.last>=NUDGE_PAUSE_MS)){state.said=state.steps;say(labelOf(node)+' moved to '+M.pos[id].x+', '+M.pos[id].y+(clear.moved?', just below the Controller card, which a card never covers.':'.'));}
  state.last=now;
  return true;
}
function nodeKey(event,id,holder){
  const key=event.key;
  if(key==='Enter'||key===' '){event.preventDefault();select(id,true);return;}      /* (the focus stays on the node, so the arrow keys can move it at once) */
  if(key==='ArrowLeft'||key==='ArrowRight'||key==='ArrowUp'||key==='ArrowDown'){
    event.preventDefault();
    if(M.selected===id&&nudge(id,key,event.shiftKey))return;      /* (FC-22.6: on the selected node the arrows move it; on any other focused node they move the focus) */
    const next=neighbour(id,key);if(next)focusNode(next);return;
  }
  if(key==='ContextMenu'||(key==='F10'&&event.shiftKey)){event.preventDefault();openMenu(id,holder,null);}
}

/* ---- the node menu: the same menu from a right click, the menu button, the menu key or Shift+F10. Show details and Copy task id, then the actions that fit this node and this sign-in. ---- */
function menuItems(node){
  const items=[{label:'Show details',run:()=>select(node.id)}];
  if(!node.anonymous&&node.kind==='task'&&node.task_id)items.push({label:'Copy task id',run:()=>copyTaskId(node)});
  actionsFor(node).forEach(action=>items.push({label:action.label,run:trigger=>openActionSheet(action,trigger)}));
  return items;
}
function toggleMenu(id,trigger){      /* (the "…" pressed again while its own menu is open closes it and returns the focus to it) */
  if(M.menu&&M.menu.trigger===trigger){closeMenu(true);return;}
  openMenu(id,trigger,null);
}
function clampMenu(menu){      /* (after it is shown: keep the whole menu inside the map's visible area, shifting it left or up when it would run past the right or bottom edge) */
  if(!menu.style)return;
  const size=stageSize(),width=menu.offsetWidth||0,height=menu.offsetHeight||0;
  if(!width||!height)return;
  const left=parseFloat(menu.style.left)||0,top=parseFloat(menu.style.top)||0;
  menu.style.left=Math.round(Math.max(0,Math.min(left,size.width-width-MENU_EDGE)))+'px';
  menu.style.top=Math.round(Math.max(0,Math.min(top,size.height-height-MENU_EDGE)))+'px';
}
function outsideTap(event){      /* (a tap anywhere but on the menu or its own "…" closes it; the focus is not pulled back for it) */
  const menu=$('map-menu');if(!M.menu||!menu||menu.hidden)return;
  const target=event.target;
  if(target&&(menu.contains(target)||(M.menu.trigger&&M.menu.trigger.contains(target))))return;
  closeMenu(false);
}
function openMenu(id,trigger,event){
  const node=M.byId.get(id),menu=$('map-menu');if(!node||!menu)return;
  closeMenu(false);hideTip();
  const parts=M.els.get(id);
  M.menu={id:id,trigger:trigger,part:parts&&parts.menu===trigger?'menu':'node'};
  menu.replaceChildren();M.menuButtons=[];
  menuItems(node).forEach(item=>{
    const entry=el('li');entry.setAttribute('role','none');
    const button=el('button','secondary',item.label);button.setAttribute('type','button');button.setAttribute('role','menuitem');
    if(item.disabled){button.disabled=true;button.setAttribute('aria-disabled','true');}
    else{
      button.addEventListener('click',()=>{const trigger=M.menu?M.menu.trigger:null;closeMenu(false);item.run(trigger);});
    }
    button.addEventListener('keydown',menuKey);
    entry.append(button);menu.append(entry);M.menuButtons.push(button);
  });
  const at=M.pos[id];
  const geo=M.size.get(id)||{w:CARD_W,h:CARD_H};
  if(menu.style&&at){menu.style.left=Math.round(M.view.x+(at.x+geo.w/2-MENU_IN)*M.view.k)+'px';menu.style.top=Math.round(M.view.y+(at.y-geo.h/2+MENU_IN+12)*M.view.k)+'px';}
  menu.hidden=false;clampMenu(menu);
  trigger.setAttribute('aria-expanded','true');
  const first=enabledItems()[0];if(first&&typeof first.focus==='function')first.focus();
}
function enabledItems(){return M.menuButtons.filter(button=>!button.disabled);}
function menuKey(event){
  const buttons=enabledItems(),at=buttons.indexOf(event.target);
  if(event.key==='ArrowDown'){event.preventDefault();const next=buttons[(at+1)%buttons.length];if(next)next.focus();}
  else if(event.key==='ArrowUp'){event.preventDefault();const next=buttons[(at-1+buttons.length)%buttons.length];if(next)next.focus();}
  else if(event.key==='Escape'){event.preventDefault();closeAll();}
}
function closeMenu(restoreFocus){
  const menu=$('map-menu');if(!menu)return;
  const was=M.menu;M.menu=null;menu.hidden=true;
  if(was&&was.trigger)was.trigger.setAttribute('aria-expanded','false');
  if(was&&M.pendingData&&!M.drag){const body=M.pendingData;M.pendingData=null;apply(body);}      /* (before the focus goes back: the redraw may have replaced the button) */
  if(was&&restoreFocus){
    const parts=M.els.get(was.id),target=parts?parts[was.part]:null;      /* (the redrawn button or card, else the one that opened it) */
    const back=target||was.trigger;if(back&&typeof back.focus==='function')back.focus();
  }
}
function closeAll(){
  const hadMenu=M.menu!==null,hadBundle=!$('map-bundle').hidden,hadPanel=!$('map-panel').hidden;
  closeMenu(true);
  if(hadBundle)closeBundle(!hadMenu);
  if(hadPanel)closePanel(!hadMenu&&!hadBundle);
}
async function copyTaskId(node){
  const taskId=node.task_id;
  const clipboard=window.navigator&&window.navigator.clipboard;
  try{if(!clipboard||typeof clipboard.writeText!=='function')throw new Error('no clipboard');await clipboard.writeText(String(taskId));say('Copied the task id of '+taskName(node)+'.');}
  catch(error){say('Your browser did not allow copying. The task id is '+taskId+'.');}
}

/* ---- the detail panel ---- */
function linkFor(node){
  if(node.anonymous||!node.task_id)return null;
  const edge=M.edges.find(item=>item.task_id===node.task_id&&safeLink(item.link));
  return edge?edge.link:null;
}
const ASKED_MISSING='The task this link asked for is not on the map. It may not be shared with you, it may not have changed in the last '+MAX_SINCE_DAYS+' days, or the map may be too full to show it.';
function askedTask(){      /* (the task is named after the #, as #task=<encoded id>: a browser does not send that part, so the page route takes no option; a value that does not decode is kept as written and reported as missing) */
  const match=/^#task=(.+)$/.exec(String((window.location&&window.location.hash)||''));
  if(!match)return '';
  try{return decodeURIComponent(match[1]);}catch(error){return match[1];}
}
function openAsked(){      /* (a link may name one task, #task=: open its details; Current work leaves out a task that ended, so History is read once before it is called missing) */
  const node=M.nodes.find(other=>other.kind==='task'&&other.task_id===M.asked);
  if(!node&&M.filter==='current'){M.filter='history';$('map-filter').value=M.filter;M.since=dayText(new Date(Date.now()-MAX_SINCE_DAYS*86400000));syncSince();M.fitted=false;M.again=true;return;}
  M.asked='';
  if(node)select(node.id);else say(ASKED_MISSING);
}
function select(id,keepFocus){
  const node=M.byId.get(id);if(!node)return;
  const previous=M.selected;M.selected=id;
  [previous,id].forEach(key=>{const parts=key&&M.els.get(key);if(parts){const target=M.byId.get(key);setClass(parts.node,nodeClasses(target));parts.node.setAttribute('aria-label',describe(target)+(key===M.selected?' (details open)':''));}});
  M.nudge=null;
  renderPanel(node,keepFocus!==true);
  if(keepFocus===true)focusNode(id);
  reveal(id);
}
function reveal(id){      /* (R24-TASK-POLISH: the panel narrows the map, so the selected card may sit partly outside it: pan the view by the least that shows the whole card, then let the page scroll it into view) */
  const parts=M.els.get(id),at=M.pos[id],size=M.size.get(id);
  if(!parts||!at||!size)return;
  const stage=stageSize(),view=M.view,box=extentOf(at,size),margin=8;
  const left=view.x+box.x0*view.k,right=view.x+box.x1*view.k,top=view.y+box.y0*view.k,bottom=view.y+box.y1*view.k;
  let dx=0,dy=0;
  if(right>stage.width-margin)dx=stage.width-margin-right;
  if(left+dx<margin)dx=margin-left;      /* (a card wider than the map keeps its left edge in view) */
  if(bottom>stage.height-margin)dy=stage.height-margin-bottom;
  if(top+dy<margin)dy=margin-top;
  if(dx||dy){viewTouched();view.x+=dx;view.y+=dy;applyView();}
  if(typeof parts.node.scrollIntoView==='function'){
    let calm=false;try{calm=!!(window.matchMedia&&window.matchMedia('(prefers-reduced-motion: reduce)').matches);}catch(error){calm=false;}
    try{parts.node.scrollIntoView({block:'nearest',inline:'nearest',behavior:calm?'auto':'smooth'});}catch(error){}
  }
}
function fact(list,label,value){list.append(el('dt','',label),el('dd','',value));}
function renderPanel(node,focus){
  const panel=$('map-panel');
  $('map-panel-title').textContent=labelOf(node);
  $('map-panel-kind').textContent=(KIND_WORDS[node.kind]||'Item').toUpperCase();
  const words=wordsOf(node),condition=conditionOf(node);
  $('map-panel-state').textContent=words?('State: '+words+(condition?' ('+CONDITIONS[condition].name+')':'')):'No state is recorded for this item.';
  const flags=$('map-panel-flags');flags.replaceChildren();
  if(node.kind==='task'&&!node.anonymous){
    fact(flags,'Blocked or stopped',isStopped(node)?('Yes'+(node.cause_label?': '+causeWords(node):'')):'No');
    fact(flags,'Needs a person',node.needs_human===true?'Yes':'No');
    if(node.stopped_by_kind==='unknown')fact(flags,'Who stopped it','Not recorded');      /* (a name appears only when the controller sent one: only for a reader who may see everyone) */
    else if(typeof node.stopped_by==='string'&&node.stopped_by)fact(flags,'Who stopped it',node.stopped_by);
    if(node.pending_plan&&typeof node.pending_plan.status==='string')fact(flags,'Corrected plan',({PLANNING:'Being prepared',READY:'Waiting for confirmation',EXPIRED:'Expired before it was confirmed'})[node.pending_plan.status]||'Not recognized');
  }
  const link=$('map-panel-link');link.replaceChildren();
  const path=linkFor(node);
  if(path){const anchor=el('a','work-link',path.startsWith('/review/')?'Open the review page for this task':'Open what needs you on the Work page');anchor.setAttribute('href',path);link.append(anchor);}
  const identity=$('map-panel-identity');identity.replaceChildren();
  if(node.anonymous)identity.append(el('dd','','Nothing more about this task is shown to you, because it belongs to a project that is not shared with you.'));
  else{
    let any=false;
    IDENTITY.forEach(([field,label])=>{const value=node[field];if(value===undefined||value===null||value==='')return;any=true;fact(identity,label,Array.isArray(value)?value.join(', '):String(value));});
    if(!any)identity.append(el('dd','','No identity fields are recorded for this item.'));
  }
  const activity=$('map-panel-activity');activity.replaceChildren();
  let times=0;
  TIMES.forEach(([field,label])=>{if(node[field]){times+=1;activity.append(el('li','',label+': '+clock(node[field])));}});
  if(!times)activity.append(el('li','quiet','No times are recorded for this item.'));
  const capabilities=$('map-panel-capabilities');capabilities.hidden=true;$('map-panel-capabilities-body').replaceChildren();
  if(node.kind==='task'&&!node.anonymous&&node.task_id)loadCapabilities(node.task_id);
  renderActions(node);
  panel.hidden=false;
  if(focus&&typeof panel.focus==='function')panel.focus();
}
async function loadCapabilities(taskId){
  M.capSeq+=1;const mine=M.capSeq;
  try{
    const response=await apiGet('/api/v1/tasks/'+encodeURIComponent(taskId)+'/capabilities');
    if(!response.ok||mine!==M.capSeq)return;
    const body=await response.json();if(mine!==M.capSeq)return;
    const target=$('map-panel-capabilities-body');target.replaceChildren();
    const skills=Array.isArray(body.skills)?body.skills:[],connections=Array.isArray(body.connections)?body.connections:[];
    const directories=(Array.isArray(body.directory_grants)?body.directory_grants:[]).filter(item=>item&&item.path);      /* every grant is read-only: the record holds no write */
    if(body.status==='none_yet')target.append(el('p','quiet','No attempt has started yet, so nothing has been given to this task.'));
    else if(body.status==='unreadable')target.append(el('p','warning','What the latest attempt of this task was given could not be read.'));
    else{
      if(!skills.length&&!connections.length&&!directories.length)target.append(el('p','quiet',body.unresolved?body.unresolved:'This task was given no skills, tool connections or directories.'));
      else{
        if(skills.length||connections.length){
          const list=el('ul','plain');
          skills.forEach(item=>list.append(el('li','','Skill: '+(item.name||item.id)+(item.reason?' ('+item.reason+')':''))));
          connections.forEach(item=>list.append(el('li','','Connection: '+(item.name||item.id)+(item.status?' ('+item.status+')':'')+(item.reason?'; '+item.reason:''))));
          target.append(list);
        }
        if(directories.length){
          const block=el('div','item');block.append(el('span','item-label','Directories (read-only, with everything under them)'));
          const items=el('ul','plain');directories.forEach(item=>items.append(el('li','',String(item.path)+': read-only')));block.append(items);target.append(block);
        }
        if(body.unresolved)target.append(el('p','quiet',body.unresolved));
      }
    }
    $('map-panel-capabilities').hidden=false;
  }catch(error){}
}
function closePanel(restoreFocus){
  const was=M.selected;M.selected=null;M.capSeq+=1;
  $('map-panel').hidden=true;
  if(was&&M.els.has(was)){const target=M.byId.get(was);setClass(M.els.get(was).node,nodeClasses(target));M.els.get(was).node.setAttribute('aria-label',describe(target));if(restoreFocus)focusNode(was);}
}

/* ---- the actions on work (FC-22.3) ---- */
function may(intent){const shell=window.ForgeShell;return !!(shell&&shell.act&&typeof shell.allowed==='function'&&shell.allowed(intent));}      /* (no shell, or no answer from it, means no action: the page fails closed) */
/* R23-HIGH-RISK-HOLD item 3b: a plan template confirmed a HIGH or CRITICAL plan, so no person held its tasks and a person's Release does not lift the hold.  An administrator with a live admin session
   releases the whole plan (plan.release_high_risk, bound to the digest of the held tasks, with a fresh password or code).  Everyone else is told who can.  The controller judges every request again. */
const PLAN_RELEASE='plan.release_high_risk';
const TEMPLATE_HOLD_NOTE='A plan template confirmed this high-risk plan, so its tasks are held. An administrator can release the plan, or a person can confirm a corrected plan for this task.';
const NOTHING_WAITING='Nothing is waiting on this plan any more, so there is nothing to release.';
function adminLive(){      /* (fails closed: no shell, no answer or no live admin session means no control; the controller refuses the rest) */
  const door=window.ForgeShell;if(!door||typeof door.session!=='function')return false;
  let read=null;try{read=door.session();}catch(error){read=null;}
  const page=read&&typeof read==='object'?read.admin_page:null;
  return !!(page&&page.available===true&&(page.needs_session===false||(page.session!==null&&page.session!==undefined&&page.session!==false)));
}
function taskNodeOf(node){
  if(!node||node.anonymous===true)return null;
  if(node.kind==='task')return node;
  if(node.kind==='attempt')return M.nodes.find(other=>other.kind==='task'&&!other.anonymous&&other.task_id===node.task_id)||null;
  return null;
}
function currentAttemptNode(task){return M.nodes.find(other=>other.kind==='attempt'&&other.task_id===task.task_id&&task.attempt_number!==undefined&&other.attempt_number===task.attempt_number)||null;}
function setNodeOf(node){
  if(!node||node.anonymous===true)return null;
  if(node.kind==='work_set')return node;
  const task=taskNodeOf(node);if(!task)return null;
  const edge=M.edges.find(item=>item.kind==='set_task'&&item.to===task.id);
  const found=edge?M.byId.get(edge.from):null;
  return found&&found.kind==='work_set'?found:null;
}
function attemptWords(task){return task.attempt_number!==undefined?('attempt '+task.attempt_number):'no attempt yet';}
function actionsFor(node){
  const out=[];
  if(!node||node.anonymous===true)return out;      /* a task you may not read has no action, and neither has a configured agent */
  const task=taskNodeOf(node);
  if(task){
    const current=currentAttemptNode(task);
    const stale=node.kind==='attempt'&&!(current&&current.id===node.id);      /* an earlier attempt is history: nothing is aimed at it */
    const aimed=node.kind==='attempt'?node.attempt_id:(current?current.attempt_id:null);
    const state=typeof task.state==='string'?task.state:'';
    const base={task:task,node:node,attemptId:stale?null:aimed};
    if(!stale){
      if(task.request_id&&may('request.direction')&&RUNNING_STATES.test(state))out.push(Object.assign({id:'steer',label:'Steer…',intent:'request.direction',target:task.request_id,confirm:'Send the direction'},base));
      if(!ENDED_STATES.test(state)&&state!=='CANCEL_REQUESTED'&&task.held!==true&&may('task.hold'))out.push(Object.assign({id:'hold',label:'Hold…',intent:'task.hold',target:task.task_id,confirm:'Hold the task'},base));
      if(task.held===true&&task.template_hold!==true&&may('task.release_hold'))out.push(Object.assign({id:'release',label:'Release hold…',intent:'task.release_hold',target:task.task_id,confirm:'Release the hold'},base,{attemptId:null}));      /* (a template's hold is not a person's: this Release is never offered for it) */
      if(task.template_hold===true&&typeof task.plan_id==='string'&&task.plan_id&&may(PLAN_RELEASE)&&adminLive())out.push({id:'release-plan',label:'Release plan…',intent:'plan.release_high_risk',target:task.plan_id,confirm:'Release the plan',planId:task.plan_id,task:null,node:node,attemptId:null});
      if(!ENDED_STATES.test(state)&&state!=='CANCEL_REQUESTED'&&may('task.cancel'))out.push(Object.assign({id:'stop',label:'Cancel the task…',intent:'task.cancel',target:task.task_id,confirm:'Cancel the task'},base));
      if(task.declare_ended_runner&&may('runtime.declare_ended'))out.push(Object.assign({id:'declare-ended',label:'Declare the run ended…',intent:'runtime.declare_ended',target:task.declare_ended_runner,confirm:'Declare the run ended'},base,{attemptId:null}));
      if(task.cause&&!NO_RESPOND_STATES.test(state)&&may('task.retry_with_directions'))out.push(Object.assign({id:'respond',label:'Respond…',intent:'task.retry_with_directions',target:task.task_id,confirm:'Send my directions'},base));
    }
  }
  const set=setNodeOf(node);
  if(set&&set.set_id&&!SET_ENDED.test(set.set_state||'')&&may('changeset.stop'))out.push({id:'stop-set',label:'Stop the whole set…',intent:'changeset.stop',target:set.set_id,confirm:'Stop every unfinished step of the set',set:set,node:node,attemptId:null,task:null});
  return out;
}
function unavailableAgents(task){
  const mine=new Set([task.id]);
  M.nodes.forEach(other=>{if(other.kind==='attempt'&&other.task_id===task.task_id)mine.add(other.id);});
  M.edges.forEach(edge=>{if(edge.kind==='plan_task'&&edge.to===task.id)mine.add(edge.from);});
  const found=new Map();
  M.edges.forEach(edge=>{
    const other=mine.has(edge.from)?M.byId.get(edge.to):(mine.has(edge.to)?M.byId.get(edge.from):null);
    if(other&&/^(capability|connection|machine)$/.test(other.kind)&&/^(UNAVAILABLE|DISCONNECTED)$/.test(conditionOf(other)||''))found.set(other.id,other);
  });
  return Array.from(found.values());
}
function renderActions(node){
  const list=$('map-panel-actions-list'),note=$('map-panel-actions-note'),agents=$('map-panel-agents');
  list.replaceChildren();agents.replaceChildren();note.textContent='';
  if(node.anonymous===true){note.textContent='No action is offered on work you may not read.';return;}
  if(/^(connection|capability|machine)$/.test(node.kind)){
    note.textContent='This is a configured agent, not a piece of work, so it has no work action. Which agent does a job is set on the Status page, on the cards "Jobs and their model lists" and "Fleet and qualification". Administrators also find the Fleet card on the Admin page. Nothing is reassigned from here.';
    agentLinks(agents);return;
  }
  const actions=actionsFor(node);
  actions.forEach(action=>{
    const button=el('button',action.id==='stop'||action.id==='stop-set'?'danger':'secondary',action.label);
    button.setAttribute('type','button');button.setAttribute('data-action',action.id);
    button.addEventListener('click',()=>openActionSheet(action,button));
    list.append(button);
  });
  const task=taskNodeOf(node);
  if(!actions.length)note.textContent=node.kind==='request'||node.kind==='plan'?'Work actions are on the tasks of this item, not on the item itself.':'No action is available here: your access does not allow one, or the work has ended or moved on.';
  if(task&&task.template_hold===true&&!actions.some(action=>action.id==='release-plan'))note.textContent=(note.textContent?note.textContent+' ':'')+TEMPLATE_HOLD_NOTE;      /* (two sentences, for anyone who may not release it: they name the administrator's release and a person's corrected plan) */
  if(task&&!ENDED_STATES.test(task.state||'')){
    const down=unavailableAgents(task);
    if(down.length){
      agents.append(el('p','',(down.length===1?'An agent this work depends on is not available: ':'Agents this work depends on are not available: ')+down.map(item=>labelOf(item)+' ('+(wordsOf(item)||'not available')+')').join('; ')+'. Nothing is reassigned automatically, and there is no reassignment action here.'));
      agentLinks(agents);
    }
  }
}
function agentLinks(target){
  const row=el('p','quiet','Look at the agents: ');
  AGENT_LINKS.forEach(([path,label],index)=>{if(index)row.append(document.createTextNode(' · '));const anchor=el('a','work-link',label);anchor.setAttribute('href',path);row.append(anchor);});
  target.append(row);
}

/* ---- the confirm sheet: a modal dialog that shows what will be done, in words, from the facts the controller reads now ---- */
function sheetIntro(action){
  switch(action.id){
    case 'steer':return 'Give this work a direction. The planner decides whether it applies at the next step, stops the running step and starts it again, or prepares a corrected plan (a corrected plan waits for you to confirm it). Check the box to stop the running step now instead; its partial work is kept. The direction applies to the whole request; only an interruption is limited to this step.';
    case 'hold':return 'Holding stops any new step of this task from starting. It does not pause the running agent: no agent can be paused, so choose what happens to the step that is running now.';
    case 'release':return 'Releasing lets the task start again on the controller’s next scheduling pass, exactly as it would have before it was held. Only a person can release a hold.';
    case 'release-plan':return 'A plan template confirmed this plan at high risk and no person did, so none of its tasks starts. Releasing the plan lets every task listed below start on the controller’s next scheduling pass. A task that a person held stays held. The release is bound to the tasks you see here: if one changed, nothing is released and you are asked to look again.';
    case 'stop':return 'Cancels the task. The work already produced is kept as evidence; nothing is deleted.';
    case 'declare-ended':return 'Use this only when the program that runs this agent was killed (for example it ran out of memory) and the task still holds its slot. The controller checks again, when you confirm, that the program is gone on this boot. If it is still running, use Cancel instead.';
    case 'respond':return 'Your directions are advice for the next attempt or for a corrected plan; they never change the checks or the files the task may change. The controller chooses between trying the same plan again and preparing a new plan, as it does on the Work page, and tells you which.';
    default:return 'This stops every step of the set that has not ended, across all of its repositories. The steps are listed below before you confirm. The work already produced is kept. It is a separate action from stopping one task.';
  }
}
function prepareFields(action){
  ['map-sheet-text-wrap','map-sheet-interrupt-wrap','map-sheet-mode-wrap','map-sheet-reason-wrap'].forEach(id=>{$(id).hidden=true;});
  $('map-sheet-text').value='';$('map-sheet-reason').value='';$('map-sheet-interrupt').checked=false;$('map-sheet-mode-finish').checked=true;$('map-sheet-mode-interrupt').checked=false;
  $('map-sheet-mode-note').textContent='';
  const running=action.task&&RUNNING_STATES.test(action.task.state||'');
  if(action.id==='steer'){
    $('map-sheet-text-label').textContent='Your direction';$('map-sheet-text').setAttribute('maxlength',String(MAX_STEER));$('map-sheet-text-wrap').hidden=false;
    $('map-sheet-interrupt-wrap').hidden=false;
  }
  if(action.id==='respond'){$('map-sheet-text-label').textContent='Your directions for the next attempt (at most 1,000 characters)';$('map-sheet-text').setAttribute('maxlength',String(MAX_RESPOND));$('map-sheet-text-wrap').hidden=false;}
  if(action.id==='hold'){
    $('map-sheet-mode-wrap').hidden=false;$('map-sheet-reason-wrap').hidden=false;
    $('map-sheet-mode-interrupt-label').hidden=!running;$('map-sheet-mode-interrupt').disabled=!running;
    $('map-sheet-mode-note').textContent=running
      ?'If you interrupt, the running step is canceled and its partial work is kept. The task goes back to the queue and, after you release the hold, starts again with a new attempt.'
      :'No step is running right now, so there is nothing to interrupt: no new step starts until you release the hold.';
  }
  if(action.id==='release'||action.id==='release-plan'||action.id==='stop-set'||action.id==='stop'||action.id==='declare-ended')$('map-sheet-reason-wrap').hidden=false;
  $('map-sheet-stepup-wrap').hidden=true;$('map-sheet-password').value='';$('map-sheet-code').value='';
  $('map-sheet-reason-label').textContent=action.id==='release-plan'?'Why are you releasing it? (required; kept in the audit record, with your name)':action.id==='stop'?'Why are you stopping it? (required; shown in the Status log and kept in the audit record)':action.id==='declare-ended'?'Why are you declaring it ended? (kept in the audit record, with your name)':action.id==='stop-set'?'Why are you stopping the set? (required; shown in the Status log and kept in the audit record)':'Reason (optional, kept in the audit record)';
}
/* a refused proof names only the factor the account has; both is the words for both */
function refusedProofWords(f,nothing){const once=' (an authenticator code works once, so wait for the next one). Make sure your authenticator shows the code for ForgeCommand and this device\'s clock is right';return f.password&&!f.code?'That password was not accepted. '+nothing+', and you are still signed in. Check it and try again.':f.code&&!f.password?'That code was not accepted. '+nothing+', and you are still signed in. Check it and try again'+once+'.':'That password or code was not accepted. '+nothing+', and you are still signed in. Check them and try again'+once+'.';}
function sheetError(message,body){const target=$('map-sheet-error');target.textContent=message;target.hidden=false;refusalNote(target,body);}
function closeSheet(restoreFocus){
  const was=M.sheet;M.sheet=null;
  $('map-sheet-password').value='';$('map-sheet-code').value='';$('map-sheet-stepup-wrap').hidden=true;      /* (a password never stays on the page) */
  $('map-sheet').hidden=true;
  const door=window.ForgeShell&&window.ForgeShell.modal;if(door)door.close($('map-sheet'));      /* FC-37.6a (D-111): the page is live again before focus moves */
  if(was&&restoreFocus&&was.trigger&&typeof was.trigger.focus==='function')was.trigger.focus();
}
function sheetKey(event){
  if(event.key==='Escape'){event.preventDefault();if(event.stopPropagation)event.stopPropagation();closeSheet(true);}      /* (Tab is kept inside by the shell's modal helper, FC-37.6a) */
}
async function openActionSheet(action,trigger){
  closeSheet(false);closeMenu(false);hideTip();
  const act=window.ForgeShell&&window.ForgeShell.act;if(!act)return;
  M.sheet={action:action,trigger:trigger||null,key:act.randomKey(),digest:null,busy:false,blocked:false};
  $('map-sheet-title').textContent=action.label.replace('…','');
  $('map-sheet-intro').textContent=sheetIntro(action);
  $('map-sheet-facts').replaceChildren();$('map-sheet-steps').replaceChildren();
  $('map-sheet-error').hidden=true;$('map-sheet-error').textContent='';
  prepareFields(action);
  $('map-sheet-confirm').textContent=action.confirm;$('map-sheet-confirm').disabled=true;
  $('map-sheet-facts').append(el('dd','','Reading the current state from the controller…'));
  $('map-sheet').hidden=false;
  const door=window.ForgeShell&&window.ForgeShell.modal;if(door)door.open($('map-sheet'),restore=>closeSheet(restore));      /* FC-37.6a (D-111): the page behind is inert, the sheet is modal */
  const heading=$('map-sheet-title');if(typeof heading.focus==='function')heading.focus();
  await readSheetFacts();
}
function movedWords(attemptId,current){return 'This command was for attempt '+attemptId+', but the task has moved on to '+(current?('attempt '+current):'no running step')+'. Nothing was done. Look at the task again and decide.';}
async function readSheetFacts(){
  const state=M.sheet;if(!state)return;
  const action=state.action,act=window.ForgeShell.act;
  try{
    const reading=await act.readPrecondition(action.intent,action.target,action.attemptId&&action.intent!=='task.release_hold'?{attempt_id:action.attemptId}:undefined);
    if(M.sheet!==state)return;
    state.digest=reading.precondition_digest;
    const facts=reading.facts||{};
    renderSheetFacts(action,facts);
    state.blocked=false;
    let current;
    if(action.attemptId){
      if(action.intent==='request.direction'){const values=Object.keys(facts.running_attempts||{}).map(key=>facts.running_attempts[key]);current=values.includes(action.attemptId)?action.attemptId:(values[0]||null);}
      else current=facts.current_attempt_id===undefined?action.attemptId:facts.current_attempt_id;
      if(current!==action.attemptId){state.blocked=true;sheetError(movedWords(action.attemptId,current));}
    }
    if(action.id==='respond'&&action.task&&action.task.cause==='UNKNOWN'){state.blocked=true;sheetError(UNKNOWN_CAUSE_WORDS);}
    if(action.id==='declare-ended'&&facts.eligible!==true){state.blocked=true;sheetError(facts.refusal||'The controller could not confirm that the run ended. Nothing was changed.');}
    if(action.id==='stop-set'&&Array.isArray(facts.steps)&&!facts.steps.length){state.blocked=true;sheetError('Every step of this set has already ended, so there is nothing to stop.');}
    if(action.id==='release-plan'){
      if(!(Array.isArray(facts.held_tasks)&&facts.held_tasks.length)){state.blocked=true;sheetError(NOTHING_WAITING);}
      else if(!await stepUpSetup(state)){state.blocked=true;}
      if(M.sheet!==state)return;
    }
    $('map-sheet-confirm').disabled=state.blocked;
  }catch(error){
    if(M.sheet!==state)return;
    $('map-sheet-facts').replaceChildren();
    sheetError(error&&error.status===401?'Your sign-in ended. Sign in again, then come back to the map. Nothing was done.':((error&&error.message)||'The controller could not be reached, so nothing was done.'));
  }
}
/* The step-up for the release of a plan, the same flow as the Work page's finalize: a fresh password or code, sent once in a request body to /api/v1/step-up with the purpose and the digest the page read as
   the target; one idempotency key from the moment the proof is earned.  The page decides nothing: the controller judges the proof, the session and the held tasks again. */
async function stepUpSetup(state){
  let account=null;try{const read=await apiGet('/api/v1/account');if(read.status===200)account=await read.json();}catch(error){account=null;}
  if(M.sheet!==state)return false;
  const factors={password:!!(account&&account.password&&account.password.set),code:!!(account&&account.authenticator==='active')};
  state.factors=factors;state.proof=null;
  if(!factors.password&&!factors.code){sheetError('Your account has no password or authenticator that this page can ask for. Release the plan at the workstation command line (forgecommand plan release-hold '+state.action.planId+'), or turn on an authenticator on your account page. Nothing was released.');return false;}
  $('map-sheet-stepup-wrap').hidden=false;
  $('map-sheet-stepup-intro').textContent=factors.password&&!factors.code?'This plan is high-risk, so confirm it is you: enter your password. It is sent once, to the controller only, and is not kept on this page.':factors.code&&!factors.password?'This plan is high-risk, so confirm it is you: enter a code from your authenticator app. It is sent once, to the controller only, and is not kept on this page.':'This plan is high-risk, so confirm it is you: enter your password or a code from your authenticator app. It is sent once, to the controller only, and is not kept on this page.';
  $('map-sheet-password').hidden=!factors.password;$('map-sheet-password-label').hidden=!factors.password;$('map-sheet-code').hidden=!factors.code;
  const passwordWrap=$('map-sheet-password').parentNode;if(passwordWrap&&passwordWrap.className==='pw')passwordWrap.hidden=!factors.password;      /* (the show/hide button goes with its field) */
  if(window.ForgeEye)window.ForgeEye.hideAll();      /* (a password shown last time starts hidden) */$('map-sheet-code-label').hidden=!factors.code;
  return true;
}
async function stepUpPost(payload){
  const door=window.ForgeShell&&window.ForgeShell.net&&typeof window.ForgeShell.net.request==='function'?window.ForgeShell:null;
  const options={method:'POST',credentials:'omit',cache:'no-store',body:JSON.stringify(payload)};
  if(!door)return {status:0,body:{message:'This page could not reach the controller to confirm it is you, so nothing was released. Reload the page and try again.'}};      /* (the shell's one door sends everything; without it nothing is sent) */
  const response=await door.net.request('credential','/api/v1/step-up',Object.assign(options,{headers:door.headers({'Content-Type':'application/json'})}));
  if(door.act&&typeof door.act.noteServerTime==='function')door.act.noteServerTime(response);
  let body={};try{body=await response.json();}catch(error){body={};}
  return {status:response.status,body:body};
}
function heldTaskName(id){const found=M.nodes.find(other=>other.kind==='task'&&!other.anonymous&&other.task_id===id);return found?taskName(found):String(id);}
function renderSheetFacts(action,facts){
  const list=$('map-sheet-facts'),steps=$('map-sheet-steps');list.replaceChildren();steps.replaceChildren();
  const task=action.task;
  if(action.id==='release-plan'){
    const held=Array.isArray(facts.held_tasks)?facts.held_tasks:[];
    fact(list,'Plan',action.planId);
    list.append(el('dt','','Tasks that will be released'),el('dd','',plural(held.length,'task','tasks')));
    held.forEach(item=>steps.append(el('li','',heldTaskName(Array.isArray(item)?item[0]:item))));
    return;
  }
  if(task){
    fact(list,'Task',taskName(task));
    fact(list,'Project',task.repository_id||'not recorded');
    fact(list,'State',(facts.state?stateText(facts.state):(wordsOf(task)||'not recorded'))+(task.held===true?' (held by a person)':''));
    if(action.id==='declare-ended'&&Array.isArray(facts.will_happen))facts.will_happen.forEach((line,index)=>fact(list,index?'':'What will happen',line));
    const attempt=facts.current_attempt_id||(facts.running_attempts&&Object.keys(facts.running_attempts).length?facts.running_attempts[task.task_id]:null);
    fact(list,'Attempt',attempt?attempt+' ('+attemptWords(task)+')':'none has started yet');
    if(action.id==='respond'){fact(list,'Why it stopped',causeWords(task)||'not recorded');}
    if(action.id==='steer'&&action.target)fact(list,'Request',action.target);
  }else if(action.set){
    fact(list,'Set of work',action.set.set_id);
    fact(list,'Group',action.set.group_id||'not recorded');
    fact(list,'State of the set',facts.state?stateText(facts.state):'not recorded');
    const items=Array.isArray(facts.steps)?facts.steps:[];
    list.append(el('dt','','Steps that will be stopped'),el('dd','',plural(items.length,'step','steps')));
    items.forEach(step=>steps.append(el('li','',taskNameById(step.task_id)+': '+String(step.repository_id)+', '+stateText(step.state||'')+(step.current_attempt_id?', '+step.current_attempt_id:', no attempt yet'))));
  }
}
function sheetParams(action){
  const params={};
  if(action.id==='steer'){
    const text=$('map-sheet-text').value.trim();
    if(!text)return {error:'Please write the direction. It is advice for the planner and the workers.'};
    params.direction=text;if($('map-sheet-interrupt').checked)params.interrupt=true;
  }
  if(action.id==='respond'){
    const text=$('map-sheet-text').value.trim();
    if(!text)return {error:'Please write your directions for the next attempt (up to 1,000 characters).'};
    if(text.length>MAX_RESPOND)return {error:'Your directions are longer than 1,000 characters. Please shorten them.'};
    params.directions=text;
  }
  if(action.id==='hold'){params.mode=$('map-sheet-mode-interrupt').checked?'INTERRUPT':'FINISH_STEP';const reason=$('map-sheet-reason').value.trim();if(reason)params.reason=reason;}
  if(action.id==='release'){const reason=$('map-sheet-reason').value.trim();if(reason)params.reason=reason;}
  if(action.id==='stop-set'){const reason=$('map-sheet-reason').value.trim();if(!reason)return {error:'Please say why you are stopping this set. It is shown in the Status log and kept in the audit record.'};params.reason=reason;}
  if(action.id==='declare-ended'){const reason=$('map-sheet-reason').value.trim();if(!reason)return {error:'Please say why you are declaring this run ended. It is kept in the audit record.'};params.reason=reason;}
  if(action.id==='stop'){const reason=$('map-sheet-reason').value.trim();if(!reason)return {error:'Please say why you are stopping this task. It is shown in the Status log and kept in the audit record.'};params.reason=reason;}
  if(action.id==='release-plan'){const reason=$('map-sheet-reason').value.trim();if(!reason)return {error:'Please say why you are releasing this plan. It is kept in the audit record, with your name.'};params.reason=reason;}
  if(action.attemptId&&action.id!=='release')params.attempt_id=action.attemptId;
  return {params:params};
}
function outcomeWords(action,result){
  const body=result&&typeof result==='object'?result:{};
  if(action.id==='stop-set'){
    let text=typeof body.message==='string'?body.message:'The set was stopped.';
    const failed=Array.isArray(body.could_not_stop)?body.could_not_stop:[];
    if(failed.length)text+=' Not stopped: '+failed.map(item=>taskNameById(item.task_id)+' ('+item.repository_id+'): '+item.reason).join('; ')+'.';
    return text;
  }
  if(action.id==='stop')return 'Cancel requested for '+taskName(action.task)+'. The map shows its state as the controller records it.';
  return typeof body.message==='string'&&body.message?body.message:'Done.';
}
async function confirmSheet(){
  const state=M.sheet;if(!state||state.busy||state.blocked)return;
  const action=state.action,act=window.ForgeShell.act;
  const built=sheetParams(action);
  if(built.error){sheetError(built.error);return;}
  const stepUp=action.id==='release-plan'&&!!state.factors;
  if(stepUp&&!state.proof&&!$('map-sheet-password').value&&!$('map-sheet-code').value.trim()){sheetError((state.factors.password&&!state.factors.code?'Type your password.':state.factors.code&&!state.factors.password?'Type a code from your authenticator app.':'Type your password or a code from your authenticator app.')+' It confirms that it is you releasing this plan.');return;}
  state.busy=true;$('map-sheet-confirm').disabled=true;$('map-sheet-error').hidden=true;
  const live=()=>M.sheet===state;      /* (FC-37.6a: the sheet may have been closed, by a bar switch, while this was on its way: the result is then said on the page, and nothing in a newer sheet is touched) */
  const report=(message,answer)=>{if(live())sheetError(message,answer);else say(message,answer);};
  try{
    if(stepUp){
      if(!state.proof){
        const payload={purpose:PLAN_RELEASE,target:state.digest};
        if(state.factors.password)payload.password=$('map-sheet-password').value;
        if(state.factors.code)payload.code=$('map-sheet-code').value.trim();
        let proved;
        try{proved=await stepUpPost(payload);}finally{$('map-sheet-password').value='';$('map-sheet-code').value='';}      /* (gone from the page as soon as it is sent) */
        if(!live())return;
        if(proved.status===401){report(refusedProofWords(state.factors,'Nothing was released'));$('map-sheet-confirm').disabled=false;return;}
        if(proved.status!==200||!proved.body.step_up||!proved.body.step_up.proof){report((proved.body.error&&proved.body.error.message)||proved.body.message||'The confirmation was not accepted, so nothing was released.');$('map-sheet-confirm').disabled=false;return;}
        state.proof=proved.body.step_up.proof;state.key=act.randomKey();      /* one key from the moment the proof is earned; a resend reuses both */
      }
      built.params.step_up=state.proof;
    }
    const result=await act.sendIntent(act.buildEnvelope(action.intent,action.target,built.params,state.digest,state.key));
    const body=result.body||{};
    if(state.proof&&!(result.status===200&&(body.outcome==='SUCCEEDED'||body.idempotent_replay===true)))state.proof=null;      /* any answer but success: the proof may be spent, so the next try asks again */
    if(body.idempotent_replay===true){if(live())closeSheet(true);say(body.message);load(true);return;}      /* (R1) */
    if(result.status===200&&body.outcome==='SUCCEEDED'){if(live())closeSheet(true);say(outcomeWords(action,body.result));load(true);return;}
    if(result.status===200&&body.outcome==='FAILED'){report((body.error&&body.error.message)||'The controller could not do that. Nothing was reported as done.',body);if(live())$('map-sheet-confirm').disabled=false;return;}
    if(result.status===412){
      state.key=act.randomKey();
      report('This changed while you were looking. The facts above were read again. Look at them, then confirm again if it is still what you want.');
      if(live())await readSheetFacts();      /* (the notice stays; the facts are read again and the sheet is usable again unless the work moved on) */
      load(true);return;
    }
    if(result.status===409){state.blocked=true;report(body.message||'The work has moved on since you looked. Nothing was done. Look at the task again and decide.',body);load(true);return;}
    if(result.status===401&&!(window.ForgeAnswer&&window.ForgeAnswer.notController(result))){state.blocked=true;report('Your sign-in ended. Sign in again, then come back to the map. Nothing was done.');return;}
    if(result.status===403){report(body.message||'These credentials may not do that. Nothing was done.',body);return;}
    report(body.message||(body.error&&body.error.message)||('The request was not accepted (status '+result.status+'). Nothing was done.'),body);if(live())$('map-sheet-confirm').disabled=false;
  }catch(error){
    report(unknown(error,'The controller did not answer, so it is not known whether this was done. Look first: Cancel and look at the map, then do it again. From this page, within 15 minutes and until the page is reloaded, the same request is treated as the same request; after a reload, in another tab or later it may run again.'));
    if(live())$('map-sheet-confirm').disabled=false;
  }finally{state.busy=false;}
}

/* ---- a line that stands for several tasks ---- */
function openBundle(group,badge){
  const box=$('map-bundle'),list=$('map-bundle-list');
  list.replaceChildren();
  group.forEach(edge=>{
    const from=M.byId.get(edge.from),to=M.byId.get(edge.to);
    const item=el('li');
    const name=edge.task_id?taskNameById(edge.task_id):ANON;
    item.append(el('span','',name+' ('+labelOf(from)+' '+(EDGE_WORDS[edge.kind]||edge.kind)+' '+labelOf(to)+') '));
    const path=safeLink(edge.link);
    if(path&&!(from.anonymous||to.anonymous)){const anchor=el('a','work-link','Open');anchor.setAttribute('href',path);anchor.setAttribute('aria-label','Open the page for '+name);item.append(anchor);}
    list.append(item);
  });
  M.bundleTrigger=badge;box.hidden=false;if(typeof box.focus==='function')box.focus();
}
function closeBundle(restoreFocus){
  $('map-bundle').hidden=true;
  if(restoreFocus&&M.bundleTrigger&&typeof M.bundleTrigger.focus==='function')M.bundleTrigger.focus();
}

/* ---- the list view: the same nodes and connections as a table ---- */
function cell(row,value){const item=el('td','',value);row.append(item);return item;}
function renderList(){
  const nodes=$('map-list-nodes'),edges=$('map-list-edges');nodes.replaceChildren();edges.replaceChildren();
  const shown=new Set(M.shown.map(node=>node.id)),count=hiddenCount();
  const note=$('map-list-disc');if(note)note.textContent=discWords(count);      /* (the list follows the same choice as the map, and says how many are hidden) */
  M.shown.slice().sort((a,b)=>{const ca=COLUMN_OF[a.kind],cb=COLUMN_OF[b.kind];return ca!==cb?ca-cb:byId(a,b);}).forEach(node=>{
    const row=el('tr');
    cell(row,KIND_WORDS[node.kind]||node.kind);cell(row,labelOf(node));
    const condition=conditionOf(node),text=wordsOf(node);
    cell(row,[text,condition?'('+CONDITIONS[condition].name+')':'',node.cause_label&&text.indexOf(node.cause_label)<0?node.cause_label:''].filter(Boolean).join(' ')||'No state recorded');
    const link=cell(row,'');const path=linkFor(node);
    if(path){const anchor=el('a','work-link','Open');anchor.setAttribute('href',path);anchor.setAttribute('aria-label','Open the page for '+labelOf(node));link.append(anchor);}else link.textContent='None';
    nodes.append(row);
  });
  M.edges.filter(edge=>shown.has(edge.from)&&shown.has(edge.to)).forEach(edge=>{
    const from=M.byId.get(edge.from),to=M.byId.get(edge.to),row=el('tr');
    cell(row,labelOf(from));cell(row,EDGE_WORDS[edge.kind]||edge.kind);cell(row,labelOf(to));
    const link=cell(row,'');const path=safeLink(edge.link);
    if(path&&!(from.anonymous||to.anonymous)){const anchor=el('a','work-link','Open');anchor.setAttribute('href',path);anchor.setAttribute('aria-label','Open the page for '+(edge.task_id?taskNameById(edge.task_id):'this connection'));link.append(anchor);}else link.textContent='None';
    edges.append(row);
  });
}
/* ---- disconnected agents: hidden until the person asks; how many are hidden is always said, beside the toolbar ---- */
function hiddenCount(){return M.nodes.filter(isHideable).length;}
function discWords(count){
  if(!M.data)return 'Not known yet: the map has not been read.';      /* (FC-31.6e2c: "none are disconnected" is said only from a map that was read) */
  const depended=M.nodes.filter(node=>isDisconnected(node)&&isDependedOn(node)).length;      /* (P10-02: these are never hidden, so they are said apart) */
  const busy=depended?plural(depended,'disconnected agent has work in progress and is shown in red.','disconnected agents have work in progress and are shown in red.'):'';
  if(!count)return busy||'No agents are disconnected.';
  return (M.showDisc?'Showing all agents, including '+count+' disconnected.':plural(count,'disconnected agent is hidden.','disconnected agents are hidden.'))+(busy?' '+busy:'');
}
function renderDiscNote(){
  const count=hiddenCount(),words=discWords(count);
  const text=$('map-disc-text'),show=$('map-disc-show'),toggle=$('map-disc-toggle');
  if(text&&M.discText!==words){text.textContent=words;M.discText=words;}      /* (written only when it changes, so a screen reader is not told the same thing at every refresh) */
  if(show){show.hidden=count===0||!M.data;show.textContent=M.showDisc?'Hide':'Show';}
  if(toggle)toggle.setAttribute('aria-pressed',M.showDisc?'true':'false');
  const listNote=$('map-list-disc');if(listNote)listNote.textContent=words;
}
function setShowDisc(on){
  M.showDisc=!!on;
  if(M.selected&&!M.showDisc&&isHideable(M.byId.get(M.selected)))closePanel(false);
  render();
  if(M.fitted){arrive();showHeadline();}
}
function setList(on){
  M.list=on;
  const toggle=$('map-list-toggle');toggle.setAttribute('aria-pressed',on?'true':'false');toggle.textContent=on?'Map view':'List view';
  $('map-list').hidden=!on;$('map-stage').hidden=on;
  if(on){closeMenu(false);hideTip();renderList();}
  else if(M.nodes.length){WIDTHS.clear();relayout();render();}      /* (the sizes are measured with the map visible) */
}

/* ---- the legend: "Color and Icon Mapping", on the page and in the list view, from the one table of conditions ---- */
function keyMark(style){      /* the swatch of the legend: the condition's mark, a plug drawn as a shape */
  if(style.icon!=='plug')return null;
  const mark=svg('svg',{viewBox:'0 0 24 24',width:16,height:16,fill:'none',stroke:'currentColor','stroke-width':2,'stroke-linecap':'round','stroke-linejoin':'round','aria-hidden':'true',focusable:'false'});
  mark.append(svg('path',{d:PLUG}));return mark;
}
function renderLegends(){
  ['map-legend-list','map-list-legend-list'].forEach(id=>{
    const list=$(id);list.replaceChildren();
    CONDITION_ORDER.forEach(condition=>{
      const style=CONDITIONS[condition],item=el('li','map-key-row');
      const key=el('span','map-key cond-'+slug(condition),style.icon?'':style.glyph),drawn=keyMark(style);if(drawn)key.append(drawn);key.setAttribute('aria-hidden','true');
      const text=el('span','map-key-text');text.append(el('strong','',style.name),el('span','',style.words));
      item.setAttribute('data-condition',condition);item.append(key,text);list.append(item);
    });
    Object.keys(BADGES).forEach(name=>{
      const item=el('li','map-key-row');item.setAttribute('data-badge',name);
      const key=el('span','map-key map-key-badge badge-'+slug(name),BADGES[name].text);key.setAttribute('aria-hidden','true');
      const text=el('span','map-key-text');text.append(el('strong','',BADGES[name].text+' (a label on the card)'),el('span','',BADGES[name].words));
      item.append(key,text);list.append(item);
    });
    const triangle=el('li','map-key-row');triangle.setAttribute('data-symbol','attempt');
    const mark=el('span','map-key map-key-attempt','');mark.setAttribute('aria-hidden','true');
    const shape=svg('svg',{viewBox:'0 0 24 24',width:16,height:16,fill:'none',stroke:'currentColor','stroke-width':2,'stroke-linecap':'round','stroke-linejoin':'round','aria-hidden':'true',focusable:'false'});shape.append(svg('path',{d:'M7 4l12 8l-12 8z'}));mark.append(shape);
    const words=el('span','map-key-text');words.append(el('strong','','White triangle'),el('span','','An attempt: one execution of a task. It appears only on an attempt.'));
    triangle.append(mark,words);list.append(triangle);
  });
}

/* ---- filters ---- */
function syncSince(){
  const wrap=$('map-since-wrap'),input=$('map-since');
  wrap.hidden=M.filter==='current';
  const today=new Date(),oldest=new Date(Date.now()-MAX_SINCE_DAYS*86400000);
  input.setAttribute('max',dayText(today));input.setAttribute('min',dayText(oldest));
  if(M.filter!=='current'&&!M.since){M.since=dayText(new Date(Date.now()-7*86400000));}
  input.value=M.since;
}
function changed(){
  M.asked='';M.fitted=false;closePanel(false);closeMenu(false);
  if(M.timer){clearTimeout(M.timer);M.timer=null;}
  load(true);
}

/* ---- wiring ---- */
const canvas=$('map-canvas');
canvas.addEventListener('pointerdown',event=>{if(event.target===canvas||event.target===$('map-background'))backgroundDown(event);});
canvas.addEventListener('pointermove',canvasMove);
canvas.addEventListener('pointerup',canvasUp);
canvas.addEventListener('pointercancel',canvasUp);
canvas.addEventListener('wheel',wheel);
$('map-zoom-in').addEventListener('click',()=>zoomAt(1.25));
$('map-zoom-out').addEventListener('click',()=>zoomAt(0.8));
$('map-fit').addEventListener('click',()=>{viewTouched();fit();});
$('map-reset-layout').addEventListener('click',resetLayout);
$('map-list-toggle').addEventListener('click',()=>setList(!M.list));
$('map-disc-toggle').addEventListener('click',()=>setShowDisc(!M.showDisc));
$('map-disc-show').addEventListener('click',()=>setShowDisc(!M.showDisc));
$('map-panel-close').addEventListener('click',()=>closePanel(true));
$('map-bundle-close').addEventListener('click',()=>closeBundle(true));
$('map-sheet-confirm').addEventListener('click',confirmSheet);
$('map-sheet-cancel').addEventListener('click',()=>closeSheet(true));
$('map-sheet').addEventListener('keydown',sheetKey);
$('map-filter').addEventListener('change',()=>{M.filter=$('map-filter').value;if(M.filter==='current')M.since='';syncSince();changed();});
$('map-since').addEventListener('change',()=>{const value=$('map-since').value;if(/^\d{4}-\d{2}-\d{2}$/.test(value)){M.since=value;changed();}});
$('map-project').addEventListener('change',()=>{M.project=$('map-project').value;M.saved={};M.version=0;M.layoutKnown=false;changed();});
$('refresh').addEventListener('click',()=>{load(true);});
document.addEventListener('pointerdown',outsideTap,true);      /* (capture: a card's own handler stops the event before it bubbles) */
document.addEventListener('keydown',event=>{if(event.key==='Escape'){if(M.sheet){closeSheet(true);return;}closeAll();}});
document.addEventListener('visibilitychange',()=>{
  if(hiddenTab()){if(M.timer){clearTimeout(M.timer);M.timer=null;}}
  else{load();}
});
/* what the page has measured and placed, as plain copies (for the tests and the browser checks): each shown card's centre and size, the Controller card, the hidden agents and the stubs */
window.AgentMapLayout.state=()=>({pos:JSON.parse(JSON.stringify(M.pos)),size:Array.from(M.size.entries()).map(([id,geo])=>[id,{w:geo.w,h:geo.h,tag:geo.tag,lines:geo.lines.length}]),shown:Array.from(M.els.keys()),hidden:Array.from(M.hiddenIds),
  stubs:Array.from(M.stubs.entries()),controller:M.ctlAt?{x:M.ctlAt.x,y:M.ctlAt.y,w:M.ctlSize.w,h:M.ctlSize.h}:null,footprint:M.ctlAt?controllerFootprint(M.auto):null,separated:M.separated.slice(),view:{x:M.view.x,y:M.view.y,k:M.view.k},showDisc:M.showDisc});
renderLegends();
renderDiscNote();
syncSince();
{const door=window.ForgeShell;if(door&&typeof door.onHealth==='function')door.onHealth(()=>{renderController();});if(door&&typeof door.onHealthFailure==='function')door.onHealthFailure(()=>{renderController();});}      /* (the Controller card follows the safety bar's own answer) */
if(document.fonts&&document.fonts.ready&&typeof document.fonts.ready.then==='function')document.fonts.ready.then(()=>{WIDTHS.clear();if(M.nodes.length&&!M.drag){relayout();render();}});      /* (the cards are measured again once the page's font is in) */
const TASK_ID=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;      /* (the controller's own rule for a task id, as in status.js) */
function hashChanged(){      /* (R24-TASK-POLISH: only the #task= part of the address changed on an open map: select that task; anything that is not a task id, or is badly encoded, does nothing) */
  const id=askedTask();
  if(!TASK_ID.test(id)||!M.data)return;
  M.asked=id;
  openAsked();
  if(M.again&&!M.busy){M.again=false;load();}
}
if(typeof window.addEventListener==='function')window.addEventListener('hashchange',hashChanged);
let resizeTimer=0;
function resized(){      /* (R25: a resized window or a turned phone can leave the open task's card cut off: bring it back, once after the resizing stops) */
  clearTimeout(resizeTimer);
  resizeTimer=setTimeout(()=>{resizeTimer=0;if(M.selected&&!$('map-panel').hidden)reveal(M.selected);},200);
}
if(typeof window.addEventListener==='function'){window.addEventListener('resize',resized);window.addEventListener('orientationchange',resized);}
M.asked=askedTask();
loadProjects();
load(true);
})();
