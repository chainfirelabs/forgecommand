"""FC-31.1 (D-088): the fake page and fake controller the Work page tests run the real dashboard.js against (no tests of its own).

A small DOM with real scroll geometry (the thread is a box whose height follows the number of messages in it), a stateful fake controller (a project, its messages,
its instructions, a preference and the intents), and a few helpers.  The scenario is JavaScript run under node; it prints one JSON line the Python test reads.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from pathlib import Path

TEMPLATES = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates"
PROJECT = "pj-0123456789abcdef"
ACTIONS = ["work.submit", "work.confirm", "work.discard", "request.cancel", "request.switch_kind", "request.direction", "task.cancel", "request.clear", "request.restore", "request.clear_finished"]

PRELUDE = r"""
const fs=require('fs');
const PROJECT='pj-0123456789abcdef';
const ROW=80,BOX=400;                     // one message is 80 px tall in the fake page; the thread box shows 400 px
const budget={prepends:[],appends:[],fetches:[],live:[],assigned:[],uploads:[]};
class Node_{
  constructor(tag){this.tag=tag;this.kids=[];this.parent=null;this.attrs={};this.dataset={};this.listeners={};this.className='';this.hidden=false;this._text='';this.value='';this.disabled=false;this.tabIndex=0;this.id='';this.focused=0;this.scrolledIntoView=0;this.href='';this.checked=false;this.open=false;}
  get children(){return this.kids.filter(k=>k.tag!=='#text');}
  get childNodes(){return this.kids;}
  get textContent(){return this._text+this.kids.map(k=>k.textContent).join('');}
  set textContent(v){this.kids.forEach(k=>{k.parent=null;});this.kids=[];this._text=String(v);}
  get firstChild(){return this.kids[0]||null;}
  append(...nodes){nodes.forEach(n=>{if(typeof n==='string')n=text(n);seat(n,this);this.kids.push(n);});if(this.id==='thread-items'){budget.appends.push(nodes.length);budget.live.push(ids['thread'].getAttribute('aria-live'));}}
  prepend(...nodes){nodes=nodes.map(n=>typeof n==='string'?text(n):n);nodes.forEach(n=>seat(n,this));this.kids.unshift(...nodes);if(this.id==='thread-items')budget.prepends.push(nodes.length);}
  replaceChildren(...nodes){this.kids.forEach(k=>{k.parent=null;});this.kids=[];this._text='';nodes.forEach(n=>{if(typeof n==='string')n=text(n);seat(n,this);this.kids.push(n);});}
  remove(){if(this.parent){this.parent.kids=this.parent.kids.filter(k=>k!==this);this.parent=null;}}
  contains(n){for(let c=n;c;c=c.parent)if(c===this)return true;return false;}
  addEventListener(t,f){(this.listeners[t]=this.listeners[t]||[]).push(f);}
  setAttribute(k,v){this.attrs[k]=String(v);if(k==='id')this.id=String(v);}
  getAttribute(k){return this.attrs[k]===undefined?null:this.attrs[k];}
  removeAttribute(k){delete this.attrs[k];}
  querySelector(){return new Node_('p');}
  querySelectorAll(){return [];}
  focus(){this.focused+=1;doc.activeElement=this;}
  scrollIntoView(){this.scrolledIntoView+=1;}
  click(){if(this.disabled)return;fire(this,'click',{});}
}
function text(s){const n=new Node_('#text');n._text=String(s);return n;}
function seat(node,parent){node.parent=parent;node.seated=true;}
// An element the page was served with has no parent here: it is in the page until a script seats it somewhere else.  Anything else is in the page only under one of those, or under the body.
function inPage(top){return top===doc.body||(made[top.id]===top&&!top.seated);}
// A click goes from its target up through the ancestors to the document and the window.  The stops are fixed when it is sent, so a handler that removes the target does not change them.
// A keydown, input, change, submit and pointerdown go the same way, as they do in a browser.  Every other event reaches only the listeners of the node it is sent to.
const BUBBLES=['click','keydown','input','change','submit','pointerdown'];
function eventPath(node,type){
  if(!BUBBLES.includes(type))return [node];
  const path=[];for(let at=node;at;at=at.parent)path.push(at);
  const top=path[path.length-1];
  if(top!==doc&&!inPage(top))return path;
  if(top!==doc)path.push(doc);
  if(doc.defaultView)path.push(doc.defaultView);
  return path;
}
function fire(node,type,event){
  const e=Object.assign({target:node,preventDefault(){this.prevented=true;},key:'',shiftKey:false},event||{});
  const path=eventPath(node,type);let stopped=false;
  e.stopPropagation=()=>{stopped=true;};e.composedPath=()=>path.slice();
  for(const stop of path){e.currentTarget=stop;(stop.listeners[type]||[]).forEach(f=>f(e));if(stopped)break;}
  return e;
}
function walk(n,visit){visit(n);n.kids.forEach(k=>walk(k,visit));}
function all(n,pred){const out=[];walk(n,x=>{if(pred(x))out.push(x);});return out;}
function buttons(n){return all(n,x=>x.tag==='button'||x.tag==='a');}
function labelled(n,label){return buttons(n).find(b=>b.textContent===label);}
const made={};
const ids=new Proxy(made,{get(t,k){if(typeof k!=='string')return t[k];if(!t[k])t[k]=k==='thread'?makeThread():Object.assign(new Node_('div'),{id:k});return t[k];}});
// the thread is a scrolling box: its height follows the messages in it, and a scroll position is kept inside the box
function makeThread(){
  const box=new Node_('div');box.id='thread';let top=0;
  Object.defineProperty(box,'clientHeight',{get:()=>BOX});
  Object.defineProperty(box,'scrollHeight',{get:()=>{const items=ids['thread-items'];return 40+(items?items.kids.length:0)*ROW;}});
  Object.defineProperty(box,'scrollTop',{get:()=>top,set:v=>{top=Math.max(0,Math.min(Number(v),box.scrollHeight-BOX));}});
  return box;
}
const doc={body:new Node_('body'),visibilityState:'visible',listeners:{},title:'',activeElement:null,
  getElementById(id){return ids[id];},
  querySelector(sel){return sel==='.masthead h1'?ids['page-title']:new Node_('p');},
  createElement(tag){return new Node_(tag);},createTextNode(s){return text(s);},
  addEventListener(t,f){(this.listeners[t]=this.listeners[t]||[]).push(f);}};
const store={'forgecommand.token':'tok'};
function response(status,body){return {status,ok:status>=200&&status<300,headers:{get:()=>null},json:async()=>body};}
function win(pathname){return doc.defaultView={listeners:{},addEventListener(t,f){(this.listeners[t]=this.listeners[t]||[]).push(f);},sessionStorage:{getItem:k=>store[k]??null,setItem:(k,v)=>{store[k]=v;}},localStorage:{getItem:k=>store[k]??null,setItem:(k,v)=>{store[k]=v;}},crypto:{getRandomValues:a=>{for(let i=0;i<a.length;i++)a[i]=(i*7+budget.keys++)&255;return a;}},location:Object.assign({pathname},world.navigationFails?{}:{assign:u=>{budget.assigned.push(u);}})};}      // (FC-31.5: a page that moves to the new project calls location.assign; navigationFails leaves it out)
budget.keys=1;
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
const RealDate=Date;
function setClock(iso){global.Date=class extends RealDate{constructor(...a){if(a.length===0)super(iso);else super(...a);}static now(){return new RealDate(iso).getTime();}};}

// ---- the fake controller
const ACTIONS=__ACTIONS__;
function mkMessage(seq,over){return Object.assign({message_id:'m-'+String(seq).padStart(16,'0'),seq,kind:'operator',author:'person:member-alice',model_text:false,body:'Message '+seq,refs:{},created_at:'2026-10-26T09:'+String(seq%60).padStart(2,'0')+':00+00:00'},over||{});}
const world={
  session:{principal_id:'p-alice',scopes:['read','work:submit'],actions:ACTIONS,account:{name:'Ada',role:'operator',state:'active'}},
  project:{work_project_id:PROJECT,name:'Documentation cleanup',state:'ACTIVE',role:'owner',pending_decisions:0,latest_seq:0,updated_at:'2026-10-26T09:30:00+00:00',created_at:'2026-10-26T09:00:00+00:00',
    members:[{member_id:'member-alice',role:'owner'}],repositories:['example/repository'],requests:[],active_request_id:null,queued_instructions:0},
  messages:[],instructions:[],prefs:{'work.submit_default':'queue'},prefsStatus:200,requests:[],
  activity:null,activityStatus:200,activityThrow:false,caps:null,capsStatus:200,capsThrow:false,
  intents:[],intentStatus:200,intentBody:null,intentThrow:false,preconditionStatus:200,digest:'d'.repeat(64),projectStatus:200,reads:[],hold:null,
};
function setMessages(n,over){world.messages=[];for(let i=1;i<=n;i++)world.messages.push(mkMessage(i,typeof over==='function'?over(i):over));world.project.latest_seq=n;}
function page(url){
  const q=new URL(url,'http://x').searchParams;let limit=Math.min(200,Number(q.get('limit')||50));
  const list=world.messages;let out;
  if(q.has('after')){const a=Number(q.get('after'));const rest=list.filter(m=>m.seq>a);out={items:rest.slice(0,limit),more:rest.length>limit};}
  else if(q.has('before')){const b=Number(q.get('before'));const rest=list.filter(m=>m.seq<b);out={items:rest.slice(Math.max(0,rest.length-limit)),more:rest.length>limit};}
  else{out={items:list.slice(Math.max(0,list.length-limit)),more:list.length>limit};}
  budget.fetches.push({url,limit,returned:out.items.length});
  return {schema_version:'1.0',work_project_id:PROJECT,first_seq:out.items.length?out.items[0].seq:0,last_seq:out.items.length?out.items[out.items.length-1].seq:0,latest_seq:list.length?list[list.length-1].seq:0,has_more:out.more,messages:out.items};
}
async function fetchImpl(url,options){
  if(options&&options.method==='POST'){
    if(url==='/api/v1/documents'){      // an upload (FC-31.5): the controller's words per file name, or a clean text file
      const name=decodeURIComponent(options.headers['X-ForgeCommand-Document-Name']);budget.uploads.push({name:name,size:options.body.size,type:options.headers['Content-Type']});
      if(world.uploadDelay)await sleep(world.uploadDelay);
      const answer=(world.uploadAnswers||{})[name]||[200,{document_id:'doc-'+String(budget.uploads.length).padStart(16,'0'),name:name,media_type:'text/plain',size:options.body.size,scan:{status:'clean',summary:'No secrets were found by the controller\'s checks.',findings:[]}}];
      return response(answer[0],answer[1]);
    }
    if(url!=='/api/v1/intents')return response(404,{});
    const envelope=JSON.parse(options.body);world.intents.push(envelope);
    if(world.intentThrow){world.intentThrow=false;throw new TypeError('network down');}
    if(world.hold)await world.hold;
    if(world.intentStatus!==200)return response(world.intentStatus,world.intentBody||{message:'refused'});
    return response(200,Object.assign({outcome:'SUCCEEDED',result:(world.intentBody&&world.intentBody.result)||defaultResult(envelope)},world.intentExtra||{}));      // intentExtra: for example idempotent_replay:true
  }
  world.reads.push(url);
  if(url.startsWith('/api/v1/session'))return response(world.sessionStatus||200,world.sessionStatus&&world.sessionStatus!==200?{message:'no'}:world.session);
  if(url.startsWith('/api/v1/requests?cleared=1')&&world.clearedReads){world.clearedReads.push(url);if(world.clearedThrow)throw new TypeError('network down');return world.clearedStatus&&world.clearedStatus!==200?response(world.clearedStatus,{message:'no'}):response(200,{requests:world.clearedRequests||[]});}
  if(url.startsWith('/api/v1/requests?cleared=1')&&world.clearedRequests)return response(200,{requests:world.clearedRequests});
  if(url.startsWith('/api/v1/requests'))return world.requestsStatus&&world.requestsStatus!==200?response(world.requestsStatus,{message:'no'}):response(200,{requests:world.requests});
  if(url.startsWith('/api/v1/attention'))return world.attentionStatus&&world.attentionStatus!==200?response(world.attentionStatus,{message:'no'}):response(200,{items:world.attention||[]});
  if(url.startsWith('/api/v1/repositories'))return response(200,{data:(world.repositories||[]).map(r=>({repository_id:r}))});
  if(url.startsWith('/api/v1/folders/check')){      // FC-37.13c3: world.folderCheck(path) answers [status, body]; the reads are kept in world.folderChecks
    const path=new URL(url,'http://x').searchParams.get('path');(world.folderChecks=world.folderChecks||[]).push(path);
    const answer=world.folderCheck?await world.folderCheck(path):[200,{check:{path,git:false,first:true,count:3,bytes:2048,digest:'a'.repeat(64),largest:[{name:'big.txt',size:1500}],left_out:[{name:'.env',reason:'its name often holds a secret'}],left_out_more:2,secret_named:[],secret_named_more:0,links_named:[],links_named_more:0,words:'Three files would be copied.'}}];
    return response(answer[0],answer[1]);
  }
  if(url.startsWith('/api/v1/capabilities/deployment')){if(world.capsThrow)throw new TypeError('network down');return response(world.capsStatus,world.capsStatus===200?(world.caps||defaultCaps()):{message:'no'});}
  if(url.startsWith('/api/v1/preferences'))return response(world.prefsStatus,world.prefsStatus===200?{preferences:world.prefs,versions:{},defaults:{'work.submit_default':'queue'}}:{message:'no'});
  if(url.startsWith('/api/v1/admin/preview')){world.previews=(world.previews||[]);world.previews.push(decodeURIComponent(url));return response(200,{preview:{title:'Let this project use cloud connections',changes:['example/repository: local only to may use cloud connections'],blocked:null,confirm_label:'Grant cloud access'},precondition_digest:world.digest});}
  if(url.startsWith('/api/v1/intents/precondition')){if(world.preHold)await world.preHold;}
  if(url.startsWith('/api/v1/intents/precondition'))return response(world.preconditionStatus,world.preconditionStatus===200?{precondition_digest:world.digest,facts:world.facts||{}}:{message:'The controller could not read it.'});
  if(url.startsWith('/api/v1/work-projects/'+PROJECT)){
    const rest=url.slice(('/api/v1/work-projects/'+PROJECT).length);
    if(world.projectStatus!==200)return response(world.projectStatus,{message:'not found'});
    if(rest==='')return response(200,{schema_version:'1.0',work_project:world.project});
    if(rest.startsWith('/activity')){
      if(world.activityThrow)throw new TypeError('network down');
      return response(world.activityStatus,world.activityStatus===200?(world.activity||{schema_version:'1.0',work_project_id:PROJECT,agents:[],summary:{agents:0,working:0,waiting:0,blocked:0,hidden_tasks:0},truncated:false}):{message:'no'});
    }
    if(rest==='/instructions')return response(200,{schema_version:'1.0',work_project_id:PROJECT,instructions:world.instructions});
    if(rest.startsWith('/messages/search')){
      const q=(new URL(url,'http://x').searchParams.get('q')||'').toLowerCase();
      const found=world.messages.filter(m=>m.body.toLowerCase().includes(q)).reverse().slice(0,50);
      return response(200,{schema_version:'1.0',work_project_id:PROJECT,query:q,latest_seq:world.project.latest_seq,complete:world.searchComplete!==false,messages:found});
    }
    if(rest.startsWith('/messages'))return response(200,page(url));
  }
  return response(404,{});
}
function noAttachCaps(){const c=defaultCaps();c.attachments.work_messages={available:false,reason:'These credentials cannot ask for work, so they cannot attach files. Sign in as a person who can ask for work, or ask an administrator for access that can.'};return c;}
function defaultCaps(){
  return {schema_version:'1.0',
    attachments:{available:true,work_messages:{available:true,max_file_bytes:10485760,max_total_bytes:26214400,max_files:20},attachment_types:{documents:['text/plain','application/pdf'],images:['image/png']},start_view:{available:true}},
    parsers:{available:true,pdf_text:{available:true},plain_text:{available:true}},
    image_analysis:{available:false,local:{available:false},cloud:'off',reason:'No local model here can read images, and cloud connections are off. Continue without the image, or ask an administrator.'},
    cloud:{available:true,state:'off'},adapters:{available:true,kinds:[]},
    skills:{available:true,truncated:false,items:[{id:'example-skill',name:'Example skill',scope:'deployment',description:'Available to the whole deployment'},{id:'other-skill',name:'Other skill',scope:'project:example/repository',description:'Limited to the project example/repository'}]},
    tool_connections:{available:true,configured:0,enabled:0}};
}
function agentView(key,state,over){
  return Object.assign({agent_key:key,label:key,state:state,tasks:[{task_id:'T-'+key,title:'Step of '+key,state:state,attempt_id:'att-'+key,started_at:'2026-10-27T10:00:00+00:00',latest:{type:'message',at:'2026-10-27T10:00:05+00:00',summary:'Doing '+key}}]},over||{});
}
function setActivity(agents,hidden,extra){
  const count=s=>agents.filter(a=>a.state===s).length;
  world.activity=Object.assign({schema_version:'1.0',work_project_id:PROJECT,agents:agents,summary:{agents:agents.length,working:count('working'),waiting:count('waiting'),blocked:count('blocked'),hidden_tasks:hidden||0},truncated:false},extra||{});
}
function defaultResult(envelope){
  if(envelope.intent_type==='work.submit')return Object.assign({request_id:'rq-0123456789abcdef',state:'SORTING'},world.submitProject===null?{}:{work_project_id:world.submitProject||PROJECT});      // submitProject: null leaves the id out of the answer
  if(envelope.intent_type==='project.instruction.queue'){const id='in-'+String(world.instructions.length+1).padStart(16,'0');
    world.instructions.push({instruction_id:id,position:world.instructions.length+1,text:envelope.params.text,author_id:world.session.principal_id,state:'QUEUED',reason_code:null,request_id:null,created_at:'t',state_at:'t'});
    world.project.queued_instructions+=1;return {instruction_id:id,work_project_id:PROJECT,position:world.instructions.length,state:'QUEUED'};}
  if(envelope.intent_type==='request.direction')return {request_id:envelope.target,direction_id:'dir-0000000000000001',sequence:1};
  if(envelope.intent_type==='project.instruction.withdraw'){const item=world.instructions.find(i=>i.instruction_id===envelope.target);if(item)item.state='WITHDRAWN';return {instruction_id:envelope.target,state:'WITHDRAWN',reason_code:'withdrawn'};}
  if(envelope.intent_type==='preference.set'){world.prefs['work.submit_default']=envelope.params.value;return {key:'work.submit_default',value:envelope.params.value,version:1,changed:true};}
  return {};
}
function start(file,pathname,extra){
  const source=fs.readFileSync(file,'utf8');
  new Function('document','window','fetch','setTimeout','clearTimeout',source)(doc,Object.assign(win(pathname),extra||{}),fetchImpl,world.timers?((cb,ms)=>{const t={cb,ms,cleared:false};world.timers.push(t);return t;}):setTimeout,world.timers?(t=>{if(t)t.cleared=true;}):clearTimeout);      // world.timers: an array, to hold the page's timers so a test can fire one (FC-31.5a)
}
const thread=()=>ids['thread-items'];
const authors=()=>thread().children.map(n=>n.children[0].children[0].textContent);
const bodies=()=>thread().children.map(n=>n.children[1].textContent);
function key(node,name,extra){return fire(node,'keydown',Object.assign({key:name},extra||{}));}
function type(value){const box=doc.getElementById('msg-text');box.value=value;fire(box,'input',{});}
const posts=()=>world.intents.map(e=>({intent:e.intent_type,target:e.target,params:e.params,digest:e.precondition_digest||null,key:e.idempotency_key}));
"""


def run_scenario(case: unittest.TestCase, scenario: str, *, actions: list[str] | None = None) -> dict:
    node = shutil.which("node")
    if node is None:
        case.skipTest("node is not installed")
    body = (PRELUDE.replace("__ACTIONS__", json.dumps(ACTIONS if actions is None else actions)) + "\n" + scenario).replace("__PROJECT__", PROJECT)
    done = subprocess.run([node, "-e", body, str(TEMPLATES / "dashboard.js")], capture_output=True, text=True, timeout=120)
    case.assertEqual(0, done.returncode, done.stderr[-3000:] + done.stdout[-1500:])
    return json.loads(done.stdout.strip().splitlines()[-1])
