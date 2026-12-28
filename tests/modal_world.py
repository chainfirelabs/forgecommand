"""FC-37.6a (D-111): a small DOM built from the page as it is served, for the tests of the modal confirmation sheets (no tests of its own).

The other page tests use a few hand-made nodes that are not in a tree, so nothing can be inert in them.  This one parses the real served page (``tests/composed_pages.page_text``) into
a tree, so a sheet is where it really is in the markup, and it does what a browser does where the sheets depend on it: ``inert`` (a node inside an inert subtree cannot take focus and
ignores a click), ``hidden``, ``parentElement``, ``closest``, simple selectors, events that bubble from the target to the document, and ``focus`` that moves ``document.activeElement`` only
to something that can take it.  It is run under node; a scenario prints one JSON line the Python test reads.  ``fire`` sends a key or a click to a node; ``press`` does what a browser
does with Tab (the default action: the next control that can take focus, in document order, when no listener stopped it).
"""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from pathlib import Path

from tests.composed_pages import page_text

TEMPLATES = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates"

DOM = r"""
const fs=require('fs');
const VOID=new Set(['area','base','br','col','embed','hr','img','input','link','meta','source','track','wbr']);
const ENT={'&amp;':'&','&lt;':'<','&gt;':'>','&quot;':'"','&#39;':"'",'&nbsp;':' ','&middot;':'·','&mdash;':'—','&hellip;':'…'};
const unent=s=>s.replace(/&[a-z#0-9]+;/gi,m=>ENT[m]!==undefined?ENT[m]:m);
let focusLog=[];
class Ev{constructor(type,init){Object.assign(this,{bubbles:true,cancelable:true,key:'',shiftKey:false,defaultPrevented:false,target:null},init||{});this.type=type;this._stop=false;this._stopNow=false;}
  preventDefault(){this.defaultPrevented=true;}stopPropagation(){this._stop=true;}stopImmediatePropagation(){this._stop=true;this._stopNow=true;}get prevented(){return this.defaultPrevented;}composedPath(){return this._path?this._path.slice():[];}}
const OBSERVERS=[];
class MutationObserverFake{constructor(cb){this.callback=cb;this.live=false;}observe(target,init){this.target=target;this.filter=init&&init.attributeFilter||null;this.live=true;OBSERVERS.push(this);}disconnect(){this.live=false;const i=OBSERVERS.indexOf(this);if(i>=0)OBSERVERS.splice(i,1);}}
class El{
  constructor(tag){this.tagName=tag.toUpperCase();this.tag=tag.toLowerCase();this.attrs={};this.kids=[];this.parentNode=null;this.listeners={};this.value='';this.checked=false;this._text='';this.dataset=new Proxy({},{get:(t,k)=>this.attrs['data-'+String(k).replace(/[A-Z]/g,m=>'-'+m.toLowerCase())],set:(t,k,v)=>{this.attrs['data-'+String(k).replace(/[A-Z]/g,m=>'-'+m.toLowerCase())]=String(v);return true;}});}
  get parentElement(){return this.parentNode&&this.parentNode.tag!=='#document'?this.parentNode:null;}
  get children(){return this.kids.filter(k=>k.tag!=='#text');}
  get childNodes(){return this.kids;}
  get id(){return this.attrs.id||'';}set id(v){this.attrs.id=String(v);}
  get className(){return this.attrs.class||'';}set className(v){this.attrs.class=String(v);}
  get hidden(){return 'hidden' in this.attrs;}set hidden(v){this._attr('hidden',v?'':null);}
  get disabled(){return 'disabled' in this.attrs;}set disabled(v){this._attr('disabled',v?'':null);}
  get type(){return this.attrs.type||(this.tag==='button'?'submit':this.tag==='input'?'text':'');}set type(v){this.attrs.type=String(v);}
  get tabIndex(){return 'tabindex' in this.attrs?Number(this.attrs.tabindex):(['button','input','select','textarea'].includes(this.tag)||(this.tag==='a'&&'href' in this.attrs)?0:-1);}set tabIndex(v){this.attrs.tabindex=String(v);}
  get inert(){return 'inert' in this.attrs;}set inert(v){if(v)this.attrs.inert='';else delete this.attrs.inert;}
  get isConnected(){for(let n=this;n;n=n.parentNode)if(n.tag==='#document')return true;return false;}
  get textContent(){return this._text+this.kids.map(k=>k.textContent).join('');}
  set textContent(v){this._lose();this.kids.forEach(k=>{k.parentNode=null;});this.kids=[];this._text=String(v);}
  get htmlFor(){return this.attrs.for;}set htmlFor(v){this.attrs.for=String(v);}
  get maxLength(){return Number(this.attrs.maxlength||0);}set maxLength(v){this.attrs.maxlength=String(v);}
  get rows(){return Number(this.attrs.rows||0);}set rows(v){this.attrs.rows=String(v);}
  get firstChild(){return this.kids[0]||null;}
  getAttribute(k){return k in this.attrs?this.attrs[k]:null;}
  // every change of an attribute goes through here: observers are told (as a browser tells them, after the current script), and a focused control that stops being rendered loses focus at the next
  // rendering step (the browser's "focus fixup"), which is what pressing Confirm does to its own button
  _attr(k,v){
    const before=this.attrs[k];
    if(v===null)delete this.attrs[k];else this.attrs[k]=String(v);
    if(before===this.attrs[k])return;
    OBSERVERS.forEach(o=>{if(o.target.contains(this)&&(!o.filter||o.filter.includes(k))&&!o.pending){o.pending=true;Promise.resolve().then(()=>{o.pending=false;if(o.live)o.callback([{type:'attributes',target:this,attributeName:k}]);});}});
    if((k==='disabled'||k==='hidden')&&v!==null&&doc.activeElement&&this.contains(doc.activeElement)){const was=doc.activeElement;setTimeout(()=>{if(doc.activeElement===was&&was._blocked&&(was._blocked()||was.disabled))doc.activeElement=doc.body;},0);}
  }
  setAttribute(k,v){this._attr(k,v);}
  removeAttribute(k){this._attr(k,null);}
  hasAttribute(k){return k in this.attrs;}
  _adopt(n){if(typeof n==='string'){const t=new El('#text');t._text=n;n=t;}if(n.parentNode)n.remove();n.parentNode=this;return n;}
  append(...nodes){nodes.forEach(n=>this.kids.push(this._adopt(n)));}
  appendChild(n){this.append(n);return n;}
  prepend(...nodes){this.kids.unshift(...nodes.map(n=>this._adopt(n)));}
  insertBefore(n,ref){const i=ref?this.kids.indexOf(ref):-1;this._adopt(n);if(i<0)this.kids.push(n);else this.kids.splice(i,0,n);return n;}
  before(n){const p=this.parentNode;p._adopt(n);p.kids.splice(p.kids.indexOf(this),0,n);}      // (FC-31.6f3: the cards place a needs-you anchor with before/after)
  after(n){const p=this.parentNode;p._adopt(n);p.kids.splice(p.kids.indexOf(this)+1,0,n);}
  replaceChildren(...nodes){this._lose();this.kids.forEach(k=>{k.parentNode=null;});this.kids=[];this._text='';this.append(...nodes);}
  // FC-37.6b: as in a browser, removing or moving a node that is or holds the focused element blurs it (focus falls to the body)
  _lose(){if(doc.activeElement&&doc.activeElement!==doc.body&&this.contains(doc.activeElement))doc.activeElement=doc.body;}
  remove(){if(this.parentNode){this._lose();this.parentNode.kids=this.parentNode.kids.filter(k=>k!==this);this.parentNode=null;}}
  contains(n){for(let c=n;c;c=c.parentNode)if(c===this)return true;return false;}
  closest(sel){for(let n=this;n&&n.tag!=='#document';n=n.parentNode)if(matches(n,sel))return n;return null;}
  matches(sel){return matches(this,sel);}
  querySelectorAll(sel){return select(this,sel);}
  querySelector(sel){return select(this,sel)[0]||null;}
  addEventListener(t,f){(this.listeners[t]=this.listeners[t]||[]).push(f);}
  removeEventListener(t,f){this.listeners[t]=(this.listeners[t]||[]).filter(x=>x!==f);}
  dispatchEvent(e){return dispatch(this,e);}
  _blocked(){
    // not rendered: hidden, inert, in a closed <details> (only its <summary> shows), or not in the page
    let child=null;
    for(let n=this;n&&n.tag!=='#document';child=n,n=n.parentNode){
      if(n.hidden||n.inert)return true;
      if(n.tag==='details'&&!('open' in n.attrs)&&child&&child.tag!=='summary')return true;
    }
    return !this.isConnected;
  }
  focus(){if(this._blocked())return;doc.activeElement=this;focusLog.push(this.id||this.tag);}
  blur(){if(doc.activeElement===this)doc.activeElement=doc.body;}
  click(){if(this.disabled||this._blocked())return;dispatch(this,new Ev('click'));}
  scrollIntoView(){this.scrolled=(this.scrolled||0)+1;}
  select(){}setSelectionRange(){}scrollTo(){}
  getBoundingClientRect(){return {x:0,y:0,width:100,height:20,top:0,left:0,right:100,bottom:20};}
  get offsetParent(){return this._blocked()?null:doc.body;}
  getClientRects(){return this._blocked()?[]:[this.getBoundingClientRect()];}
  get scrollTop(){return this._st||0;}set scrollTop(v){this._st=v;}
  get clientHeight(){return 400;}get scrollHeight(){return 400;}get clientWidth(){return 400;}
}
function dispatch(node,e){
  e.target=e.target||node;e.defaultPrevented=!!e.defaultPrevented;
  const path=[];for(let n=node;n;n=n.parentNode)path.push(n);path.push(win);e._path=path;
  for(const n of path){
    e.currentTarget=n;
    for(const f of [...(n.listeners&&n.listeners[e.type]||[])]){f.call(n,e);if(e._stopNow)break;}
    if(e._stop||!e.bubbles)break;
  }
  return !e.defaultPrevented;
}
function tokens(sel){return sel.split(',').map(s=>s.trim()).filter(Boolean);}
function simple(n,s){
  if(n.tag==='#text')return false;
  const re=/^([a-z0-9]+|\*)?((?:[#.][\w-]+|\[[^\]]+\])*)$/i;const m=re.exec(s);if(!m)return false;
  if(m[1]&&m[1]!=='*'&&m[1].toLowerCase()!==n.tag)return false;
  for(const p of (m[2].match(/[#.][\w-]+|\[[^\]]+\]/g)||[])){
    if(p[0]==='#'){if(n.id!==p.slice(1))return false;}
    else if(p[0]==='.'){if(!(' '+n.className+' ').includes(' '+p.slice(1)+' '))return false;}
    else{const a=/^\[([\w-]+)(?:=["']?([^\]"']*)["']?)?\]$/.exec(p);if(!a)return false;if(!(a[1] in n.attrs))return false;if(a[2]!==undefined&&n.attrs[a[1]]!==a[2])return false;}
  }
  return true;
}
function matches(n,sel){
  return tokens(sel).some(t=>{
    const parts=t.split(/\s*(>)\s*|\s+/).filter(x=>x!==undefined&&x!=='');
    function at(node,i){
      if(!simple(node,parts[i]))return false;
      if(i===0)return true;
      let rel=' ';let j=i-1;if(parts[j]==='>'){rel='>';j-=1;}
      if(rel==='>')return !!node.parentNode&&at(node.parentNode,j);
      for(let p=node.parentNode;p;p=p.parentNode)if(p.tag!=='#document'&&at(p,j))return true;return false;
    }
    return at(n,parts.length-1);
  });
}
function select(root,sel){const out=[];(function walk(n){n.kids.forEach(k=>{if(k.tag==='#text')return;if(matches(k,sel))out.push(k);walk(k);});})(root);return out;}
function parse(html){
  const root=new El('#document');root.tag='#document';const stack=[root];
  const re=/<!--[\s\S]*?-->|<!doctype[^>]*>|<\/([a-z0-9]+)\s*>|<([a-z0-9]+)((?:\s+[^\s=>\/]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))?)*)\s*(\/?)>|([^<]+)/gi;
  let m;while((m=re.exec(html))){
    if(m[0].startsWith('<!'))continue;
    if(m[5]!==undefined){const top=stack[stack.length-1];if(m[5].trim()){const t=new El('#text');t._text=unent(m[5]);t.parentNode=top;top.kids.push(t);}continue;}
    if(m[1]){const name=m[1].toLowerCase();for(let i=stack.length-1;i>0;i--){if(stack[i].tag===name){stack.length=i;break;}}continue;}
    const name=m[2].toLowerCase();const el=new El(name);
    String(m[3]||'').replace(/([^\s=>\/]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/g,(all_,k,a,b,c)=>{el.attrs[k.toLowerCase()]=a!==undefined?unent(a):b!==undefined?unent(b):c!==undefined?unent(c):'';});
    const top=stack[stack.length-1];el.parentNode=top;top.kids.push(el);
    if(name==='script'||name==='style'){const end=html.indexOf('</'+name,re.lastIndex);if(end>=0)re.lastIndex=end;continue;}
    if(!VOID.has(name)&&!m[4])stack.push(el);
  }
  return root;
}
const html=fs.readFileSync(process.env.PAGE_FILE,'utf8');
const tree=parse(html);
const doc={tag:'#document',kids:tree.kids,listeners:{},parentNode:null,visibilityState:'visible',activeElement:null,title:'',cookie:'',
  get body(){return select(tree,'body')[0];},get documentElement(){return select(tree,'html')[0];},
  getElementById(id){return select(tree,'#'+id)[0]||null;},querySelector(s){return /^:target/.test(s)?null:select(tree,s)[0]||null;},querySelectorAll(s){return select(tree,s);},
  createElement(t){return new El(t);},createElementNS(ns,t){return new El(t);},createTextNode(s){const t=new El('#text');t._text=String(s);return t;},
  addEventListener(t,f){(this.listeners[t]=this.listeners[t]||[]).push(f);},removeEventListener(t,f){this.listeners[t]=(this.listeners[t]||[]).filter(x=>x!==f);},
  dispatchEvent(e){return dispatch(this,e);},hasFocus(){return true;}};
tree.kids.forEach(k=>{k.parentNode=doc;});doc.activeElement=doc.body;
// the document is the root of every path an event takes; give it the El surface the dispatcher uses
Object.defineProperty(doc,'children',{get(){return tree.kids.filter(k=>k.tag!=='#text');}});
const store={'forgecommand.token':'tok'};
const FETCHES=[];let ROUTES=()=>null;
const response=(status,body)=>({status,ok:status>=200&&status<300,headers:{get:()=>null},json:async()=>body,text:async()=>JSON.stringify(body)});
const fetchImpl=async(url,options)=>{
  const method=(options&&options.method)||'GET';FETCHES.push({url,method,body:options&&options.body});
  const out=await ROUTES(url,method,options&&options.body?JSON.parse(options.body):null);
  if(out instanceof Response)return out;      // (R22-DOWNLOADS: a scenario may answer with a real Response, for example for a body of bytes)
  return out?response(out[0],out[1]):response(404,{schema_version:'1.0',error:'not_found',message:'no such route in this test'});      // (the controller's refusals carry an error)
};
const win={listeners:{},tag:'#window',
  sessionStorage:{getItem:k=>store[k]??null,setItem:(k,v)=>{store[k]=v;},removeItem:k=>{delete store[k];}},localStorage:{getItem:()=>null,setItem(){},removeItem(){}},
  crypto:{getRandomValues:a=>{for(let i=0;i<a.length;i++)a[i]=(i*7+3)&255;return a;}},
  location:{pathname:process.env.PAGE_PATH,search:'',hash:'',assign(){},replace(){}},history:{replaceState(){}},
  addEventListener(t,f){(this.listeners[t]=this.listeners[t]||[]).push(f);},removeEventListener(){},
  matchMedia:()=>({matches:false,addEventListener(){},addListener(){}}),getComputedStyle:()=>({getPropertyValue:()=>''}),
  innerWidth:1280,innerHeight:800,requestAnimationFrame:f=>setTimeout(f,0),cancelAnimationFrame(){},
  KeyboardEvent:Ev,Event:Ev,MouseEvent:Ev,CustomEvent:Ev,MutationObserver:MutationObserverFake,navigator:{clipboard:null,userAgent:'node'},
  dispatchEvent(e){return dispatch(win,e);},fetch:fetchImpl,AbortController,
  scrollTo(){},scrollBy(){},open(){},close(){}};
win.window=win;win.document=doc;
global.KeyboardEvent=Ev;global.Event=Ev;
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
function boot(names){
  for(const name of names){
    let source=fs.readFileSync(process.env.TEMPLATES+'/'+name,'utf8');
    // a test that must fail when the helper is broken breaks shell.js on purpose: SHELL_PATCH is a list of [old,new] pairs, each of which must match once
    const patch=name==='shell.js'?process.env.SHELL_PATCH:name==='sidebar.js'?process.env.SIDEBAR_PATCH:name==='dashboard.js'?process.env.DASHBOARD_PATCH:null;
    if(patch)for(const [from,to] of JSON.parse(patch)){if(source.split(from).length!==2)throw new Error('the patch does not match once: '+from);source=source.replace(from,to);}
    new Function('document','window','fetch','navigator','KeyboardEvent','Event','CustomEvent','getComputedStyle','requestAnimationFrame','matchMedia','localStorage','sessionStorage','MutationObserver',source)(doc,win,fetchImpl,win.navigator,Ev,Ev,Ev,win.getComputedStyle,win.requestAnimationFrame,win.matchMedia,win.localStorage,win.sessionStorage,MutationObserverFake);
  }
}
const $=id=>doc.getElementById(id);
const fire=(node,type,init)=>{const e=new Ev(type,init);dispatch(node,e);return e;};
const focusables=()=>select(doc.body,'button,input,select,textarea,a[href],[tabindex]').filter(n=>!n.disabled&&n.type!=='hidden'&&n.tabIndex>=0&&!n._blocked());
// the browser's own answer to Tab: if no listener used the key, the focus goes to the next (or, with Shift, the previous) control that can take it
function press(key,shift){
  const target=doc.activeElement||doc.body;
  const e=fire(target,'keydown',{key,shiftKey:!!shift});
  if(key==='Tab'&&!e.defaultPrevented){
    const list=focusables();const at=list.indexOf(target);
    // from an element that is not itself a tab stop (the sheet or its heading), the next stop in document order after it
    const order=select(doc.body,'*').filter(n=>true);const pos=order.indexOf(target);
    let next;
    if(at>=0)next=list[(at+(shift?-1:1)+list.length)%list.length];
    else next=shift?[...list].reverse().find(n=>order.indexOf(n)<pos)||list[list.length-1]:list.find(n=>order.indexOf(n)>pos)||list[0];
    if(next)next.focus();
  }
  return e;
}
const inertIds=()=>select(doc.body,'[inert]').map(n=>n.id||n.tag+'.'+n.className.split(' ')[0]);
const insideSheet=box=>!!(box&&doc.activeElement&&box.contains(doc.activeElement));
const SESSION=actions=>({principal_id:'p-alice',scopes:['read','control:switch'],actions:actions,account:{name:'Ada',role:'operator',state:'active'}});
const HEALTH={data:{level:'ok',headline:'All well',switches:{paused:false,workers_drain:false,emergency_stop:false},rows:[{area:'controller',facts:{rollout_mode:'shadow'}}]}};
"""


def run_scenario(case: unittest.TestCase, page: str, page_path: str, scenario: str, *, timeout: int = 90, shell_patch: list[list[str]] | None = None, sidebar_patch: list[list[str]] | None = None, dashboard_patch: list[list[str]] | None = None) -> dict:
    """Run ``scenario`` (JavaScript) against the served page ``page`` (a template file name such as ``dashboard.html``) at ``page_path``; it prints one JSON line."""
    node = shutil.which("node")
    if node is None:
        case.skipTest("node is not installed")
    import os
    import tempfile
    with tempfile.TemporaryDirectory() as scratch:
        file = Path(scratch) / "page.html"
        file.write_text(page_text(page), encoding="utf-8")
        env = dict(os.environ, PAGE_FILE=str(file), PAGE_PATH=page_path, TEMPLATES=str(TEMPLATES), TZ="UTC")      # FC-31.6g1: the pages show the viewer's zone, so the zone is the test's own
        if shell_patch:
            env["SHELL_PATCH"] = json.dumps(shell_patch)
        if sidebar_patch:
            env["SIDEBAR_PATCH"] = json.dumps(sidebar_patch)
        if dashboard_patch:
            env["DASHBOARD_PATCH"] = json.dumps(dashboard_patch)
        done = subprocess.run([node, "-e", DOM + "\n(async()=>{const out={};try{\n" + scenario + "\n}catch(error){out.crash=String(error&&error.stack||error);}\nconsole.log(JSON.stringify(out));process.exit(0);})();"],
                              capture_output=True, text=True, timeout=timeout, env=env)
    case.assertEqual(0, done.returncode, done.stderr[-3000:] + done.stdout[-1500:])
    result = json.loads(done.stdout.strip().splitlines()[-1])
    case.assertNotIn("crash", result, result.get("crash"))
    return result
