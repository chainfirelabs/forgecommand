'use strict';
/* F-098: the information toggle every page shares.  A page marks a short explanation with an information button (class info-toggle, aria-controls pointing at
   a hidden element of class info-text); one delegated click handler opens and closes it, so toggles that a page script draws later work the same way.  The state
   is never kept: every page load starts with every explanation closed.  ForgeInfo is the one place the button is drawn for scripts (the pages' HTML carries the same
   button as markup).  Nothing here touches the controller or the token, and whether an explanation is open is never stored.
   FC-31.0 (D-087): the interface has one dark theme.  The light/dark switch this script used to hold is gone, and the choice an older release kept in the browser is
   neither read nor written (it is simply ignored).  The file keeps its name: every page loads it first, and it still draws the information buttons and the collapsible cards. */
(function(){
let counter=0;
const opened=new Set();   /* labels of script-drawn explanations opened on this page: a page that redraws a section keeps them open; never stored, so a new load starts closed */
const NS='http://www.w3.org/2000/svg';
function svgNode(tag,attributes){const node=document.createElementNS(NS,tag);Object.keys(attributes).forEach(name=>node.setAttribute(name,attributes[name]));return node;}
function icon(){
  if(!document.createElementNS){const plain=document.createElement('span');plain.className='info-icon';plain.textContent='i';return plain;}
  const stroke={fill:'none',stroke:'currentColor','stroke-width':'1.75'};
  const drawing=svgNode('svg',{class:'info-icon',viewBox:'0 0 24 24',width:'18',height:'18','aria-hidden':'true',focusable:'false'});
  drawing.append(svgNode('circle',Object.assign({cx:'12',cy:'12',r:'10.25'},stroke)),svgNode('circle',{cx:'12',cy:'7.4',r:'1.45',fill:'currentColor'}),
    svgNode('path',Object.assign({d:'M9.8 10.8h2.8v6.3M9.8 17.2h5.2','stroke-linecap':'round','stroke-linejoin':'round'},stroke)));
  return drawing;
}
/* toggle(label, text): the button and the hidden explanation.  label is what the explanation is about ("the risk setting"); text is one paragraph or a list of them. */
function toggle(label,text){
  counter+=1;const id='info-'+counter;
  const button=document.createElement('button');
  button.setAttribute('type','button');button.className='info-toggle';button.setAttribute('aria-expanded','false');button.setAttribute('aria-controls',id);
  button.setAttribute('aria-label','About '+label);button.setAttribute('title','More about this');button.setAttribute('data-info-key',String(label));button.append(icon());
  const panel=document.createElement('div');panel.setAttribute('id',id);panel.className='info-text';panel.hidden=!opened.has(String(label));
  if(!panel.hidden)button.setAttribute('aria-expanded','true');
  (Array.isArray(text)?text:[text]).forEach(line=>{const paragraph=document.createElement('p');paragraph.textContent=String(line);panel.append(paragraph);});
  return {button:button,text:panel,id:id};
}
/* attach(heading, label, text): [the heading with its button on one line, the hidden explanation] to be appended in that order. */
function attach(heading,label,text){
  const made=toggle(label,text);const line=document.createElement('div');line.className='info-line';line.append(heading,made.button);
  return [line,made.text];
}
function flip(event){
  const target=event&&event.target;
  const button=target&&typeof target.closest==='function'?target.closest('.info-toggle'):null;
  if(!button)return;
  const panel=document.getElementById(button.getAttribute('aria-controls')||'');
  if(!panel)return;
  const open=button.getAttribute('aria-expanded')==='true';
  button.setAttribute('aria-expanded',open?'false':'true');
  panel.hidden=open;
  const key=button.getAttribute('data-info-key');if(key){if(open)opened.delete(key);else opened.add(key);}
}
document.addEventListener('click',flip);
window.ForgeInfo={toggle:toggle,attach:attach};
})();
/* F-101: the collapsible cards of the Admin and Status pages.  A card is a header (its title, one line of state, and the shared arrow drawn by the stylesheet, all in one button inside the heading) and a body.
   Every card starts collapsed on every page load; a click opens it and the next click closes it; several can be open at once.  Which cards are open is kept in memory only
   (a set of stable card keys), so a card that a page redraws keeps what the person opened, and nothing survives leaving the page.  The state line next to the title is how
   status, warnings and refusals stay visible while a card is collapsed.  Something that needs the person (a machine waiting for approval, a code shown once) is marked as an
   attention item: while the card is collapsed it is shown directly under the header, outside the hidden body, and when the card is expanded it is back in its normal place
   in the body, so it is never shown twice.  Cards in the page's HTML carry the same markup (id card-KEY, card-KEY-toggle, card-KEY-summary, card-KEY-attention, card-KEY-body)
   and are found by ForgeCards.get(KEY).  Text is always set as text; nothing here touches the controller or the token, and nothing is stored. */
(function(){
const opened=new Set();           /* keys of the cards opened on this page: a redraw keeps them open; never stored, so a new load starts collapsed */
const registry=new WeakMap();     /* card element -> its controller */
const attentionWatchers=[];       /* a page may ask to hear whenever a card's attention items change (for example to count what needs the person) */
const watchers=[];                /* a page may ask to hear when a card is opened or closed by a person (for example to load what only an open card shows) */
let serial=0;
function make(tag,className,value){const node=document.createElement(tag);if(className)node.className=className;if(value!==undefined&&value!==null)node.textContent=String(value);return node;}
function byId(id){return document.getElementById(id);}
function controller(key,root,parts){
  const card={key:key,root:root,button:parts.button,body:parts.body,slot:parts.slot,summaryNode:parts.summary,entries:[]};
  card.isOpen=function(){return card.button.getAttribute('aria-expanded')==='true';};
  /* the body is hidden while collapsed; the attention items then sit in the slot under the header, and back at their anchor in the body while expanded */
  card.sync=function(){
    const open=card.isOpen();
    card.body.hidden=!open;
    card.entries.forEach(entry=>{if(open)entry.anchor.after(entry.node);else card.slot.append(entry.node);});
    card.slot.hidden=open||!card.entries.length;
    attentionWatchers.forEach(watcher=>{try{watcher(key);}catch(error){}});
  };
  card.set=function(open){card.button.setAttribute('aria-expanded',open?'true':'false');if(open)opened.add(key);else opened.delete(key);card.sync();watchers.forEach(watcher=>{try{watcher(key,open);}catch(error){}});};
  card.toggle=function(){card.set(!card.isOpen());};
  card.setSummary=function(text,level){
    const words=text===undefined||text===null?'':String(text);
    card.summaryNode.textContent=words;
    card.summaryNode.setAttribute('data-level',words&&level?String(level):'none');
  };
  /* mark a node that is already inside this card's body as needing the person */
  card.attention=function(node){
    if(!node||card.entries.some(entry=>entry.node===node))return node;
    const anchor=make('span','card-anchor');anchor.hidden=true;node.before(anchor);
    card.entries.push({node:node,anchor:anchor});card.sync();return node;
  };
  /* the node no longer needs the person: it stays in the body at its normal place */
  card.release=function(node){
    const entry=card.entries.find(item=>item.node===node);if(!entry)return;
    entry.anchor.after(entry.node);entry.anchor.remove();card.entries=card.entries.filter(item=>item!==entry);card.sync();
  };
  /* before the page redraws the body of a card that lives in its HTML: drop every attention item (their nodes are redrawn by the page) */
  card.reset=function(){card.entries.forEach(entry=>{entry.node.remove();entry.anchor.remove();});card.entries=[];card.sync();};
  card.add=function(node,options){card.body.append(node);if(options&&options.attention)card.attention(node);return node;};
  registry.set(root,card);
  return card;
}
/* card(key, title, summary, options): a card the page draws.  options: tag (heading element, default h3), element (default div), className (default item), level (of the summary),
   info {label, text} (an information button after the title; its explanation stays visible under the header).  Returns the controller. */
function card(key,title,summary,options){
  const opts=options||{};
  serial+=1;const id='dcard-'+serial;
  const root=make(opts.element||'div',(opts.className||'item')+' card');
  const heading=make(opts.tag||'h3','card-heading');
  const button=make('button','card-toggle');button.setAttribute('type','button');button.setAttribute('id',id+'-toggle');button.setAttribute('aria-controls',id+'-body');
  const name=make('span','card-title',title);name.setAttribute('id',id+'-title');
  const state=make('span','card-summary');state.setAttribute('id',id+'-summary');
  button.setAttribute('aria-labelledby',id+'-title');button.setAttribute('aria-describedby',id+'-summary');   /* a screen reader hears the title, then the state line as its description, and expanded or collapsed */
  button.append(name,state);heading.append(button);
  const slot=make('div','card-attention');slot.setAttribute('id',id+'-attention');slot.setAttribute('role','group');slot.setAttribute('aria-label',String(title)+': needs you');slot.hidden=true;
  const body=make('div','card-body');body.setAttribute('id',id+'-body');
  const made=controller(String(key),root,{button:button,body:body,slot:slot,summary:state});
  made.heading=heading;made.titleNode=name;
  if(opts.info&&window.ForgeInfo&&opts.info.text){const lines=(Array.isArray(opts.info.text)?opts.info.text:[opts.info.text]).filter(line=>line);
    if(lines.length){root.append(...window.ForgeInfo.attach(heading,opts.info.label||String(title),lines));}else root.append(heading);}
  else root.append(heading);
  root.append(slot,body);
  made.setSummary(summary,opts.level);
  button.setAttribute('aria-expanded',opened.has(String(key))?'true':'false');made.sync();
  return made;
}
/* get(key[, rootId]): the controller of a card in the page's HTML (null if the page has no such card); the card's element is card-KEY unless rootId names it */
function get(key,rootId){
  const root=byId(rootId||'card-'+key);if(!root)return null;
  const known=registry.get(root);if(known)return known;
  const parts={button:byId('card-'+key+'-toggle'),body:byId('card-'+key+'-body'),slot:byId('card-'+key+'-attention'),summary:byId('card-'+key+'-summary')};
  if(!parts.button||!parts.body||!parts.slot||!parts.summary)return null;
  return controller(String(key),root,parts);
}
function flipCard(event){
  const target=event&&event.target;
  const button=target&&typeof target.closest==='function'?target.closest('.card-toggle'):null;
  if(!button)return;
  const root=button.closest('.card');if(!root)return;
  const known=registry.get(root)||get(root.getAttribute('data-card')||'',root.id);
  if(known)known.toggle();
}
document.addEventListener('click',flipCard);
window.ForgeCards={card:card,get:get,isOpen:key=>opened.has(String(key)),watch:watcher=>{if(typeof watcher==='function')watchers.push(watcher);},onAttention:watcher=>{if(typeof watcher==='function')attentionWatchers.push(watcher);}};
})();

/* FC-31.0 (D-087): the show/hide button of a password field.  The page's HTML carries the button as markup (class eye, aria-controls naming the field, aria-pressed, an
   aria-label that says what the next press does); one delegated click handler flips the field between hidden and shown, so a field a page script draws later works the same
   way (ForgeEye.field(input) builds the wrapper and the button for it).  A shown password is hidden again when its form is sent and when the page is left; nothing about it is
   ever stored.  Pressing the button changes how the field looks, never what it holds. */
(function(){
const NS='http://www.w3.org/2000/svg';
function svgNode(tag,attributes){const node=document.createElementNS(NS,tag);Object.keys(attributes).forEach(name=>node.setAttribute(name,attributes[name]));return node;}
function drawing(kind){
  if(!document.createElementNS){const plain=document.createElement('span');plain.className='ic eye-'+kind;plain.setAttribute('aria-hidden','true');return plain;}
  const icon=svgNode('svg',{class:'ic eye-'+kind,width:'20',height:'20',viewBox:'0 0 24 24',fill:'none',stroke:'currentColor','stroke-width':'2','stroke-linecap':'round','stroke-linejoin':'round','aria-hidden':'true',focusable:'false'});
  if(kind==='open'){icon.append(svgNode('path',{d:'M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7z'}),svgNode('circle',{cx:'12',cy:'12',r:'3'}));}
  else{icon.append(svgNode('path',{d:'M9.9 4.2A10 10 0 0 1 12 5c6.5 0 10 7 10 7a17 17 0 0 1-3.2 4.2M6.6 6.6A17 17 0 0 0 2 12s3.5 7 10 7a9.7 9.7 0 0 0 5.4-1.6'}),svgNode('path',{d:'M14.1 14.1a3 3 0 1 1-4.2-4.2M2 2l20 20'}));}
  return icon;
}
let serial=0;
function field(input){
  if(!input.id){serial+=1;input.id='pw-field-'+serial;}
  const wrap=document.createElement('span');wrap.className='pw';
  const button=document.createElement('button');
  button.setAttribute('type','button');button.className='eye';button.setAttribute('aria-pressed','false');button.setAttribute('aria-label','Show password');button.setAttribute('aria-controls',input.id);button.setAttribute('title','Show password');
  button.append(drawing('open'),drawing('closed'));
  wrap.append(input,button);
  return wrap;
}
function set(button,input,show){
  input.type=show?'text':'password';
  button.setAttribute('aria-pressed',show?'true':'false');
  const noun=button.getAttribute('data-eye-name')||'password';      /* UI-14: a token or emergency field says what it shows, not "password" */
  const words=(show?'Hide ':'Show ')+noun;
  button.setAttribute('aria-label',words);button.setAttribute('title',words);
}
function flipEye(event){
  const target=event&&event.target;
  const button=target&&typeof target.closest==='function'?target.closest('.eye'):null;
  if(!button)return;
  const input=document.getElementById(button.getAttribute('aria-controls')||'');
  if(!input)return;
  set(button,input,button.getAttribute('aria-pressed')!=='true');
}
/* every shown password goes back to hidden when its form is sent and when the page is left */
function hideAll(){
  if(typeof document.querySelectorAll!=='function')return;
  Array.prototype.forEach.call(document.querySelectorAll('button.eye[aria-pressed="true"]'),button=>{const input=document.getElementById(button.getAttribute('aria-controls')||'');if(input)set(button,input,false);});
}
document.addEventListener('click',flipEye);
document.addEventListener('submit',hideAll);
if(typeof window!=='undefined'&&typeof window.addEventListener==='function')window.addEventListener('pagehide',hideAll);
window.ForgeEye={field:field,toggle:flipEye,hideAll:hideAll};
})();
/* R22-API-LISTENER: the one way every page reads the answer to something it posts (an intent, a sign-in, a sign-out, a step-up, a document, an upload).  It lives here because
   every page loads this script first, the sign-in page included.  When a post is refused (any status other than 2xx) and the body is not the controller's JSON, the answer came
   from something in front of ForgeCommand (a proxy, most often) or carried no reply at all.  The page then gets a plain body that says so, names the address and the status, and
   is marked not_controller, so no page asks for a password or a code again because of it.  A 4xx refusal of that kind never ran anything, so it says nothing was changed; any
   other status (a 502 or a 504 after the proxy passed the request on) says it is not known.  The controller's own refusals are passed on exactly as they came.  Nothing here
   touches the page or the controller; the caller still does its own fetch and shows the words as text.
   R22-READ-REFUSALS (row 73): a refused read (a GET) is judged the same way and says that nothing was read, so no page reports an ended sign-in or asks for a token because a
   server in front refused one.  The controller also has a refusal with no body, the 405 for a method an address does not take, so an empty refused read that carries the header
   the controller puts on its answers is the controller's too.  A 2xx answer is never replaced. */
(function(){
function posted(init){const method=String((init&&init.method)||'GET').toUpperCase();return method!=='GET'&&method!=='HEAD';}
/* the controller's refusals carry an error (a code, or an object with a message), or, on a 422, an outcome or a status: see _intent_error and _json in service.py */
function fromController(body){
  if(!body||typeof body!=='object'||Array.isArray(body))return false;
  if(typeof body.error==='string'&&body.error)return true;
  if(body.error&&typeof body.error==='object'&&typeof body.error.message==='string')return true;
  return typeof body.outcome==='string'||typeof body.status==='string';
}
function words(path,status,write){
  const where=String(path).split('?')[0];
  const head='A proxy or other server in front of ForgeCommand probably '+(status>=400&&status<500?'refused':'answered')+' this request. The answer for '+where+' was status '+status+', without the usual reply from ForgeCommand. ';
  if(status===429)return head+(write?'Nothing was changed. ':'')+'Wait a few minutes, then try again.';
  if(status>=400&&status<500)return head+(write?'Nothing was changed.':'Nothing was read.')+' Ask whoever runs that server to allow this address.';
  return head+(write?'The request may have reached ForgeCommand, so it is not known whether anything was changed. Check before you try again.':'It could not be read. Try again.');
}
function standIn(path,status,write){return {not_controller:true,message:words(path,status,write)};}
function bare(text,headers){return text===''&&!!(headers&&typeof headers.get==='function'&&headers.get('X-ForgeCommand-Data-Boundary'));}
/* the words of a body of bytes, decoded when first asked for, as Response.text() decodes them: UTF-8, a byte order mark left off */
function decoded(bytes){let text=null;return ()=>{if(text===null)text=new TextDecoder('utf-8').decode(bytes);return text;};}
function typeOf(headers){return headers&&typeof headers.get==='function'?headers.get('Content-Type')||'':'';}
/* a body read part by part and put together again, byte for byte; `arriving` is called once when the reading starts and again for each part that holds something */
async function gathered(body,arriving){
  const source=body.getReader();const parts=[];let size=0;arriving();
  for(;;){const part=await source.read();if(part.done)break;if(part.value.byteLength){parts.push(part.value);size+=part.value.byteLength;arriving();}}
  const whole=new Uint8Array(size);let at=0;parts.forEach(piece=>{whole.set(piece,at);at+=piece.byteLength;});
  return whole.buffer;
}
/* read(path, init, response, arriving): the whole answer, read once, handed on as {status, ok, headers, text(), json(), notController}.  R22-DOWNLOADS: a response that gives its
   bytes is read as bytes, and the answer then has arrayBuffer() (a copy) and blob() (with the response's content type) too, so a downloaded file is saved exactly as it came.
   A caller that passes `arriving` hears when the parts of a 2xx body come in, where the response has a body to read that way (shell.js uses it to time a download). */
async function read(path,init,response,arriving){
  const status=response.status;const answer={status:status,ok:status>=200&&status<300,headers:response.headers,notController:false};
  let textOf=null,value,failure=null;
  if(typeof response.arrayBuffer==='function'){
    const watched=!!(arriving&&answer.ok&&response.body&&typeof response.body.getReader==='function');
    const bytes=watched?await gathered(response.body,arriving):await response.arrayBuffer();textOf=decoded(bytes);
    answer.arrayBuffer=async()=>bytes.slice(0);answer.blob=async()=>new Blob([bytes],{type:typeOf(response.headers)});
  }
  else if(typeof response.text==='function'){const text=await response.text();textOf=()=>text;}
  else if(typeof response.json==='function'){try{value=await response.json();}catch(error){failure=error;}}
  if(!answer.ok){
    const write=posted(init);
    let body=null;
    if(textOf){try{body=JSON.parse(textOf());}catch(error){body=null;}}else if(!failure)body=value;
    if(!fromController(body)&&!(!write&&bare(textOf?textOf():null,response.headers))){answer.notController=true;answer.text=async()=>textOf?textOf():'';answer.json=async()=>standIn(path,status,write);return answer;}
  }
  if(textOf){answer.text=async()=>textOf();answer.json=async()=>JSON.parse(textOf());}
  else answer.json=async()=>{if(failure)throw failure;return value;};
  return answer;
}
/* a refusal that is not the controller's: a page asks again for a password, a code or a sign-in only when this is false */
function notController(result){return !!(result&&(result.notController||(result.body&&typeof result.body==='object'&&result.body.not_controller===true)));}
window.ForgeAnswer={read:read,notController:notController,fromController:fromController};
})();
