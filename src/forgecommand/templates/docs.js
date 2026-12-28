'use strict';
/* FC-40.1b3a: the Docs page.  The documents are data from the controller: the index (GET /api/v1/docs) lists them, and one document's blocks come from GET /api/v1/docs/<id> when the document is opened or
   when a search needs its text.  A document that was read is kept for the life of the page (Refresh reads the index and the open document again).  This script draws the blocks with DOM calls and sets every
   string as text, never as markup; an address is a link only when it is a link run whose address starts with http: or https: (it opens with rel noopener noreferrer and no target); an image is drawn only from the served
   /docs/images/ route by a checked file name.  The other links are in-page: the chapters, "On this page", the search results and a run that points at another document.  The address hash chooses the document: #doc-id, or #doc-id/anchor to land on one section or heading.  The page holds no data of the controller and decides nothing. */
(function(){
const $=id=>document.getElementById(id);
const D={docs:[],loaded:new Map(),pending:new Map(),failed:new Set(),index:[],current:'',lastQuery:'',markWords:[],markDoc:'',toc:[],seq:0,showSeq:0,raw:'',reading:null};
const MAX_RESULTS=12;
const READ_AT_ONCE=4;
const RUN_KINDS={text:1,code:1,bold:1,italic:1};
function el(tag,className,value){const node=document.createElement(tag);if(className)node.className=className;if(value!==undefined&&value!==null)node.textContent=String(value);return node;}
function validId(value){return typeof value==='string'&&/^[a-z0-9][a-z0-9-]{0,95}$/.test(value);}
function text(value){return typeof value==='string'?value:'';}
function shownTime(value){const door=window.ForgeShell;const read=door&&typeof door.when==='function'?door.when(value,{exact:true}):null;return read===null?text(value):read;}      /* issue row 79: the shell's one clock */

/* ---- reading: through the shared door (within the shared read deadline) or, without the shell, a plain read ---- */
async function get(path){
  const door=window.ForgeShell;
  const init={credentials:'omit',cache:'no-store',headers:door&&typeof door.headers==='function'?door.headers({}):{}};      /* FC-40.1g: the saved credential's Authorization header, as the other pages send it */
  const response=await(door&&door.net?door.net.request('read',path,init):fetch(path,init).then(answer=>window.ForgeAnswer?window.ForgeAnswer.read(path,init,answer):answer));
  if(response.notController){const front=new Error((await response.json()).message);front.notController=true;throw front;}      /* (R22-READ-REFUSALS) */
  if(!response.ok)throw new Error('unavailable');
  return response.json();
}

/* ---- the data: only a well-formed document is kept, so a damaged answer shows less and never breaks the page ---- */
function cleanRuns(runs){
  if(!Array.isArray(runs))return null;
  const out=[];
  for(const run of runs){
    if(!run||typeof run!=='object'||typeof run.text!=='string')return null;
    if(RUN_KINDS[run.t]===1)out.push({t:run.t,text:run.text});
    else if(run.t==='link'&&typeof run.href==='string')out.push({t:'link',text:run.text,href:run.href});      /* (the address is checked again when it is drawn) */
    else if(run.t==='doc'&&(run.doc===''||validId(run.doc))&&(run.anchor===''||run.anchor===undefined||validId(run.anchor)))out.push({t:'doc',text:run.text,doc:run.doc,anchor:run.anchor||''});
    else return null;
  }
  return out;
}
function cleanCells(row){return Array.isArray(row)&&row.every(cell=>typeof cell==='string')?row.slice():null;}
const IMAGE_NAME=/^[a-z0-9][a-z0-9-]{0,63}\.(png|jpg|jpeg|webp)$/;
const CHILD_TYPES={p:1,note:1,code:1,image:1};
function imageName(src){      /* the file name of a document image: "name.png" or "images/name.png"; anything else is not an image of the page */
  if(typeof src!=='string')return '';
  const name=src.indexOf('images/')===0?src.slice(7):src;
  return IMAGE_NAME.test(name)?name:'';
}
function cleanTableRuns(list,count){
  if(!Array.isArray(list))return null;
  const out=[];for(let at=0;at<count;at++)out.push(cleanRuns(list[at]));
  return out;
}
function cleanBlock(block,inner){
  if(!block||typeof block!=='object')return null;
  if(inner&&CHILD_TYPES[block.type]!==1)return null;      /* (inside a list item: a paragraph, a note, a code block or an image) */
  if(block.type==='p'||block.type==='note')return typeof block.text==='string'&&block.text?{type:block.type,text:block.text,runs:cleanRuns(block.runs)}:null;
  if(block.type==='image'){const name=imageName(block.src);return name?{type:'image',name:name,alt:text(block.alt).slice(0,300)}:null;}
  if((block.type==='steps'||block.type==='list')&&Array.isArray(block.items)){
    const items=[];const runs=[];const kids=[];
    block.items.forEach((item,at)=>{
      if(typeof item==='string'&&item){
        items.push(item);runs.push(Array.isArray(block.runs)?cleanRuns(block.runs[at]):null);
        kids.push(Array.isArray(block.item_blocks)&&Array.isArray(block.item_blocks[at])?block.item_blocks[at].map(child=>cleanBlock(child,true)).filter(Boolean):[]);
      }
    });
    const start=block.type==='steps'&&Number.isInteger(block.start)&&block.start>1&&block.start<10000?block.start:0;
    return items.length?{type:block.type,items:items,runs:runs,kids:kids,start:start}:null;
  }
  if(block.type==='heading')return validId(block.id)&&typeof block.text==='string'&&block.text?{type:'heading',id:block.id,text:block.text}:null;
  if(block.type==='code'){
    if(typeof block.text!=='string')return null;
    const clean={type:'code',language:text(block.language).slice(0,40),text:block.text};
    if(typeof block.not_tested==='string'&&block.not_tested)clean.not_tested=block.not_tested.slice(0,40);
    if(clean.not_tested&&typeof block.not_tested_reason==='string'&&block.not_tested_reason)clean.not_tested_reason=block.not_tested_reason.slice(0,120);
    return clean;
  }
  if(block.type==='table'){
    const header=cleanCells(block.header);const rows=Array.isArray(block.rows)?block.rows.map(cleanCells):null;
    if(!(header&&header.length&&rows&&rows.every(Boolean)))return null;
    const rowRuns=Array.isArray(block.row_runs)?rows.map((row,at)=>cleanTableRuns(block.row_runs[at],row.length)):rows.map(()=>null);
    return {type:'table',header:header,rows:rows,header_runs:cleanTableRuns(block.header_runs,header.length),row_runs:rowRuns};
  }
  return null;
}
function cleanDoc(data,id){
  if(!data||typeof data!=='object'||data.id!==id||typeof data.title!=='string'||!data.title)return null;
  const sections=[];const ids=new Set();
  (Array.isArray(data.sections)?data.sections:[]).forEach(section=>{
    if(!section||!validId(section.id)||ids.has(section.id)||typeof section.title!=='string'||!section.title)return;
    ids.add(section.id);
    sections.push({id:section.id,title:section.title,blocks:(Array.isArray(section.blocks)?section.blocks:[]).map(block=>cleanBlock(block,false)).filter(Boolean)});
  });
  const aliases={};
  if(data.aliases&&typeof data.aliases==='object'&&!Array.isArray(data.aliases))Object.keys(data.aliases).forEach(old=>{if(validId(old)&&validId(data.aliases[old]))aliases[old]=data.aliases[old];});
  return {id:id,title:data.title,summary:text(data.summary),sections:sections,aliases:aliases};
}
function cleanIndex(data){
  const seen=new Set();const docs=[];
  (data&&Array.isArray(data.documents)?data.documents:[]).forEach(entry=>{
    if(!entry||!validId(entry.id)||seen.has(entry.id)||typeof entry.title!=='string'||!entry.title)return;
    seen.add(entry.id);docs.push({id:entry.id,title:entry.title,origin:text(entry.origin),author:typeof entry.author==='string'?entry.author:''});
  });
  return docs;
}
function blockText(block){
  if(block.text!==undefined)return block.text;
  if(block.items)return block.items.map((item,at)=>[item].concat((block.kids&&block.kids[at]||[]).map(blockText)).join(' ')).join(' ');
  if(block.header)return block.header.join(' ')+' '+block.rows.map(row=>row.join(' ')).join(' ');
  return '';
}
function buildIndex(){
  D.index=[];
  D.docs.forEach(entry=>{
    const doc=D.loaded.get(entry.id);
    if(!doc){D.index.push({doc:entry.id,section:'',kind:'doc',title:entry.title,docTitle:entry.title,label:entry.title,body:''});return;}
    D.index.push({doc:doc.id,section:'',kind:'doc',title:doc.title,docTitle:doc.title,label:doc.title,body:doc.summary});
    doc.sections.forEach(section=>{
      D.index.push({doc:doc.id,section:section.id,kind:'section',title:section.title,docTitle:doc.title,label:doc.title+' › '+section.title,body:section.blocks.map(blockText).join(' ')});
      let sub=null;      /* (DOC-07: one entry for each ### heading, so a result can land on a subsection) */
      const close=()=>{if(sub){sub.body=sub.parts.join(' ');delete sub.parts;D.index.push(sub);sub=null;}};
      section.blocks.forEach(block=>{
        if(block.type==='heading'){close();sub={doc:doc.id,section:block.id,kind:'sub',title:block.text,docTitle:doc.title,label:doc.title+' › '+section.title+' › '+block.text,body:'',parts:[]};}
        else if(sub)sub.parts.push(blockText(block));
      });
      close();
    });
  });
}

/* ---- reading one document: kept once read; a read already under way is shared ---- */
function loadDoc(id){
  if(D.loaded.has(id))return Promise.resolve(D.loaded.get(id));
  if(D.pending.has(id))return D.pending.get(id);
  const epoch=D.seq;
  const job=(async()=>{
    let doc=null;
    try{doc=cleanDoc(await get('/api/v1/docs/'+encodeURIComponent(id)),id);}catch(error){doc=null;}
    if(D.pending.get(id)===job)D.pending.delete(id);
    if(epoch!==D.seq)return doc;      /* (a newer index began while this was read: the answer is used once and not kept) */
    if(doc){D.loaded.set(id,doc);D.failed.delete(id);buildIndex();}else D.failed.add(id);
    return doc;
  })();
  D.pending.set(id,job);return job;
}
function readAll(){
  if(D.reading)return D.reading;
  const job=(async()=>{
    const todo=D.docs.map(entry=>entry.id).filter(id=>!D.loaded.has(id)&&!D.failed.has(id));
    for(let at=0;at<todo.length;at+=READ_AT_ONCE)await Promise.all(todo.slice(at,at+READ_AT_ONCE).map(loadDoc));
  })();
  D.reading=job;
  job.then(()=>{if(D.reading===job)D.reading=null;});
  return job;
}

/* ---- the chosen document ---- */
function pick(list){
  const raw=(window.location&&typeof window.location.hash==='string'?window.location.hash:'').replace(/^#/,'');
  const cut=raw.indexOf('/');const id=cut<0?raw:raw.slice(0,cut);const anchor=cut<0?'':raw.slice(cut+1);
  const found=list.find(item=>item.id===id)||list[0]||null;
  return {doc:found,section:found&&found.id===id&&validId(anchor)?anchor:''};
}
function newId(doc,anchor){return doc&&doc.aliases&&Object.prototype.hasOwnProperty.call(doc.aliases,anchor)?doc.aliases[anchor]:anchor;}      /* an old section id found in the document's aliases is its new id */
function parseHash(){const found=pick(D.docs);if(found.doc&&found.section)found.section=newId(D.loaded.get(found.doc.id),found.section);return found;}
function originWords(origin){
  if(origin==='mounted')return 'From the mounted folder';
  if(origin==='uploaded')return 'Uploaded';
  if(origin==='synced')return 'Synced';
  return '';
}
function drawChapters(){
  const box=$('docs-chapters');box.replaceChildren();
  box.append(el('h3','chap-title','Documents'));
  D.docs.slice().sort((a,b)=>a.title.localeCompare(b.title,undefined,{sensitivity:'base'})).forEach(entry=>{      /* issue row 88: listed A to Z; D.docs keeps the index order (the default document, the search groups) */
    const link=el('a','',entry.title);link.setAttribute('href','#'+entry.id);link.setAttribute('id','chapter-'+entry.id);
    if(entry.id===D.current)link.setAttribute('aria-current','page');
    const from=originWords(entry.origin);
    if(from)link.append(el('span','quiet',' ('+from+')'));
    box.append(link);
  });
}
function goTo(target){
  /* a link inside the page: the browser changes the hash and the page follows; the same hash fires no event, so it is followed here */
  return function(){if(window.location&&window.location.hash==='#'+target)show();};
}
function drawRuns(parent,runs,own){
  runs.forEach(run=>{
    if(run.t==='text'){parent.append(document.createTextNode(run.text));return;}
    if(run.t==='code'){parent.append(el('code','',run.text));return;}
    if(run.t==='bold'){parent.append(el('strong','',run.text));return;}
    if(run.t==='italic'){parent.append(el('em','',run.text));return;}
    if(run.t==='link'){
      if(!/^https?:\/\//.test(run.href)){parent.append(document.createTextNode(run.text));return;}      /* (only a web address is a link) */
      const out=el('a','doc-link external',run.text);out.setAttribute('href',run.href);out.setAttribute('rel','noopener noreferrer');parent.append(out);return;
    }
    const doc=run.doc===''?own:run.doc;      /* (a link inside the page has no document: it is the one being drawn) */
    if(!D.docs.some(entry=>entry.id===doc)){parent.append(document.createTextNode(run.text));return;}      /* (a document that is not in the set is not a link) */
    const target=doc+(run.anchor?'/'+run.anchor:'');
    const link=el('a','doc-link',run.text);link.setAttribute('href','#'+target);link.addEventListener('click',goTo(target));parent.append(link);
  });
}
function drawText(node,value,runs,own){if(runs&&runs.length)drawRuns(node,runs,own);else node.textContent=value;return node;}
const NOT_TESTED_LEAD="Our tests don't run this command, because it ";
const NOT_TESTED_TAIL='. Check the result yourself when you run it.';
const COPY_WORDS={ok:'Copied',fail:'Select and copy'};
/* ---- the Copy button: the block's own text, nothing added; the clipboard when the page may use it, else the text is selected and copied with the older call ---- */
function selectCode(code){
  try{const range=document.createRange();range.selectNodeContents(code);const picked=window.getSelection();picked.removeAllRanges();picked.addRange(range);return true;}catch(error){return false;}
}
function copyCode(button,status,code,value){
  const shown=ok=>{
    const words=ok?COPY_WORDS.ok:COPY_WORDS.fail;
    button.textContent=words;status.textContent=words;
    if(button.copyTimer)clearTimeout(button.copyTimer);
    button.copyTimer=setTimeout(()=>{button.textContent='Copy';status.textContent='';button.copyTimer=null;},ok?2000:4000);
  };
  const older=()=>{
    let ok=false;
    if(selectCode(code)){try{ok=document.execCommand('copy')===true;}catch(error){ok=false;}}
    shown(ok);      /* (a failed copy leaves the text selected, so the reader can copy it by hand) */
  };
  const board=window.navigator&&window.navigator.clipboard;
  if(board&&typeof board.writeText==='function'){
    let job;try{job=Promise.resolve(board.writeText(value));}catch(error){job=Promise.reject(error);}
    job.then(()=>shown(true),older);
  }else older();
}
function drawBlock(doc,block){
  if(block.type==='p')return drawText(el('p',''),block.text,block.runs,doc.id);
  if(block.type==='note')return drawText(el('p','note'),block.text,block.runs,doc.id);
  if(block.type==='heading'){const heading=el('h4','',block.text);heading.setAttribute('id','anchor-'+doc.id+'-'+block.id);return heading;}
  if(block.type==='code'){
    const box=el('div','code-block');
    const head=el('div','code-head');
    if(block.language)head.append(el('span','code-lang quiet',block.language));
    if(block.not_tested)head.append(el('span','code-tag quiet','not tested'));      /* (RC-COMPOSER-FIX item 8: the tag is back in the header; the reason is a caption below the box) */
    const copy=el('button','secondary code-copy','Copy');copy.setAttribute('type','button');copy.setAttribute('aria-label','Copy the code');
    const status=el('span','visually-hidden');status.setAttribute('role','status');status.setAttribute('aria-live','polite');
    head.append(copy);head.append(status);box.append(head);
    const pre=el('pre','');const code=el('code','',block.text);pre.append(code);box.append(pre);
    copy.addEventListener('click',()=>copyCode(copy,status,code,block.text));
    if(!(block.not_tested&&block.not_tested_reason))return box;
    /* the reason is its own caption under the box (a later link to the guide can be appended to the p) */
    const figure=el('div','code-figure');const caption=el('p','code-caption');
    caption.append(el('span','code-caption-text',NOT_TESTED_LEAD+block.not_tested_reason+NOT_TESTED_TAIL));
    const problems=doc.sections.find(section=>section.id==='if-something-goes-wrong');      /* (RC-CAPTION-LINK: a guide with an If something goes wrong section gets a link to it, titled from the section data) */
    if(problems){
      const target=doc.id+'/if-something-goes-wrong';
      const link=el('a','doc-link',problems.title);link.setAttribute('href','#'+target);link.addEventListener('click',goTo(target));
      caption.append(document.createTextNode(' If it fails, see '));caption.append(link);caption.append(document.createTextNode('.'));
    }
    figure.append(box);figure.append(caption);return figure;
  }
  if(block.type==='image'){
    const picture=el('img','doc-image');picture.setAttribute('src','/docs/images/'+block.name);picture.setAttribute('alt',block.alt);picture.setAttribute('loading','lazy');return picture;
  }
  if(block.type==='table'){
    const table=el('table','');const head=el('thead','');const headRow=el('tr','');
    const cellOf=(tag,value,runs)=>{const cell=el(tag,'');return drawText(cell,value,runs,doc.id);};
    block.header.forEach((cell,at)=>{const th=cellOf('th',cell,block.header_runs&&block.header_runs[at]);th.setAttribute('scope','col');headRow.append(th);});
    head.append(headRow);table.append(head);
    const body=el('tbody','');
    block.rows.forEach((row,rowAt)=>{const tr=el('tr','');row.forEach((cell,at)=>tr.append(cellOf('td',cell,block.row_runs&&block.row_runs[rowAt]&&block.row_runs[rowAt][at])));body.append(tr);});
    table.append(body);const wrap=el('div','table-wrap');wrap.append(table);return wrap;
  }
  const list=el(block.type==='steps'?'ol':'ul','');
  if(block.type==='steps'&&block.start>1)list.setAttribute('start',String(block.start));
  block.items.forEach((item,at)=>{
    const row=drawText(el('li',''),item,block.runs[at],doc.id);
    (block.kids&&block.kids[at]||[]).forEach(child=>row.append(drawBlock(doc,child)));
    list.append(row);
  });return list;
}
const UNREAD='This document could not be read. Select Refresh to try again.';
function drawDoc(doc,anchor){
  if($('docs-state').textContent===UNREAD)$('docs-state').textContent='';      /* (a document was read after all) */
  const article=$('docs-article');article.replaceChildren();
  const title=el('h2','',doc.title);title.setAttribute('id','docs-title');article.append(title);
  const origin=D.docs.find(item=>item.id===doc.id),from=origin?originWords(origin.origin):'';
  if(from){const tag=el('p','quiet',from);tag.setAttribute('id','docs-origin');article.append(tag);}
  if(doc.summary)article.append(el('p','quiet',doc.summary));
  doc.sections.forEach(section=>{
    const part=el('section','');part.setAttribute('id','section-'+doc.id+'-'+section.id);part.setAttribute('aria-labelledby','heading-'+doc.id+'-'+section.id);
    const heading=el('h3','',section.title);heading.setAttribute('id','heading-'+doc.id+'-'+section.id);part.append(heading);
    section.blocks.forEach(block=>part.append(drawBlock(doc,block)));
    article.append(part);
  });
  article.setAttribute('aria-labelledby','docs-title');
  const toc=$('docs-toc');toc.replaceChildren();toc.append(el('h3','toc-title','On this page'));
  D.toc=[];
  doc.sections.forEach(section=>{const link=el('a','',section.title);link.setAttribute('href','#'+doc.id+'/'+section.id);toc.append(link);D.toc.push({link:link,heading:$('heading-'+doc.id+'-'+section.id)});});
  if(D.markDoc!==doc.id)D.markWords=[];
  if(D.markWords.length)markTree(article,D.markWords);      /* (FC-31.9e: an opened search result shows the searched words in the guide) */
  if(anchor){anchor=newId(doc,anchor);const target=$('section-'+doc.id+'-'+anchor)||$('anchor-'+doc.id+'-'+anchor);if(target&&typeof target.scrollIntoView==='function')target.scrollIntoView({block:'start'});clearStickyBar(target);}
  else if(typeof window.scrollTo==='function'&&D.drawn!==doc.id){try{window.scrollTo(0,0);}catch(error){}}
  D.drawn=doc.id;
  markCurrent();
  drawRemove();
}
/* FC-31.9e2: the sticky top bar grows when its text wraps on a narrower desktop window (taller than the page's scroll-padding), so its bottom is measured, as Admin's clearStickyBar does: an anchored heading is never left under it.  Issue 162: below 900 px the sticky search bar sits under the mobile bar, so it counts too. */
function stickyBarBottom(){
  let bottom=0;
  try{
    if(typeof document.querySelectorAll!=='function'||typeof window.getComputedStyle!=='function')return 0;
    Array.prototype.forEach.call(document.querySelectorAll('.topbar,.mobilebar,.searchbar'),bar=>{if(window.getComputedStyle(bar).position==='sticky'&&typeof bar.getBoundingClientRect==='function')bottom=Math.max(bottom,bar.getBoundingClientRect().bottom||0);});
  }catch(error){return 0;}
  return bottom;
}
function clearStickyBar(target){
  if(!target||typeof target.getBoundingClientRect!=='function'||typeof window.scrollBy!=='function')return;
  const bar=stickyBarBottom();if(!bar)return;
  const short=bar+8-target.getBoundingClientRect().top;
  if(short>0)window.scrollBy(0,-short);
}
/* FC-31.9e: "On this page" marks the section being read: the last heading at or above the scroll-padding line (the first section while none is).  Exactly one entry is current; none when nothing is drawn. */
function markCurrent(){
  if(!D.toc.length)return;
  let pad=0;
  try{const root=document.documentElement;if(root&&typeof window.getComputedStyle==='function')pad=parseFloat(window.getComputedStyle(root).scrollPaddingBlockStart)||0;}catch(error){pad=0;}
  const bar=stickyBarBottom();if(bar)pad=Math.max(pad,bar+8);      /* (FC-31.9e2: the line sits below a wrapped bar too) */
  let at=0;
  D.toc.forEach((item,index)=>{const heading=item.heading;if(heading&&typeof heading.getBoundingClientRect==='function'&&heading.getBoundingClientRect().top<=pad+1)at=index;});
  try{const root=document.documentElement;if(root&&root.scrollHeight>window.innerHeight&&window.innerHeight+(window.scrollY||0)>=root.scrollHeight-2)at=D.toc.length-1;}catch(error){}      /* (at the very bottom the last, short section is the one being read) */
  D.toc.forEach((item,index)=>{
    item.link.className=index===at?'current':'';
    if(index===at)item.link.setAttribute('aria-current','location');
    else if(typeof item.link.removeAttribute==='function')item.link.removeAttribute('aria-current');
    else item.link.setAttribute('aria-current','false');
  });
}
let scrollQueued=false;
function onScroll(){
  if(scrollQueued)return;
  if(typeof window.requestAnimationFrame!=='function'){markCurrent();return;}
  scrollQueued=true;window.requestAnimationFrame(()=>{scrollQueued=false;markCurrent();});
}
/* FC-31.9e: the searched words in the open guide: the title, summary, section headings, paragraphs, notes and list items, inside text only (a link or bold run keeps its element); code blocks and tables are left as they are. */
const TEXTY={h2:1,h3:1,h4:1,p:1,li:1},HOLDERS={div:1,section:1,ul:1,ol:1,article:1};
function tagOf(node){return String(node.tagName||node.tag||'').toLowerCase();}
function isText(node){return node.nodeType===3||node.tag==='#text';}
function leftAlone(node){return tagOf(node)==='img'||String(node.className||'').indexOf('code-block')>=0;}
function markText(node,words){
  const kids=Array.from(node.childNodes);
  if(!kids.some(kid=>!isText(kid))){
    const value=node.textContent,lower=value.toLowerCase();
    if(words.some(word=>findWord(lower,word,0))){node.replaceChildren();marked(node,value,words);}
    return;
  }
  const next=[];
  kids.forEach(kid=>{
    if(isText(kid)){const holder=el('span','');marked(holder,kid.textContent,words);next.push(...Array.from(holder.childNodes));}
    else{if(!leftAlone(kid))markText(kid,words);next.push(kid);}      /* (a code block or an image inside a list item is left as it is) */
  });
  node.replaceChildren(...next);
}
function markTree(node,words){
  const tag=tagOf(node),name=String(node.className||'');
  if(TEXTY[tag]){if(node.id!=='docs-origin')markText(node,words);return;}
  if(!HOLDERS[tag]||name.indexOf('code-block')>=0||name.indexOf('table-wrap')>=0)return;
  Array.from(node.childNodes).forEach(kid=>{if(!isText(kid))markTree(kid,words);});
}
function redrawMarks(){const doc=D.loaded.get(D.current);if(doc&&D.drawn===D.current)drawDoc(doc,'');}
function clearMarks(){if(!D.markWords.length)return;D.markWords=[];redrawMarks();}
function drawMissing(){
  D.drawn='';
  const article=$('docs-article');article.replaceChildren(el('h2','','This document is not available'),el('p','quiet','It could not be read. Select Refresh to try again.'));
  $('docs-toc').replaceChildren();
}
async function show(force){
  const mine=++D.showSeq;
  const wanted=D.current&&force===true&&D.docs.some(item=>item.id===D.current)?{doc:D.docs.find(item=>item.id===D.current),section:''}:parseHash();if(!wanted.doc)return;      /* (a reload keeps the open document while it exists) */
  const id=wanted.doc.id;
  const changed=D.current!==id;
  D.current=id;
  drawChapters();
  let doc=D.loaded.get(id);
  if(!doc){
    if(changed||!$('docs-article').children.length)$('docs-article').replaceChildren(el('h2','','Loading…'));
    doc=await loadDoc(id);if(mine!==D.showSeq)return;
    if(!doc){drawMissing();return;}
  }
  if(force===true||changed||wanted.section||!D.drawn||D.drawn!==id)drawDoc(doc,wanted.section);
}

/* ---- search: every word you type must appear in a document's or a section's title or text; the page does it all itself.  Documents not yet read are read (a few at a time) and kept; until then they match by title. ---- */
function terms(query){return query.toLowerCase().split(/\s+/).map(word=>word.replace(/[?!.,:;]+$/,'')||word).filter(Boolean);}      /* (a title may be typed with its closing punctuation: R22-DOCS-COVERAGE-1) */
/* issue row 88: simple singular and plural forms.  The typed word matches anywhere, as before; a form made from it matches only as a whole word, and a short word gains none. */
function otherForms(word){
  const forms=[];
  if(word.length>=4&&word.endsWith('s')&&!word.endsWith('ss'))forms.push(word.slice(0,-1));          /* templates: template */
  if(word.length>=5&&/(s|x|z|ch|sh)es$/.test(word))forms.push(word.slice(0,-2));                     /* boxes: box */
  if(word.length>=5&&word.endsWith('ies'))forms.push(word.slice(0,-3)+'y');                          /* policies: policy */
  if(word.length>=4&&/[b-df-hj-np-tv-z]y$/.test(word))forms.push(word.slice(0,-1)+'ies');            /* policy: policies (a plural in s or es already holds the typed word) */
  if(word.length>=3&&!word.endsWith('s')){forms.push(word+'s');if(/(x|z|ch|sh)$/.test(word))forms.push(word+'es');}      /* DOC-07: template: templates (a whole-word search must still find the plural of a typed singular) */
  return forms;
}
function wholeWord(value,at,length){const letter=/[\p{L}\p{N}]/u;return !letter.test(value.charAt(at-1))&&!letter.test(value.charAt(at+length));}
function findWord(lower,word,from){
  /* where the word or one of its forms comes first at or after ``from`` (the longer one at the same place), or null.  DOC-07: while D.whole is set (the first pass of a search) the typed word must be a whole word too. */
  let first=lower.indexOf(word,from);
  while(D.whole&&first>=0&&!wholeWord(lower,first,word.length))first=lower.indexOf(word,first+1);
  let best=first<0?null:{at:first,length:word.length};
  otherForms(word).forEach(form=>{
    let at=lower.indexOf(form,from);
    while(at>=0&&!wholeWord(lower,at,form.length))at=lower.indexOf(form,at+1);
    if(at>=0&&(!best||at<best.at||(at===best.at&&form.length>best.length)))best={at:at,length:form.length};
  });
  return best;
}
/* DOC-07: ranking.  The query is lower-cased and a short stop list is dropped (unless nothing would remain).  Every remaining word must be in the entry (its heading, its document's title or its text).
   A first pass matches whole words (with the plural forms); only when it finds nothing, a second pass matches anywhere in a word.  Each word scores by where it is found: the entry's own heading,
   then the document title (for a section), then the text; whole words score above parts of words.  The sum is the score, then how dense the word is in the text, then how many times it occurs; the index order breaks exact ties. */
const STOP_WORDS=new Set(['a','an','the','is','are','of','to','in','on','for','and','or','how','what','do','does','i','my','can','with']);
function queryWords(query){const all=terms(query);const kept=all.filter(word=>!STOP_WORDS.has(word));return kept.length?kept:all;}
function countWord(lower,word){let count=0,at=0,found=findWord(lower,word,at);while(found){count++;at=found.at+Math.max(found.length,1);found=findWord(lower,word,at);}return count;}
function scoreEntry(entry,words){
  const title=entry.title.toLowerCase(),docTitle=entry.docTitle.toLowerCase(),body=entry.body.toLowerCase();
  const tiers=D.whole?[100,30,10]:[40,12,4];
  let score=entry.kind==='doc'?5:0,count=0;
  for(const word of words){
    if(findWord(title,word,0))score+=tiers[0];
    else if(entry.kind!=='doc'&&findWord(docTitle,word,0))score+=tiers[1];
    else if(findWord(body,word,0))score+=tiers[2];
    else return null;
    count+=countWord(body,word);
  }
  return {entry:entry,score:score,count:count,density:count/(body.length+500)};      /* (a short section that mentions the word beats a huge one that mentions it more often) */
}
function rankHits(words){
  for(const whole of [true,false]){
    D.whole=whole;
    const hits=[];D.index.forEach((entry,at)=>{const hit=scoreEntry(entry,words);if(hit){hit.at=at;hits.push(hit);}});
    if(!hits.length&&whole)continue;
    const spread=new Map();      /* (how dense the words are in a whole document: a short document about a subject beats a long one that mentions it in passing) */
    D.index.forEach(entry=>{if(entry.kind==='sub')return;const lower=entry.body.toLowerCase(),at=spread.get(entry.doc)||{count:0,size:0};at.size+=lower.length;words.forEach(word=>{at.count+=countWord(lower,word);});spread.set(entry.doc,at);});
    hits.forEach(hit=>{const at=spread.get(hit.entry.doc);hit.wide=at.count/(at.size+2000);});
    return hits.sort((a,b)=>b.score-a.score||b.wide-a.wide||b.density-a.density||b.count-a.count||a.at-b.at).map(hit=>hit.entry);
  }
  return [];
}
function snippet(body,words){
  const lower=body.toLowerCase();let at=-1;
  for(const word of words){const found=findWord(lower,word,0);if(found&&(at<0||found.at<at))at=found.at;}
  if(at<0)return body.slice(0,120);
  const from=Math.max(0,at-50);return (from>0?'…':'')+body.slice(from,from+150)+(from+150<body.length?'…':'');
}
function marked(target,value,words){
  /* the value as text, with each searched word wrapped in a <mark>; built from pieces of the string, never from markup */
  const lower=value.toLowerCase();let position=0;
  while(position<value.length){
    let best=-1,length=0;
    words.forEach(word=>{const found=findWord(lower,word,position);if(found&&(best<0||found.at<best)){best=found.at;length=found.length;}});
    if(best<0){target.append(document.createTextNode(value.slice(position)));return;}
    if(best>position)target.append(document.createTextNode(value.slice(position,best)));
    target.append(el('mark','doc-hit',value.slice(best,best+length)));position=best+length;
  }
}
function drawResults(){
  const box=$('docs-results');
  const query=D.lastQuery;
  box.replaceChildren();
  if(!query){box.hidden=true;return;}
  const words=queryWords(query);
  const hits=rankHits(words);      /* (ranked before the cut to MAX_RESULTS) */
  const waiting=D.docs.filter(entry=>!D.loaded.has(entry.id)&&!D.failed.has(entry.id)).length;
  box.hidden=false;
  if(!hits.length)box.append(el('p','quiet','No document mentions that'+(waiting?' yet':'')+'. Try fewer or different words.'));
  else box.append(el('h3','results-title',hits.length+(hits.length===1?' match':' matches')+(hits.length>MAX_RESULTS?' (the first '+MAX_RESULTS+' are shown)':'')));
  hits.slice(0,MAX_RESULTS).forEach(entry=>{
    const link=el('a','');link.setAttribute('href','#'+entry.doc+(entry.section?'/'+entry.section:''));
    const head=el('strong','');marked(head,entry.label,words);
    const detail=el('span','');marked(detail,snippet(entry.body,words),words);
    link.append(head,detail);link.addEventListener('click',()=>{D.markWords=words;D.markDoc=entry.doc;closeSearch(false);if(entry.doc===D.current)redrawMarks();});box.append(link);
  });
  if(waiting)box.append(el('p','quiet','Still reading '+waiting+(waiting===1?' document':' documents')+' to search its text.'));
  else if(D.failed.size)box.append(el('p','quiet',D.failed.size+(D.failed.size===1?' document':' documents')+' could not be read, so '+(D.failed.size===1?'it is':'they are')+' searched by title only.'));
}
function runSearch(){
  const input=$('docs-search');
  D.lastQuery=(input.value||'').trim();
  drawResults();
  if(!D.lastQuery){clearMarks();return;}
  const query=D.lastQuery;
  readAll().then(()=>{if(D.lastQuery===query){buildIndex();drawResults();}});
}
function closeSearch(clear){
  const box=$('docs-results');box.hidden=true;box.replaceChildren();
  if(clear){$('docs-search').value='';clearMarks();}
  D.lastQuery='';
}
function focusSearch(){const input=$('docs-search');if(input&&typeof input.focus==='function'){input.focus();if(typeof input.select==='function')input.select();}}
function typing(target){const tag=target&&target.tagName?String(target.tagName).toLowerCase():'';return tag==='input'||tag==='textarea'||tag==='select'||!!(target&&target.isContentEditable);}
function onKey(event){
  if(!event)return;
  const key=event.key;
  if((key==='k'||key==='K')&&(event.ctrlKey||event.metaKey)){if(typeof event.preventDefault==='function')event.preventDefault();focusSearch();return;}
  if(key==='/'&&!event.ctrlKey&&!event.metaKey&&!event.altKey&&!typing(event.target)){if(typeof event.preventDefault==='function')event.preventDefault();focusSearch();return;}
  if(key==='Escape'){const box=$('docs-results');if(box&&(!box.hidden||D.markWords.length)){if(typeof event.preventDefault==='function')event.preventDefault();closeSearch(true);}}
}

/* FC-37.6c1 (D-113): load() runs at the start and again at each Refresh.  The newest call wins (D.seq: an older answer that arrives later is dropped).  It reads the index and the open document; an answer
   equal to the one on the page changes nothing on it; a changed answer is redrawn with the open document kept when it still exists (and the documents kept so far are dropped, to be read again when needed);
   a failed reload keeps what is shown and says that it is from earlier. */
async function load(){
  const mine=++D.seq;let index=null;let fresh=null;let raw='';let front='';
  try{
    index=await get('/api/v1/docs');
    const docs=cleanIndex(index);
    const open=docs.some(item=>item.id===D.current)?D.current:(pick(docs).doc||{}).id;
    if(open){try{fresh=cleanDoc(await get('/api/v1/docs/'+encodeURIComponent(open)),open);}catch(error){fresh=null;}}
    raw=JSON.stringify([index,fresh]);
  }catch(error){index=null;front=error&&error.notController?error.message:'';}
  if(mine!==D.seq)return;
  const docs=cleanIndex(index);
  if(!docs.length||(D.docs.length&&!fresh)){
    if(D.docs.length){$('docs-state').textContent='The documents could not be refreshed. What is shown is from earlier. Select Refresh to try again.';return;}
    $('docs-unavailable').hidden=false;$('docs-state').textContent=front||'The documents could not be loaded.';
    const article=$('docs-article');article.replaceChildren(el('h2','','The documents are not available'),el('p','quiet','Select Refresh to try again.'));
    return;
  }
  const first=!D.docs.length;
  $('docs-unavailable').hidden=true;
  if(!first&&raw===D.raw){if($('docs-state').textContent!=='')$('docs-state').textContent='';return;}
  D.raw=raw;D.docs=docs;
  D.loaded=new Map();D.failed=new Set();D.pending=new Map();D.reading=null;
  if(fresh)D.loaded.set(fresh.id,fresh);
  buildIndex();
  await show(true);
  if(D.lastQuery&&mine===D.seq)runSearch();
  $('docs-state').textContent=first&&!fresh&&!D.loaded.has(D.current)?UNREAD:'';      /* (show() tries a document that was not read once more) */
}

/* ---- FC-40.1c4a: Sync.  The button is offered only to a session that may send docs.sync (the controller decides again on every request); the answer is one line.
   FC-40.1c4b: when documents were refused, the sentence ends with a link that opens the log of that run (read from the controller; written with textContent only). ---- */
function syncWords(result){
  const count=value=>Number.isFinite(value)&&value>0?Math.floor(value):0;
  if(!result||typeof result!=='object')return 'The sync did not answer clearly, so it is not known what was loaded. Select Refresh, then try Sync again.';
  if(result.status==='refused')return 'Nothing was loaded: '+(typeof result.message==='string'&&result.message?result.message:'the controller refused the documents directory.');
  const loaded=count(result.loaded),unchanged=count(result.unchanged),withdrawn=count(result.withdrawn),refused=count(result.refused);
  const extra=[];if(unchanged)extra.push(unchanged+' unchanged');if(withdrawn)extra.push(withdrawn+' withdrawn');
  const head=loaded+(loaded===1?' document':' documents')+' loaded'+(extra.length?' ('+extra.join(', ')+')':'')+'.';
  if(!refused)return head;
  return head+' '+(refused===1?'1 document was not loaded because of a problem.':refused+' documents were not loaded because of problems.')+' ';
}
function syncRefused(result){return !!result&&typeof result==='object'&&result.status!=='refused'&&Number.isFinite(result.refused)&&result.refused>0;}
function logCell(label,value){const cell=el('td',null,value);cell.setAttribute('data-label',label);return cell;}
async function showSyncLog(){
  const box=$('docs-sync-log');if(!box)return;
  box.hidden=false;box.replaceChildren(el('p','empty','Loading the sync log…'));
  let answer=null;
  try{answer=await get('/api/v1/docs-sync/last');}
  catch(error){box.replaceChildren(el('p','error',error&&error.notController?error.message:'The sync log could not be read. Your sign-in may not allow it, or the controller did not answer. Select Sync again or try later.'));return;}
  const run=answer&&typeof answer==='object'?answer.run:null;
  if(!run||typeof run!=='object'){box.replaceChildren(el('p','empty','No sync has run yet, so there is no log.'));return;}
  const items=Array.isArray(run.items)?run.items:[];
  const head=el('h2',null,'Last sync log');
  const when=el('p','quiet','Finished '+shownTime(run.finished_at)+' by '+text(run.actor)+': '+(Number(run.loaded)||0)+' loaded, '+(Number(run.refused)||0)+' refused, '+(Number(run.withdrawn)||0)+' withdrawn, '+(Number(run.unchanged)||0)+' unchanged.');
  const close=el('button','secondary','Hide the log');close.type='button';close.addEventListener('click',()=>{box.hidden=true;});
  if(!items.length){box.replaceChildren(head,when,el('p','empty','The run recorded nothing to report.'),close);return;}
  const table=el('table');table.setAttribute('aria-label','Last sync log');
  const headRow=el('tr');for(const name of ['File','Line','Rule','What happened'])headRow.appendChild(el('th',null,name)).setAttribute('scope','col');
  table.appendChild(el('thead')).appendChild(headRow);
  const body=el('tbody');
  for(const item of items){
    if(!item||typeof item!=='object')continue;
    const row=el('tr');
    row.appendChild(logCell('File',text(item.file)));row.appendChild(logCell('Line',Number.isFinite(item.line)&&item.line>0?item.line:''));
    row.appendChild(logCell('Rule',text(item.rule)));row.appendChild(logCell('What happened',text(item.message)));
    body.appendChild(row);
  }
  table.appendChild(body);
  const wrap=el('div','table-wrap');wrap.appendChild(table);
  box.replaceChildren(head,when,wrap,close);
}
function offerSync(){
  const button=$('docs-sync');if(!button)return;
  const door=window.ForgeShell;
  button.hidden=!(door&&typeof door.allowed==='function'&&door.allowed('docs.sync'));
}
function appendLogLink(note){const open=el('a',null,'See the sync log.');open.href='#docs-sync-log';open.setAttribute('role','button');open.addEventListener('click',event=>{event.preventDefault();showSyncLog();});note.appendChild(open);}
/* FC-40.1h2: a person who may sync is told on page load when the last run refused files (read once; silent on any error, a refusal of the read, no run, or nothing refused; never over a note already shown). */
let lastRunRead=false;
async function noteLastRefusal(){
  const note=$('docs-sync-note'),door=window.ForgeShell;
  if(lastRunRead||!note||!door||typeof door.allowed!=='function'||!door.allowed('docs.sync'))return;
  lastRunRead=true;
  let answer=null;
  try{answer=await get('/api/v1/docs-sync/last');}catch(error){return;}
  const run=answer&&typeof answer==='object'?answer.run:null;
  const refused=run&&typeof run==='object'?Math.floor(Number(run.refused)):0;
  if(!(refused>0)||note.textContent)return;
  note.textContent='The last sync on '+shownTime(run.finished_at)+' did not load '+refused+(refused===1?' document':' documents')+' because of problems. ';
  appendLogLink(note);
}
async function runSync(){
  const button=$('docs-sync'),note=$('docs-sync-note'),door=window.ForgeShell;
  if(!button||!note||button.disabled||!door||!door.act)return;
  button.disabled=true;note.textContent='Loading the documents directory…';
  let line='',link=false;
  try{
    const reading=await door.act.readPrecondition('docs.sync','documents');
    const sent=await door.act.sendIntent(door.act.buildEnvelope('docs.sync','documents',{},reading.precondition_digest,door.act.randomKey()));
    if(sent.body&&sent.body.idempotent_replay===true)line=text(sent.body.message)||'The controller answered from an earlier request. Select Refresh, then try Sync again.';
    else if(sent.status===200&&sent.body&&sent.body.outcome==='SUCCEEDED'){line=syncWords(sent.body.result);link=syncRefused(sent.body.result);}
    else if(sent.body&&sent.body.not_controller===true)line=text(sent.body.message);      /* (R22: a proxy in front refused it, in the words of theme.js) */
    else if(sent.status===401||sent.status===403)line='The sync was not allowed for this sign-in, so nothing was loaded. Sign in again or ask an administrator.';
    else if(sent.status===400&&sent.body&&typeof sent.body.message==='string'&&sent.body.message)line='The sync did not run, so nothing was loaded. '+sent.body.message;
    else line='The sync did not run (status '+sent.status+'), so nothing was loaded. Ask an administrator to check the controller.';
  }catch(error){line=error&&error.notController?error.message:door.act.unknownWords?door.act.unknownWords(error,'The controller did not answer, so it is not known whether the sync ran. Select Refresh, then try Sync again.'):'The controller did not answer. Try Sync again.';}
  note.textContent=line;
  if(link)appendLogLink(note);
  button.disabled=false;
  load();      /* (the index is read again, as Refresh does) */
}

/* ---- FC-40.1d3b: Upload.  The button is offered only to a session that may send docs.add.  One Markdown file goes to POST /api/v1/docs (the text is the body, the path is the percent-encoded
   X-ForgeCommand-Document-Path header); the controller decides everything again.  The answer is one line; when documents were refused the line ends with the link that opens the log. ---- */
const UPLOAD_MAX=524288,PATH_MAX=395;
function uploadWords(result){
  if(!result||typeof result!=='object')return 'The controller did not answer clearly, so it is not known whether the document was added. Select Refresh to see.';
  const message=typeof result.message==='string'&&result.message?result.message:'';
  if(result.status==='refused')return 'The document was not added: '+(message||'the controller refused it.')+' ';
  const refused=Number.isFinite(result.refused)&&result.refused>0?Math.floor(result.refused):0;
  const loaded=Number.isFinite(result.loaded)&&result.loaded>0?Math.floor(result.loaded):0;
  if(refused)return (refused===1?'1 document was not loaded because of a problem.':refused+' documents were not loaded because of problems.')+' ';
  if(!loaded)return 'The document was already up to date, so nothing changed.';
  return loaded+(loaded===1?' document':' documents')+' loaded.';
}
function offerUpload(){
  const button=$('docs-upload');
  const door=window.ForgeShell;
  const may=!!(door&&typeof door.allowed==='function'&&door.allowed('docs.add'));
  if(!may){if(button)button.remove();closeUpload();return;}
  if(button)return;
  const tools=document.querySelector('.topbar-tools');if(!tools)return;
  const made=el('button','secondary','Upload');made.type='button';made.setAttribute('id','docs-upload');
  made.addEventListener('click',openUpload);
  const sync=$('docs-sync');if(sync&&sync.parentNode===tools)tools.insertBefore(made,sync);else tools.insertBefore(made,tools.firstChild);
}
function closeUpload(){
  const sheet=$('docs-upload-sheet');if(!sheet)return;
  const door=window.ForgeShell;if(door&&door.modal)door.modal.close(sheet);
  sheet.remove();
  const button=$('docs-upload');if(button&&typeof button.focus==='function')button.focus();
}
function openUpload(){
  if($('docs-upload-sheet'))return;
  const door=window.ForgeShell,main=$('main');if(!main||!door)return;
  const sheet=el('section','sheet');sheet.setAttribute('id','docs-upload-sheet');sheet.setAttribute('role','dialog');sheet.setAttribute('aria-labelledby','docs-upload-title');sheet.tabIndex=-1;
  const title=el('h3',null,'Upload a document');title.setAttribute('id','docs-upload-title');title.tabIndex=-1;
  const intro=el('p','quiet','Choose one Markdown file (.md, up to 512 KB). The controller checks it with the same rules as a sync and says what it did.');
  const pick=el('input');pick.type='file';pick.accept='.md,text/markdown';pick.setAttribute('id','docs-upload-file');
  const pickLabel=el('label',null,'Markdown file');pickLabel.setAttribute('for','docs-upload-file');
  const field=el('input');field.type='text';field.setAttribute('id','docs-upload-path');field.maxLength=PATH_MAX;field.autocomplete='off';field.spellcheck=false;
  const fieldLabel=el('label',null,'Path in the documents folder');fieldLabel.setAttribute('for','docs-upload-path');
  const error=el('p','error','');error.setAttribute('id','docs-upload-error');error.setAttribute('role','alert');error.hidden=true;
  const go=el('button','','Upload');go.type='button';go.setAttribute('id','docs-upload-go');
  const cancel=el('button','secondary','Cancel');cancel.type='button';
  const buttons=el('div','buttons');buttons.appendChild(go);buttons.appendChild(cancel);
  pick.addEventListener('change',()=>{const file=pick.files&&pick.files[0];if(file&&(!field.value||field.dataset.auto==='1')){field.value=file.name;field.dataset.auto='1';}});      /* (the path follows the file name until the person edits it) */
  field.addEventListener('input',()=>{field.dataset.auto='0';});
  cancel.addEventListener('click',closeUpload);
  sheet.addEventListener('keydown',event=>{if(event.key==='Escape'){event.preventDefault();if(!cancel.disabled)closeUpload();}});      /* (as Cancel: not while the file is being sent) */
  go.addEventListener('click',()=>runUpload(pick,field,error,go,cancel));
  sheet.append(title,intro,pickLabel,pick,fieldLabel,field,error,buttons);
  main.prepend(sheet);
  if(door.modal)door.modal.open(sheet,closeUpload);
  title.focus();
}
const BOOKKEEPING=['run','refused','loaded','unchanged','shipped','log-truncated','ignored','mounted','superseded','kept','withdrawn'];
function uploadFindings(result){
  /* The controller's lint findings for a refused upload: its own sentence, then up to five "Line N: message" lines (the rest are counted).  Built from text only. */
  if(!result||typeof result!=='object'||!Array.isArray(result.log))return null;
  const refused=result.status==='refused'||(Number.isFinite(result.refused)&&result.refused>0);
  if(!refused)return null;
  const found=result.log.filter(item=>item&&typeof item==='object'&&typeof item.message==='string'&&item.message&&BOOKKEEPING.indexOf(item.rule)<0);
  if(!found.length)return null;
  const sentence=typeof result.message==='string'&&result.message?result.message:'The document was not added because of a problem.';
  const lines=found.slice(0,5).map(item=>(Number.isFinite(item.line)&&item.line>0?'Line '+Math.floor(item.line)+': ':'')+item.message);
  if(found.length>5)lines.push('and '+(found.length-5)+MORE);
  return sentence+'\n'+lines.join('\n');
}
const MORE=' more. ';
function uploadProblem(error,words){
  error.textContent=words;error.hidden=false;
  if(!words.endsWith(MORE))return;
  /* the rest are in the sync log, which is on the page behind this window: the link closes the window first */
  const open=el('a',null,'Close this window and see the sync log.');open.href='#docs-sync-log';open.setAttribute('role','button');
  open.addEventListener('click',event=>{event.preventDefault();closeUpload();showSyncLog();});error.appendChild(open);
}
async function runUpload(pick,field,error,go,cancel){
  const door=window.ForgeShell,note=$('docs-sync-note');
  if(!door||!door.net||go.disabled||!note)return;
  error.hidden=true;
  const file=pick.files&&pick.files[0],path=field.value.trim();
  if(!file){uploadProblem(error,'Choose a Markdown file first.');return;}
  if(!/\.md$/.test(path)||path.length>PATH_MAX){uploadProblem(error,'The path must end in .md and be at most '+PATH_MAX+' characters.');return;}
  if(file.size>UPLOAD_MAX){uploadProblem(error,'That file is larger than 512 KB, so it was not sent. Split it into smaller documents.');return;}
  go.disabled=true;cancel.disabled=true;note.textContent='Uploading '+path+'…';
  let line='',link=false;
  try{
    const body=await file.text();
    const headers=door.headers?door.headers({'Content-Type':'text/markdown; charset=utf-8','X-ForgeCommand-Document-Path':path.split('/').map(encodeURIComponent).join('/')}):{};
    const response=await door.net.request('intent','/api/v1/docs',{method:'POST',credentials:'omit',cache:'no-store',headers:headers,body:body});
    let result=null;try{result=await response.json();}catch(failure){result=null;}
    const findings=response.status===200||response.status===422?uploadFindings(result):null;
    if(findings){uploadProblem(error,findings);note.textContent='';go.disabled=false;cancel.disabled=false;return;}
    if(response.status===200||response.status===422){
      line=uploadWords(result);
      link=!!result&&typeof result==='object'&&(Number.isFinite(result.refused)&&result.refused>0||result.status==='refused');
    }
    else if(response.notController&&result&&result.message)line=result.message;      /* (R22: a proxy in front refused it, in the words of theme.js) */
    else if(response.status===401||response.status===403)line='Uploading was not allowed for this sign-in, so nothing was added. Sign in again or ask an administrator.';
    else if(response.status===413)line='The file is larger than 512 KB, so nothing was added. Split it into smaller documents.';
    else if(response.status===429||response.status===503)line='The controller is busy or short of disk space, so nothing was added. Try again in a moment.';
    else if(response.status===400&&result&&typeof result.message==='string'&&result.message){uploadProblem(error,result.message);note.textContent='';go.disabled=false;cancel.disabled=false;return;}
    else line='The upload did not run (status '+response.status+'), so nothing was added. Check the path and the file, then try again.';
  }catch(failure){line=door.act&&door.act.unknownWords?door.act.unknownWords(failure,'The controller did not answer, so it is not known whether the document was added. Select Refresh to see.'):'The controller did not answer. Select Refresh to see.';}
  closeUpload();
  note.textContent=line;
  if(link)appendLogLink(note);
  load();
}

/* ---- FC-40.1d3a: Remove.  Offered beside the open document to a session that may send docs.remove, for a document the viewer authored (the stored author is the signing-in person's id, as the session
   reports it) or any document for an administrator (a mounted one too: the controller refuses while its file is still in the mount); never for a shipped one, and for a member never a mounted one.  The controller decides again: a refusal comes back as a completed intent whose message is shown as given. ---- */
function removeWords(result,entry){
  if(!result||typeof result!=='object')return 'The controller did not answer clearly, so it is not known whether the document was removed. Select Refresh to see.';
  if(result.status==='refused')return typeof result.message==='string'&&result.message?(entry&&entry.title?result.message.split(entry.id).join(entry.title):result.message):'The controller refused to remove the document, so nothing was removed.';
  return 'The document was removed. Its history is kept.';
}
function mayRemove(entry){
  const door=window.ForgeShell;
  if(!entry||entry.origin==='shipped'||!door||typeof door.allowed!=='function'||!door.allowed('docs.remove'))return false;
  const session=typeof door.session==='function'?door.session():null;
  if(session&&session.admin===true)return true;
  if(entry.origin==='mounted')return false;
  return !!(session&&typeof session.principal_id==='string'&&entry.author&&entry.author===session.principal_id);
}
function removeNeedsAdminSession(entry){
  const door=window.ForgeShell,session=door&&typeof door.session==='function'?door.session():null;
  return !!(entry&&entry.origin==='mounted'&&session&&session.admin!==true);
}
function drawRemove(){
  const old=$('docs-remove-box');if(old)old.remove();
  const article=$('docs-article'),entry=D.docs.find(item=>item.id===D.current);
  if(!article||!entry||D.drawn!==entry.id)return;
  const box=el('div','');box.setAttribute('id','docs-remove-box');
  if(!mayRemove(entry)){
    const door=window.ForgeShell;
    if(removeNeedsAdminSession(entry)&&door&&typeof door.allowed==='function'&&door.allowed('docs.remove')){
      box.appendChild(el('p','quiet','Removing a mounted document needs an administrator in the admin session, and only once its file is gone from the mounted folder.'));
      const title=$('docs-title');if(title&&title.parentNode===article)title.after(box);else article.prepend(box);
    }
    return;
  }
  const ask=el('button','secondary','Remove');ask.type='button';ask.setAttribute('id','docs-remove');
  ask.addEventListener('click',()=>askRemove(entry,box));
  box.appendChild(ask);
  const title=$('docs-title');
  if(title&&title.parentNode===article)title.after(box);else article.prepend(box);
}
function askRemove(entry,box){
  const sure=el('button','','Remove it');sure.type='button';
  const keep=el('button','secondary','Keep it');keep.type='button';
  keep.addEventListener('click',drawRemove);
  sure.addEventListener('click',()=>runRemove(entry,sure,keep));
  const words=el('p','quiet','Remove '+entry.title+'? It stops being shown; its history is kept. An administrator can bring it back by uploading it again.');
  words.setAttribute('role','alert');
  box.replaceChildren(words,sure,keep);
  if(typeof keep.focus==='function')keep.focus();
}
async function runRemove(entry,sure,keep){
  const note=$('docs-sync-note'),door=window.ForgeShell;
  if(!note||sure.disabled||!door||!door.act)return;
  sure.disabled=true;keep.disabled=true;note.textContent='Removing '+entry.title+'…';
  let line='',done=false;
  try{
    const reading=await door.act.readPrecondition('docs.remove',entry.id);
    const sent=await door.act.sendIntent(door.act.buildEnvelope('docs.remove',entry.id,{},reading.precondition_digest,door.act.randomKey()));
    if(sent.body&&sent.body.idempotent_replay===true)line=text(sent.body.message)||'The controller answered from an earlier request. Select Refresh to see the current documents.';
    else if(sent.status===200&&sent.body&&sent.body.outcome==='SUCCEEDED'){line=removeWords(sent.body.result,entry);done=!(sent.body.result&&sent.body.result.status==='refused');}
    else if(sent.body&&sent.body.not_controller===true)line=text(sent.body.message);      /* (R22: a proxy in front refused it, in the words of theme.js) */
    else if(sent.status===401||sent.status===403)line='Removing was not allowed for this sign-in, so nothing was removed. Sign in again or ask an administrator.';
    else line='The removal did not run (status '+sent.status+'), so nothing was removed. Try again in a moment.';
  }catch(error){line=error&&error.notController?error.message:door.act.unknownWords?door.act.unknownWords(error,'The controller did not answer, so it is not known whether the document was removed. Select Refresh to see.'):'The controller did not answer. Select Refresh to see.';}
  note.textContent=line;
  if(done){D.current='';location.hash='';}
  drawRemove();
  load();
}

function wire(){
  const input=$('docs-search');
  if(input){input.addEventListener('input',runSearch);}
  if(typeof document.addEventListener==='function')document.addEventListener('keydown',onKey);
  if(typeof window.addEventListener==='function')window.addEventListener('hashchange',show);
  if(typeof window.addEventListener==='function')window.addEventListener('scroll',onScroll);
  const refresh=$('refresh');if(refresh)refresh.addEventListener('click',()=>{load();});      /* (the shell binds the same button for the safety bar) */
  const sync=$('docs-sync');if(sync)sync.addEventListener('click',runSync);
  if(window.ForgeShell&&typeof window.ForgeShell.onHealth==='function')window.ForgeShell.onHealth(()=>{offerSync();offerUpload();drawRemove();noteLastRefusal();});      /* (the session arrives with the shell's first cycle) */
  offerSync();offerUpload();noteLastRefusal();
  load();
}
wire();
window.ForgeDocs={parseHash:parseHash,search:runSearch};
})();
