'use strict';
/* FC-31.0 (D-087): the sidebar every page but sign-in carries.  The page's HTML holds the sidebar (the brand, the pages, "Your projects", the person and Sign out); this script gives it life:
     - the person at the bottom (name and role, or a plain label for an access token) and Sign out, from the session the safety bar script (shell.js) already reads;
     - "Your projects": the work projects of the reader (GET /api/v1/work-projects), each with an icon and a word for its state and a badge when decisions are waiting;
   (The menu button that opens the sidebar over the page on a narrow screen is in shell.js, so a phone can still move between pages if this script does not load.)
   - FC-32.1a (D-092): each project row has a "more" button (and the same menu on right-click) with what the person's role allows: Rename, Share, Archive or Unarchive, Delete, and Recover for a project
     under "Recently deleted".  Archived projects sit under a collapsed "Archived" heading.  Every action is an intent sent with its precondition digest and a key of its own, after the person confirmed it;
     the sharing window is also opened by the Share button of the Work page's header (window.ForgeSidebar.share).
   - FC-32.1b (D-093): the person's own folders.  Each folder is a collapsible section between the live projects and "Archived"; a project in a folder is shown there and not again in the list.  "Move to folder..."
     and "Remove from folder" are in every project's menu (folders are personal, so every role has them), "New folder" follows the live projects, and a folder's own menu renames or deletes it.  The folders are read
     with GET /api/v1/ui-layouts?page=sidebar-folders and saved with ui.layout.save and the version last read; when another window saved first, the saved folders are read again and the person is told so.
   - FC-32.1d: the "Your projects" heading is a button that collapses and expands the whole list (the projects, "New folder", the folders, "Archived" and "Recently deleted").  Collapsed, it shows a badge
     with how many projects have decisions waiting.  The choice is kept per person as projects_open in the folders document (saved with the folders, the same debounce and version); when the folders cannot be
     read or saved the button still works, for this page only.
   Nothing here decides anything: the controller judges every read and the sign-out again.  Names come from the controller and are always set as text, never as markup.  A failed read says so in
   plain words and is tried again; it is never a blank list. */
(function(){
const $=id=>document.getElementById(id);
const SHOWN=10;                    /* the newest projects listed in the sidebar */
const LISTED=50;                   /* FC-32.1a: how many are read, so archived ones are not crowded out by the newest ten */
const ARCHIVED_SHOWN=20,DELETED_SHOWN=20;
const REREAD_EVERY=10;             /* the list is read again every tenth refresh of the safety bar (about every 80 seconds) */
const FOLDER_SAVE_AFTER=700;       /* FC-32.1b: milliseconds a folder opened or closed waits before it is saved, so a few clicks make one save */
const FOLDER_NAME_MAX=60;
const FOLDERS_STALE='Your folders changed in another window; they were reloaded.';
const TOO_MANY='You can keep at most 30 folders. Delete a folder first; nothing was changed.';
const GONE='That folder is not there any more, so nothing was changed. Look at the sidebar.';
const N={loading:false,loaded:false,sawOut:false,ticks:0,signingOut:false,list:[],more:false,deleted:[],archivedOpen:false,deletedOpen:false,menu:null,sheet:null,busy:false,held:false,renaming:false,blocks:new Map(),
  folders:[],folderVersion:0,foldersKnown:false,folderTimer:null,folderQueue:Promise.resolve(),openWanted:{},projectsOpen:null,projectsWanted:undefined};
const NS='http'+'://www.w3.org/2000/svg';      /* (the SVG namespace is an identifier, not an address: nothing is ever requested from it; written in two pieces so the no-outside-address check stays simple) */
const PATHS={   /* lucide-style paths (ISC; see THIRD-PARTY-NOTICES.md), 24 x 24, stroke 2 */
  checkcircle:['circle:cx=12,cy=12,r=10','path:d=m9 12 2 2 4-4'],
  check:['path:d=M20 6 9 17l-5-5'],
  exclaim:['circle:cx=12,cy=12,r=10','path:d=M12 7v6M12 17h.01'],
  square:['rect:x=5,y=5,width=14,height=14,rx=2'],
  folder:['path:d=M4 20h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.7-.9l-.8-1.2A2 2 0 0 0 7.9 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2z'],
  xcircle:['circle:cx=12,cy=12,r=10','path:d=m15 9-6 6M9 9l6 6'],
  info:['circle:cx=12,cy=12,r=10','path:d=M12 16v-4M12 8h.01'],
  pause:['rect:x=6,y=4,width=4,height=16,rx=1','rect:x=14,y=4,width=4,height=16,rx=1']
};
const MORE='\u22ef';               /* the three dots of the "more" button */
/* a project's state in words, with the shape (icon) and the status color that go with it; a project with decisions waiting says so first */
const STATES={
  ACTIVE:{word:'Active',icon:'checkcircle',tone:'ok'},
  COMPLETED:{word:'Completed',icon:'check',tone:'neutral'},
  ENDED:{word:'Ended',icon:'square',tone:'neutral'},
  ARCHIVED:{word:'Archived',icon:'folder',tone:'neutral'},
  DELETED:{word:'Deleted',icon:'xcircle',tone:'neutral'}
};
function make(tag,className,value){const node=document.createElement(tag);if(className)node.className=className;if(value!==undefined&&value!==null)node.textContent=String(value);return node;}
function icon(name,size){
  const spec=PATHS[name]||PATHS.info;
  if(typeof document.createElementNS!=='function'){const plain=make('span','ic');plain.setAttribute('aria-hidden','true');return plain;}
  const drawing=document.createElementNS(NS,'svg');
  [['class','ic'],['width',String(size)],['height',String(size)],['viewBox','0 0 24 24'],['fill','none'],['stroke','currentColor'],['stroke-width','2'],['stroke-linecap','round'],['stroke-linejoin','round'],['aria-hidden','true'],['focusable','false']]
    .forEach(([key,value])=>drawing.setAttribute(key,value));
  spec.forEach(item=>{
    const at=item.indexOf(':');const part=document.createElementNS(NS,item.slice(0,at));
    item.slice(at+1).split(/,(?=[a-z]+=)/).forEach(pair=>{const cut=pair.indexOf('=');part.setAttribute(pair.slice(0,cut),pair.slice(cut+1));});
    drawing.append(part);
  });
  return drawing;
}

/* ---- the person and Sign out ---- */
/* FC-37.1 (U1): true when the controller has said this address has no sign-in (the read-only listener), or that the reader is not signed in.  Either way the sidebar says "Sign in to see your projects."
   and asks for nothing: there is nothing to retry. */
function signedOutHere(){
  const shell=window.ForgeShell;
  if(!shell)return false;
  if(typeof shell.signedIn==='function'&&shell.signedIn()===false)return true;
  return typeof shell.signInFree==='function'&&shell.signInFree()===true;
}
/* FC-37.6c2 (D-113): true while the controller answers the health read 403: the sign-in is known but may not see this, which is not the same as being signed out. */
function notAllowed(){const shell=window.ForgeShell;return !!(shell&&typeof shell.notAllowed==='function'&&shell.notAllowed()===true);}
function renderUser(){
  const name=$('nav-user-name'),role=$('nav-user-role'),out=$('nav-sign-out');if(!name||!role)return;
  const shell=window.ForgeShell;const session=shell&&typeof shell.session==='function'?shell.session():null;
  if(!session){
    const signedOut=signedOutHere();
    const refused=signedOut&&notAllowed();
    name.textContent=refused?'Not allowed here':signedOut?'Not signed in':'Waiting for the controller';
    role.textContent=refused?'This sign-in may not see this. Ask an administrator.':signedOut?'Sign in to see your projects.':'Your name shows here once it answers.';
    if(out)out.hidden=true;
    return;
  }
  const account=session.account&&typeof session.account==='object'?session.account:null;
  if(account&&account.name){
    name.textContent=String(account.name);
    role.textContent=account.role==='admin'?'Administrator':'Operator';
  }else{
    name.textContent=(typeof session.device==='string'&&session.device)?session.device:String(session.principal_id||'Signed in');
    role.textContent='Access token';
  }
  const kind=session.sign_in&&session.sign_in.kind;
  if(out)out.hidden=!(kind==='password'||kind==='oidc');   /* an access token has no sign-out: an administrator revokes it */
}
function forget(){
  try{window.sessionStorage.removeItem('forgecommand.token');}catch(error){}
  try{window.localStorage.removeItem('forgecommand.token');}catch(error){}
  forgetDraft();
}
function forgetDraft(){
  try{window.localStorage.removeItem('forgecommand.new-project-draft');}catch(error){}      /* FC-31.5 (R2): the Work page's unsent words go with an explicit sign-out, and (ECO-D-617) when the session is refused; the same key as dashboard.js DRAFT_KEY, a test pins that they agree */
}
async function signOut(){
  const button=$('nav-sign-out');if(!button||N.signingOut)return;
  N.signingOut=true;button.disabled=true;
  const shell=window.ForgeShell;
  try{
    const headers=shell&&typeof shell.headers==='function'?shell.headers({'Content-Type':'application/json'}):{'Content-Type':'application/json'};
    const init={method:'POST',credentials:'omit',cache:'no-store',headers:headers,body:'{}'};
    const reader=window.ForgeAnswer&&window.ForgeAnswer.read;
    const response=await(shell&&shell.net?shell.net.request('credential','/api/v1/sign-out',init):fetch('/api/v1/sign-out',init).then(answer=>reader?reader('/api/v1/sign-out',init,answer):answer));      /* (FC-37.1: within the credential deadline; on expiry the catch below says it could not be confirmed) */
    if(response.status===200||(response.status===401&&!response.notController)){forget();try{window.location.assign('/sign-in');}catch(error){}return;}      /* (R22: a 401 from a proxy in front says nothing about the sign-in, so it is kept) */
    if(response.notController){let body={};try{body=await response.json();}catch(error){body={};}say(body.message||'The controller did not sign you out. Try again.');return;}
    say('The controller did not sign you out. Try again.');
  }catch(error){say(error&&error.timedOut?error.message:'The controller did not answer, so it is not known whether you are signed out. Try again.');}
  finally{N.signingOut=false;button.disabled=false;}
}
function say(message){const target=$('bar-message');if(target)target.textContent=message;}

/* ---- "Your projects" ---- */
function note(message,level){
  const box=$('nav-project-list');if(!box)return;
  N.blocks=new Map();      /* FC-37.6b: nothing drawn before is trusted after a note */
  if(held()){N.held=true;return;}
  const same=box.children&&box.children.length===1?box.children[0]:null;      /* (the same line again, as a failed read is every tick: left as it is, so it is not announced again) */
  if(same&&same.className==='proj-note'&&same.textContent===String(message)&&(same.getAttribute('data-level')||'')===(level||''))return;
  const line=make('p','proj-note',message);if(level)line.setAttribute('data-level',level);
  put(box,[line]);
}
/* FC-37.6b: the list is not touched while the person is busy in it (a menu, a rename or a window open); the change waits (N.held) and is read once when the last of them closes */
function held(){return !!N.menu||N.renaming||!!(N.sheet&&!N.sheet.box.hidden);}
function release(){if(N.held&&!held()){N.held=false;loadProjects(true);}}
function put(box,nodes){
  const shell=window.ForgeShell;
  if(shell&&typeof shell.place==='function')shell.place(box,nodes,['nav-project-list','nav-projects-toggle','main']);      /* (a hand-made test page has no helper) */
  else box.replaceChildren(...nodes);
}
function projectRow(item){
  const id=String(item.work_project_id||'');
  const waiting=Number(item.pending_decisions)>0?Math.floor(Number(item.pending_decisions)):0;
  const known=STATES[item.state];
  let word=known?known.word:'Unknown state',shape=known?known.icon:'info',tone=known?known.tone:'neutral';
  if(item.paused===true&&item.state==='ACTIVE'){word='Paused';shape='pause';tone='warn';}   /* FC-31.2: a paused project says so, in a word and a mark */
  if(waiting){word='Waiting for you';shape='exclaim';tone='warn';}   /* a decision waiting is said first, whatever the project's state (a paused project can still have one) */
  const link=make('a','proj');link.setAttribute('href','/work/'+encodeURIComponent(id));link.setAttribute('title',word);link.setAttribute('data-focus-key','link:'+id);   /* FC-31.1: one project on the Work page, named by the address path */
  let here='';try{here=String((window.location&&window.location.pathname)||'');}catch(error){here='';}
  if(here==='/work/'+id)link.setAttribute('aria-current','page');
  const mark=make('span','proj-state proj-state-'+tone);mark.append(icon(shape,14));
  link.append(mark,make('span','visually-hidden',word+': '),make('span','label',item.name||'Untitled project'));
  if(Number(item.member_count)>1)link.append(make('span','proj-shared','Shared'));   /* FC-32.1a: more than one member */
  if(waiting){
    const badge=make('span','badge');badge.append(make('span','',waiting),make('span','visually-hidden',waiting===1?' decision waiting':' decisions waiting'));
    link.append(badge);
  }
  link.dataset.project=id;link.dataset.waiting=String(waiting);
  const row=make('div','proj-row');row.dataset.project=id;row.append(link);
  addMenu(row,item);
  return row;
}
/* FC-31.2: the badge and the row of a project with a decision waiting lead to the message that asks the newest one (a path), once the controller's list of pending decisions is read; until then they lead to the project */
async function pointAtDecisions(rows){
  const waiting=rows.map(row=>row.children&&row.children[0]).filter(link=>link&&link.dataset&&Number(link.dataset.waiting)>0);      /* (the note line under the rows has no project) */if(!waiting.length)return;
  const shell=window.ForgeShell;if(!shell||typeof shell.get!=='function')return;
  try{
    const response=await shell.get('/api/v1/decisions?state=PENDING&limit=100');if(!response.ok)return;
    const body=await response.json();if(!body||!Array.isArray(body.decisions))return;
    waiting.forEach(row=>{
      const found=body.decisions.find(item=>item&&item.work_project_id===row.dataset.project&&typeof item.message_id==='string'&&/^m-[0-9a-f]{16}$/.test(item.message_id));      /* (newest first) */
      const to=found?'/work/'+encodeURIComponent(row.dataset.project)+'/'+found.message_id:'';
      if(to&&row.getAttribute('href')!==to)row.setAttribute('href',to);      /* (FC-37.6b: not written again when it is already so) */
    });
  }catch(error){/* the rows keep leading to their project */}
}
function group(label,count,open,onToggle,children,key){
  const box=make('details','proj-group');box.open=!!open;
  const summary=make('summary','',label+' ('+count+')');summary.setAttribute('data-focus-key','group:'+key);
  box.append(summary,...children);
  box.addEventListener('toggle',()=>onToggle(box.open===true));
  return box;
}
function deletedRow(item){
  const row=make('div','proj-row proj-deleted');row.dataset.project=String(item.work_project_id||'');
  const date=(/^\d{4}-\d{2}-\d{2}(?= \d{1,2}:\d{2} [AP]M\b)/.exec(item.purge_on?when(item.purge_on,true):'')||[''])[0];      /* FC-31.6g2: the day of the exact form ("2026-11-07"), in the viewer's zone; FC-31.6g4: an unreadable date or no shell clock gives '' and so the words 'its purge date', never raw characters */
  const text=make('p','',String(item.name||'Untitled project'));
  text.append(make('span','visually-hidden',item.recoverable===false?'. It can no longer be recovered; it waits to be purged.':'. It can be recovered until '+(date||'its purge date')+'.'));
  const line=make('p','quiet',item.recoverable===false?'Past its recovery date; waiting to be purged':'Recover until '+(date||'its purge date'));
  const holder=make('div','');holder.append(text,line);
  row.append(holder);addMenu(row,item);
  return row;
}
/* FC-32.1d: "Your projects" opened or closed.  projectsOpen is what is saved (null: nothing saved, so open); projectsWanted is what the person chose and has not been saved yet, or could not be saved (it still holds for this page). */
function projectsAreOpen(){return N.projectsWanted!==undefined?N.projectsWanted:N.projectsOpen!==false;}
function projectsDiffer(){return N.projectsWanted!==undefined&&N.projectsWanted!==(N.projectsOpen!==false);}
function paintProjects(){
  const open=projectsAreOpen(),button=$('nav-projects-toggle'),list=$('nav-project-list'),badge=$('nav-projects-badge');
  if(button)button.setAttribute('aria-expanded',open?'true':'false');
  if(list)list.hidden=!open;
  const count=N.list.filter(item=>Number(item.pending_decisions)>0).length;      /* (the figure the rows carry; nothing waiting is hidden by a collapsed list; the hidden ", " keeps the button's name "Your projects, 3 projects have decisions waiting") */
  if(badge){
    badge.replaceChildren(...(count&&!open?[make('span','visually-hidden',', '),make('span','',count),make('span','visually-hidden',count===1?' project has a decision waiting':' projects have decisions waiting')]:[]));
    badge.hidden=open||!count;
  }
}
function toggleProjects(){
  N.projectsWanted=!projectsAreOpen();paintProjects();
  if(mayFile())saveOpenState();      /* (without the folders, or the permission to save them, the choice is kept for this page only) */
}
function draw(){
  paintProjects();
  const box=$('nav-project-list');if(!box)return;
  if(held()){N.held=true;return;}
  const live=N.list.filter(item=>item.state!=='ARCHIVED'&&item.state!=='DELETED'),archived=N.list.filter(item=>item.state==='ARCHIVED');
  const inFolder={};if(N.foldersKnown)N.folders.forEach(folder=>folder.projects.forEach(id=>{inFolder[id]=folder.id;}));      /* (FC-32.1b: a project in a folder is shown in its folder, not in the list) */
  const unfiled=live.filter(item=>!inFolder[item.work_project_id]);
  if(!N.list.length&&!N.deleted.length){note('No projects yet. Start one with New project.');return;}
  /* FC-37.6b: each block has a key and a signature (the whole item, its open state, and what its menu reads); a block whose signature is the same is the same node, so nothing is announced or moved again */
  let here='';try{here=String((window.location&&window.location.pathname)||'');}catch(error){here='';}
  const F=[mayAct(),mayFile(),here],next=new Map(),rows=[],anchors=[];
  const add=(key,sig,build)=>{
    const old=N.blocks.get(key),entry=old&&old.sig===sig?old:Object.assign({sig:sig},build());
    next.set(key,entry);rows.push(entry.node);(entry.anchors||[]).forEach(row=>anchors.push(row));
  };
  const one=item=>{const row=projectRow(item);return {node:row,anchors:[row]};};
  unfiled.slice(0,SHOWN).forEach(item=>add('p:'+item.work_project_id,JSON.stringify([item,F]),()=>one(item)));
  if(!live.length)add('note:none','No active projects. Start one with New project.',()=>({node:make('p','proj-note','No active projects. Start one with New project.')}));
  if(N.more||unfiled.length>SHOWN)add('note:more','Showing your '+SHOWN+' most recent projects.',()=>({node:make('p','proj-note','Showing your '+SHOWN+' most recent projects.')}));
  if(mayFile()){
    add('new-folder','new',()=>{const button=make('button','proj-new-folder secondary','New folder');button.type='button';button.setAttribute('data-focus-key','new-folder');button.addEventListener('click',()=>newFolderSheet(button,null));return {node:button};});
    N.folders.forEach(folder=>{
      const items=folder.projects.map(id=>live.find(item=>item.work_project_id===id)).filter(Boolean);
      add('f:'+folder.id,JSON.stringify([folder,items,isOpen(folder),F]),()=>{const shown=items.map(projectRow);return {node:folderBlock(folder,shown),anchors:shown};});
    });
  }
  const fileds=list=>list.map(item=>{const filed=folderOf(item.work_project_id);return filed?filed.id:'';});      /* (an archived or deleted project's menu offers "Remove from folder" when it is filed) */
  /* FC-37.6b: the open state is not in these two signatures: it changes only when the person toggles that same details, which already shows it, so a rebuild would only re-announce the block */
  if(archived.length){const shown=archived.slice(0,ARCHIVED_SHOWN);add('archived',JSON.stringify([archived.length,shown,fileds(shown),F]),()=>({node:group('Archived',archived.length,N.archivedOpen,open=>{N.archivedOpen=open;},shown.map(projectRow),'archived')}));}
  if(N.deleted.length){const shown=N.deleted.slice(0,DELETED_SHOWN);add('deleted',JSON.stringify([N.deleted.length,shown,fileds(shown),F]),()=>({node:group('Recently deleted',N.deleted.length,N.deletedOpen,open=>{N.deletedOpen=open;},shown.map(deletedRow),'deleted')}));}
  N.blocks=next;
  put(box,rows);
  pointAtDecisions(anchors);
}
function renderProjects(list,more){N.list=list;N.more=!!more;draw();}
/* FC-32.1a: the projects the person may still recover (their own, or all for an administrator).  A failed read leaves the section out; it is read again with the list. */
async function readDeleted(){
  N.deleted=[];
  const shell=window.ForgeShell;
  try{
    const response=await shell.get('/api/v1/work-projects?state=deleted&limit='+DELETED_SHOWN);if(!response.ok)return;
    const body=await response.json();
    if(body&&Array.isArray(body.work_projects))N.deleted=body.work_projects.filter(item=>item&&typeof item==='object'&&typeof item.work_project_id==='string'&&item.work_project_id&&item.state==='DELETED');
  }catch(error){N.deleted=[];}
}
const FAILED='Your projects could not be loaded. They will be tried again.';
/* attempted: true once a refresh of the safety bar has come and gone.  Only before that is "Loading your projects…" true; after a failed or impossible attempt the sidebar always says what happened. */
async function loadProjects(attempted){
  if(N.loading)return;
  const shell=window.ForgeShell;
  if(!shell||typeof shell.get!=='function'||!shell.session()){
    const signedOut=signedOutHere();
    if(signedOut&&N.loaded)N.loaded=false;      /* FC-37.6c2: a list drawn for a person who is no longer signed in is replaced by the note (note() also drops the redraw signatures); a failed read that is not a refusal keeps the list */
    if(!N.loaded){
      if(signedOut)note(notAllowed()?'This sign-in may not see projects here.':'Sign in to see your projects.');
      else if(attempted||!shell||typeof shell.get!=='function')note(FAILED,'error');
      else note('Loading your projects…');
    }
    return;
  }
  N.loading=true;
  try{
    const response=await shell.get('/api/v1/work-projects?limit='+LISTED);
    if(response.notController){N.loaded=false;note((await response.json()).message,'error');return;}      /* (R22-READ-REFUSALS) */
    if(response.status===401||response.status===403){if(response.status===401)forgetDraft();N.loaded=false;note(response.status===403||notAllowed()?'This sign-in may not see projects here.':'Sign in to see your projects.');return;}      /* FC-37.6c2 */
    if(!response.ok)throw new Error('projects unavailable');
    const body=await response.json();
    if(!body||!Array.isArray(body.work_projects))throw new Error('projects unusable');
    await readDeleted();      /* (before the first drawing, so the list is drawn once) */
    await readFolders();
    renderProjects(body.work_projects.filter(item=>item&&typeof item==='object'&&typeof item.work_project_id==='string'&&item.work_project_id),body.has_more===true);
    N.loaded=true;
  }catch(error){
    note(FAILED,'error');   /* (the next refresh tries again; a list that was shown before is replaced by this line so nothing stale is trusted) */
    N.loaded=false;
  }finally{N.loading=false;}
}


/* ---- FC-32.1a (D-092): the "more" menu of a project row, and what its choices do ------------------------------------------------------------------------------------------------------------------
   What is offered follows the role the controller sent for the project (the owner, or an administrator, may rename, share, archive and delete; Recover is offered for a project the person may still
   recover); a choice the role does not allow is left out, never greyed.  The controller judges every intent again, so a hidden choice is only a courtesy. */
const ROLE_NAMES={owner:'Owner',collaborator:'Collaborator',viewer:'Viewer'};
function ownerLike(item){const role=String(item.role||'');return role==='owner'||role==='administrator';}
function mayAct(){const shell=window.ForgeShell;return !!shell&&typeof shell.allowed==='function'&&shell.allowed('work.submit')&&!!shell.act;}
function actionsFor(item){
  if(!mayAct()||!ownerLike(item))return [];
  if(item.state==='DELETED')return item.recoverable===false?[]:[['recover','Recover']];
  if(!STATES[item.state])return [];
  const list=[['rename','Rename'],['share','Share']];
  if(item.state==='ARCHIVED')list.push(['unarchive','Unarchive']);
  else if(item.state==='ACTIVE'||item.state==='COMPLETED'||item.state==='ENDED')list.push(['archive','Archive']);
  list.push(['delete','Delete']);
  return list;
}
/* FC-32.1b: what the menu of a project row offers: its role's actions, and (for every member, whatever their role) the folder choices.  A folder's own menu is the same menu with a folder as its item. */
function folderChoices(item){
  if(!mayFile()||item.state==='DELETED')return [];
  const filed=folderOf(item.work_project_id),list=[];
  if(item.state!=='ARCHIVED')list.push(['folder','Move to folder…']);      /* (an archived project stays under Archived, so it is only taken out of a folder) */
  if(filed)list.push(['unfolder','Remove from folder']);
  return list;
}
function menuFor(item){
  if(item.folder)return mayFile()?[['rename-folder','Rename folder'],['delete-folder','Delete folder']]:[];
  const base=actionsFor(item),extra=folderChoices(item);
  if(!extra.length)return base;
  const at=base.findIndex(([key])=>key==='archive'||key==='unarchive'||key==='delete');
  return at<0?base.concat(extra):base.slice(0,at).concat(extra,base.slice(at));
}
function closeMenu(restore){
  const open=N.menu;N.menu=null;if(!open)return;
  open.popup.remove();open.button.setAttribute('aria-expanded','false');
  if(restore&&typeof open.button.focus==='function')open.button.focus();
  release();
}
function openMenu(item,button,row){
  closeMenu(false);
  const actions=menuFor(item);if(!actions.length)return false;
  const name=String(item.name||'this project');
  const popup=make('div','proj-popup');popup.setAttribute('role','menu');popup.setAttribute('aria-label','Actions for '+name);
  const entries=actions.map(([key,label])=>{
    const entry=make('button',key==='delete'?'danger':'',label);entry.type='button';entry.setAttribute('role','menuitem');entry.tabIndex=-1;entry.dataset.action=key;
    entry.addEventListener('click',()=>{closeMenu(false);runAction(key,item,button,row);});
    entry.addEventListener('keydown',event=>menuKey(event,entries,entry));
    return entry;
  });
  popup.append(...entries);row.append(popup);
  button.setAttribute('aria-expanded','true');
  N.menu={popup:popup,button:button,entries:entries};
  entries[0].focus();
  return true;
}
function menuKey(event,entries,current){
  const key=event.key,at=entries.indexOf(current);let to=-1;
  if(key==='ArrowDown')to=(at+1)%entries.length;
  else if(key==='ArrowUp')to=(at-1+entries.length)%entries.length;
  else if(key==='Home')to=0;
  else if(key==='End')to=entries.length-1;
  else if(key==='Escape'){event.preventDefault();closeMenu(true);return;}      /* Escape puts the focus back on the button that opened the menu */
  else if(key==='Tab'){closeMenu(false);return;}
  else return;
  event.preventDefault();entries[to].focus();
}
function addMenu(row,item){
  if(!menuFor(item).length)return;
  const name=String(item.name||'this project');
  const button=make('button','proj-menu secondary',MORE);button.type='button';
  button.setAttribute('data-focus-key','menu:'+String(item.work_project_id||''));button.setAttribute('aria-label','Actions for '+name);button.setAttribute('aria-haspopup','menu');button.setAttribute('aria-expanded','false');
  button.addEventListener('click',()=>{if(N.menu&&N.menu.button===button)closeMenu(true);else openMenu(item,button,row);});
  button.addEventListener('keydown',event=>{if(event.key==='ArrowDown'||event.key==='ArrowUp'){event.preventDefault();if(!(N.menu&&N.menu.button===button))openMenu(item,button,row);}});
  row.addEventListener('contextmenu',event=>{if(openMenu(item,button,row))event.preventDefault();});      /* right-click, or the menu key: the same menu */
  row.append(button);
}
function runAction(key,item,button,row){
  if(key==='folder')moveSheet(item,button);
  else if(key==='unfolder')takeOut(item);
  else if(key==='rename-folder')renameFolderSheet(item.folder,button);
  else if(key==='delete-folder')deleteFolderSheet(item.folder,button);
  else if(key==='rename')startRename(item,row,button);
  else if(key==='share')openShare(item.work_project_id,button);
  else if(key==='archive')confirmAction(item,button,{title:'Archive this project',intro:'An archived project is read-only: you can read it, but nothing new starts in it and no message can be sent. It moves to Archived in this menu, and you can unarchive it whenever you like. A project with work in progress cannot be archived: end it first.',
    intent:'work_project.archive',confirmLabel:'Archive the project',done:'Archived. The project is read-only and is under Archived in the sidebar. Choose Unarchive to work in it again.'});
  else if(key==='unarchive')confirmAction(item,button,{title:'Unarchive this project',intro:'The project goes back to the state it had before it was archived, and you can work in it again.',
    intent:'work_project.unarchive',confirmLabel:'Unarchive the project',done:'Unarchived. The project is back in the state it had.'});
  else if(key==='delete')confirmAction(item,button,{title:'Delete this project',intro:'The project leaves your list and is kept for 90 days, so you can recover it. After that an administrator can remove it for good. A project with work in progress cannot be deleted: end it first.',
    intent:'work_project.delete',confirmLabel:'Delete the project',danger:true,input:{label:'Type the project\'s name to confirm: '+String(item.name||''),param:'confirm_name',required:'Type the project\'s name exactly as it is shown. Nothing was deleted.',maxLength:120},
    done:'Deleted. It waits under Recently deleted, where you can recover it until its purge date.'});
  else if(key==='recover')confirmAction(item,button,{title:'Recover this project',intro:'The project comes back in the state it had.'+(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$/.test(String(when(item.purge_on,true)))?' You can recover it until '+when(item.purge_on,true)+'.':' You can recover it until its purge date.'),
    intent:'work_project.recover',confirmLabel:'Recover the project',done:'Recovered. The project is back in the state it had.'});
}
function when(value,exact){const door=window.ForgeShell;const read=door&&typeof door.when==='function'?door.when(value,{exact:exact===true}):null;return read===null?String(value||''):read;}      /* FC-31.6g2 (D-129): the shell's one clock, in the viewer's time zone (a missing or unreadable value keeps its own words) */
function announce(message){say(message);}
function changed(){
  loadProjects(true);
  try{if(typeof document.dispatchEvent==='function'&&typeof CustomEvent==='function')document.dispatchEvent(new CustomEvent('forgecommand:projects-changed'));}catch(error){/* the page reads again on its own */}
}

/* one intent, with its digest and a key of its own: the answer is turned into plain words, and a project that moved since it was listed is refused (the list is read again) */
async function sendProject(intent,id,params,expect){
  const act=window.ForgeShell.act;
  const reading=await act.readPrecondition(intent,id);
  const facts=reading&&reading.facts||{};
  if(facts.exists===false)return {ok:false,message:'This project could not be found, so nothing was changed.',stale:true};
  if(expect&&((expect.state&&facts.state&&facts.state!==expect.state)||(expect.name!==undefined&&facts.name!==undefined&&facts.name!==expect.name)))
    return {ok:false,message:'This project changed since the list was drawn, so nothing was changed. The list was refreshed; look at it again.',stale:true};
  const result=await act.sendIntent(act.buildEnvelope(intent,id,params,reading.precondition_digest,act.randomKey()));
  const body=result.body||{};
  if(body.idempotent_replay===true)return {ok:false,message:String(body.message||act.replayWords),stale:true};      /* (R1) an answer from the record of an earlier request is never the result of this one; the list is read again */
  if(result.status===200&&body.outcome==='SUCCEEDED')return {ok:true,result:body.result||{}};
  if(result.status===412)return {ok:false,message:'This changed while you were looking, so nothing was changed. The list was refreshed; look at it again before you decide.',stale:true};
  if(result.status===401&&!(window.ForgeAnswer&&window.ForgeAnswer.notController(result)))return {ok:false,message:'Your sign-in ended or is not accepted. Sign in again; nothing was changed.'};
  const given=(body.error&&typeof body.error==='object'&&body.error.message)||body.message||'';
  return {ok:false,message:String(given||'The controller did not accept this (status '+result.status+'). Nothing was changed.')};
}
function failureWords(error){return error&&error.message?String(error.message):'The controller did not answer, so it is not known whether this was done. Check the list.';}

/* ---- rename in place ---- */
function startRename(item,row,button){
  const link=row.children[0];const old=String(item.name||'');
  N.renaming=true;link.hidden=true;button.hidden=true;
  const box=make('div','proj-rename');
  const label=make('label','visually-hidden','New name for '+old);const input=make('input');input.type='text';input.value=old;input.maxLength=120;input.id='proj-rename-input';label.setAttribute('for','proj-rename-input');
  const problem=make('p','error');problem.setAttribute('role','alert');problem.hidden=true;
  const save=make('button','','Save');save.type='button';const cancel=make('button','secondary','Cancel');cancel.type='button';
  const buttons=make('div','buttons');buttons.append(save,cancel);
  box.append(label,input,buttons,problem);row.append(box);
  const finish=restore=>{box.remove();link.hidden=false;button.hidden=false;if(restore&&typeof button.focus==='function')button.focus();N.renaming=false;release();};
  const submit=async()=>{
    const name=String(input.value||'').split(/\s+/).filter(Boolean).join(' ');
    if(!name||name.length>120||/[\u0000-\u001f]/.test(name)){problem.textContent='A project name is 1 to 120 characters on one line.';problem.hidden=false;input.focus();return;}
    if(name===old){finish(true);return;}
    if(N.busy)return;N.busy=true;save.disabled=true;
    try{
      const done=await sendProject('work_project.rename',item.work_project_id,{name:name},{state:item.state});
      if(done.ok){announce('Renamed to "'+name+'".');finish(false);changed();}
      else{problem.textContent=done.message;problem.hidden=false;save.disabled=false;if(done.stale){finish(false);announce(done.message);changed();}}
    }catch(error){problem.textContent=failureWords(error);problem.hidden=false;save.disabled=false;}
    finally{N.busy=false;}
  };
  save.addEventListener('click',submit);cancel.addEventListener('click',()=>finish(true));
  input.addEventListener('keydown',event=>{if(event.key==='Enter'){event.preventDefault();submit();}else if(event.key==='Escape'){event.preventDefault();finish(true);}});
  input.focus();
}

/* ---- the window: one sheet for the confirmations and for sharing ---- */
function ensureSheet(){
  if(N.sheet)return N.sheet;
  const box=make('section','sheet proj-sheet');box.setAttribute('role','alertdialog');box.setAttribute('aria-labelledby','proj-sheet-title');box.setAttribute('aria-describedby','proj-sheet-intro');box.tabIndex=-1;box.hidden=true;box.id='proj-sheet';
  const title=make('h3');title.id='proj-sheet-title';title.tabIndex=-1;
  const intro=make('p','quiet');intro.id='proj-sheet-intro';
  const body=make('div','collection');
  const field=make('div','stack');field.hidden=true;const label=make('label');label.setAttribute('for','proj-sheet-input');const input=make('input');input.type='text';input.id='proj-sheet-input';input.setAttribute('autocomplete','off');field.append(label,input);
  const status=make('p','quiet');status.setAttribute('role','status');status.hidden=true;
  const error=make('p','error');error.setAttribute('role','alert');error.hidden=true;
  const confirm=make('button','','Confirm');confirm.type='button';const cancel=make('button','secondary','Cancel');cancel.type='button';
  const buttons=make('div','buttons');buttons.append(confirm,cancel);
  box.append(title,intro,body,field,status,error,buttons);
  box.addEventListener('keydown',event=>{if(event.key==='Escape'){event.preventDefault();closeSheet(true);}});      /* (Tab is kept inside by the shell's modal helper, FC-37.6a) */
  cancel.addEventListener('click',()=>closeSheet(true));
  confirm.addEventListener('click',()=>{if(N.sheet&&N.sheet.onConfirm)N.sheet.onConfirm();});
  if(document.body&&typeof document.body.append==='function')document.body.append(box);
  N.sheet={box:box,title:title,intro:intro,body:body,field:field,label:label,input:input,status:status,error:error,confirm:confirm,cancel:cancel,trigger:null,onConfirm:null,onClose:null};
  return N.sheet;
}
function sheetOpen(spec){
  closeMenu(false);
  const sheet=ensureSheet();
  const fresh=!sheet.box.hidden;
  if(fresh&&sheet.onClose)sheet.onClose();
  sheet.trigger=spec.trigger||document.activeElement||null;sheet.onConfirm=null;sheet.onClose=spec.onClose||null;dropEndOffer(sheet);
  sheet.title.textContent=spec.title;sheet.intro.textContent=spec.intro||'';sheet.body.replaceChildren();
  sheet.field.hidden=!spec.input;sheet.input.value='';
  if(spec.input){sheet.label.textContent=spec.input.label;sheet.input.maxLength=spec.input.maxLength||200;}
  sheet.status.hidden=true;sheet.status.textContent='';sheet.error.hidden=true;sheet.error.textContent='';
  sheet.confirm.hidden=!!spec.noConfirm;sheet.confirm.textContent=spec.confirmLabel||'Confirm';sheet.confirm.disabled=true;
  sheet.cancel.textContent=spec.closeLabel||'Cancel';
  sheet.box.hidden=false;
  const door=window.ForgeShell&&window.ForgeShell.modal;if(door)door.open(sheet.box,restore=>closeSheet(restore));      /* FC-37.6a (D-111): the page behind is inert, the sheet is modal */
  sheet.title.focus();
  return sheet;
}
function sheetFail(sheet,message){sheet.error.textContent=message;sheet.error.hidden=false;}
function closeSheet(restore){
  const sheet=N.sheet;if(!sheet||sheet.box.hidden)return;
  sheet.box.hidden=true;const door=window.ForgeShell&&window.ForgeShell.modal;if(door)door.close(sheet.box);      /* (the page is live again before focus moves) */
  const trigger=sheet.trigger,onClose=sheet.onClose;sheet.onConfirm=null;sheet.onClose=null;dropEndOffer(sheet);
  if(onClose)onClose();
  if(restore&&trigger&&typeof trigger.focus==='function'&&document.body&&(typeof document.body.contains!=='function'||document.body.contains(trigger)))trigger.focus();
  else if(restore)['nav-project-list','nav-projects-toggle','main'].some(id=>{const node=$(id);if(!node||typeof node.focus!=='function')return false;node.focus();return typeof node.isConnected!=='boolean'||document.activeElement===node;});      /* (the control was replaced by a redraw: the list, else its heading button, else the page) */
  release();      /* (FC-37.6b: a change that waited for the window is read now, with focus already back) */
}
/* a confirmation: what will happen, the project, and (to delete) the name typed; the digest is read when the window opens, so what is sent is bound to the state that was shown */
async function confirmAction(item,trigger,spec){
  const sheet=sheetOpen({trigger:trigger,title:spec.title,intro:spec.intro,confirmLabel:spec.confirmLabel,input:spec.input});
  if(spec.danger)sheet.confirm.className='danger';else sheet.confirm.className='';
  factsInto(sheet.body,[['Project',String(item.name||'')]]);
  sheet.body.append(make('p','quiet','Reading the current state from the controller…'));
  let reading=null;
  try{
    reading=await window.ForgeShell.act.readPrecondition(spec.intent,item.work_project_id);
    const facts=reading&&reading.facts||{};
    sheet.body.replaceChildren();factsInto(sheet.body,[['Project',String(facts.name||item.name||'')]]);
    if(facts.exists===false||(facts.state&&item.state&&facts.state!==item.state)){sheetFail(sheet,'This project changed since the list was drawn, so nothing was changed. The list was refreshed; look at it again.');changed();return;}
  }catch(error){sheet.body.replaceChildren();sheetFail(sheet,failureWords(error));return;}
  let key=window.ForgeShell.act.randomKey();
  sheet.confirm.disabled=false;
  sheet.onConfirm=async()=>{
    if(N.busy)return;
    const params={};
    if(spec.input){
      const typed=String(sheet.input.value||'').trim();
      if(!typed){sheetFail(sheet,spec.input.required);sheet.input.focus();return;}
      params[spec.input.param]=typed;
    }
    N.busy=true;sheet.confirm.disabled=true;sheet.error.hidden=true;
    try{
      const act=window.ForgeShell.act;
      const result=await act.sendIntent(act.buildEnvelope(spec.intent,item.work_project_id,params,reading.precondition_digest,key));
      const body=result.body||{};
      if(body.idempotent_replay===true){closeSheet(false);announce(String(body.message||act.replayWords));changed();focusList();return;}      /* (R1) said as an answer from the record of an earlier request; the list was read again */
      if(result.status===200&&body.outcome==='SUCCEEDED'){closeSheet(false);announce(spec.done);changed();focusList();return;}
      if(result.status===412){closeSheet(false);announce('This changed while you were looking, so nothing was changed. The list was refreshed; look at it again before you decide.');changed();focusList();return;}
      if(result.status===401&&!(window.ForgeAnswer&&window.ForgeAnswer.notController(result))){sheetFail(sheet,'Your sign-in ended or is not accepted. Sign in again; nothing was changed.');return;}
      const given=(body.error&&typeof body.error==='object'&&body.error.message)||body.message||'';
      sheetFail(sheet,String(given||'The controller did not accept this (status '+result.status+'). Nothing was changed.'));
      offerEnd(sheet,item,trigger,spec,body.error&&typeof body.error==='object'?body.error.code:'');      /* (FC-32.1e: live work blocks it, so the window offers to end the project) */
      key=act.randomKey();sheet.confirm.disabled=false;      /* (the next try is a new request: the same key would only replay this answer) */
    }catch(error){
      sheetFail(sheet,window.ForgeShell.act.unknownWords(error,'The controller did not answer, so it is not known whether this was done. Look first: Cancel and look at the list, then do it again. From this page, within 15 minutes and until the page is reloaded, the same request is treated as the same request; after a reload, in another tab or later it may run again.'));
      sheet.confirm.disabled=false;
    }finally{N.busy=false;}
  };
}
/* ---- FC-32.1e: "End project" inside the archive and delete windows -------------------------------------------------------------------------------------------------------------------------------------
   When the controller refuses because of live work that ending the project would clear, its answer carries the code live_work_end_clears (and its words end "End the project to stop them, then ...").  The window then shows, under its buttons, "End project" for a person who may end the project
   (the owner or an administrator): it asks for the reason (required, as when ending from the project page), sends one work_project.end intent (its digest and a key of its own), and reads the window again
   for the project as it is now, so Archive the project (or Delete the project) works without closing it.  Someone who may not end it is told who can.  Ending cancels unfinished work, withdraws queued
   messages and closes the questions waiting for an answer; nothing is deleted, allowed or answered for the person. */
const END_CODE='live_work_end_clears';      /* (the controller's name for "live work blocks this and ending the project would clear it") */
function dropEndOffer(sheet){if(sheet&&sheet.endOffer){sheet.endOffer.remove();sheet.endOffer=null;}}
function mayEnd(item){return mayAct()&&ownerLike(item)&&(item.state==='ACTIVE'||item.state==='COMPLETED');}
function offerEnd(sheet,item,trigger,spec,code){
  if(code!==END_CODE)return;
  dropEndOffer(sheet);
  const word=spec.intent==='work_project.delete'?'delete':'archive';
  const box=make('div','proj-end-offer');box.setAttribute('role','group');box.setAttribute('aria-label','End the project');
  sheet.endOffer=box;sheet.box.append(box);
  if(!mayEnd(item)){box.append(make('p','quiet','Only the owner of this project, or an administrator, can end it. Ask them to end it, then '+word+' it.'));return;}
  box.append(make('p','quiet','Ending the project cancels its unfinished requests and steps, withdraws its queued messages and closes the questions waiting for an answer. Nothing is deleted, allowed or answered for you, and you can continue the project later.'));
  const open=make('button','secondary','End project');open.type='button';open.setAttribute('aria-expanded','false');open.setAttribute('aria-controls','proj-sheet-end');
  const form=make('div','stack');form.id='proj-sheet-end';form.hidden=true;
  const label=make('label','','Why are you ending it? (required; shown in the conversation and kept in the audit record)');label.setAttribute('for','proj-sheet-end-reason');
  const input=make('input');input.type='text';input.id='proj-sheet-end-reason';input.maxLength=500;input.setAttribute('autocomplete','off');
  const problem=make('p','error');problem.setAttribute('role','alert');problem.hidden=true;
  const confirm=make('button','danger','End the project');confirm.type='button';const back=make('button','secondary','Do not end it');back.type='button';
  const buttons=make('div','buttons');buttons.append(confirm,back);
  form.append(label,input,problem,buttons);box.append(open,form);
  const show=on=>{form.hidden=!on;open.setAttribute('aria-expanded',on?'true':'false');if(on)input.focus();else open.focus();};
  open.addEventListener('click',()=>show(form.hidden));
  back.addEventListener('click',()=>{problem.hidden=true;show(false);});
  const submit=async()=>{
    if(N.busy)return;
    const reason=String(input.value||'').trim();
    if(!reason){problem.textContent='Please say why you are ending this project. A reason is required.';problem.hidden=false;input.focus();return;}
    N.busy=true;confirm.disabled=true;problem.hidden=true;
    let ended=false;
    try{
      const done=await sendProject('work_project.end',item.work_project_id,{reason:reason},{state:item.state});
      if(done.ok&&done.result&&done.result.ended!==false){ended=true;}
      else{problem.textContent=done.ok?String(done.result.message||'Some items could not be stopped, so the project was not ended. Nothing was deleted.'):done.message;problem.hidden=false;confirm.disabled=false;if(done.stale)changed();}
    }catch(error){problem.textContent=window.ForgeShell.act.unknownWords(error,'The controller did not answer, so it is not known whether the project was ended. Close this window and look at the list, then try again.');problem.hidden=false;confirm.disabled=false;}
    finally{N.busy=false;}
    if(!ended)return;
    announce('Ended. The project can be '+word+'d now.');
    changed();
    await confirmAction(Object.assign({},item,{state:'ENDED'}),trigger,spec);      /* (the window is read again for the ended project; the Archive or Delete button works) */
    const fresh=N.sheet;
    if(fresh&&!fresh.box.hidden){fresh.status.textContent='The project is ended: its unfinished work was stopped and its questions were closed. Nothing was deleted. You can '+word+' it now.';fresh.status.hidden=false;if(!fresh.confirm.disabled&&typeof fresh.confirm.focus==='function')fresh.confirm.focus();}
  };
  confirm.addEventListener('click',submit);
  input.addEventListener('keydown',event=>{if(event.key==='Enter'){event.preventDefault();submit();}});
}
function focusList(){const list=$('nav-project-list');if(list&&typeof list.focus==='function')list.focus();}
function factsInto(target,rows){rows.forEach(([label,value])=>{const row=make('div','item');row.append(make('span','item-label',label),make('strong','',value));target.append(row);});}

/* ---- sharing: the members, their roles, and adding a person by the exact name or id of their account (nothing lists the accounts) ---- */
async function openShare(id,trigger){
  if(!mayAct()){say('This sign-in cannot change projects. Sign in with an account that may send work.');return;}
  const sheet=sheetOpen({trigger:trigger||document.activeElement,title:'Share this project',closeLabel:'Close',noConfirm:true,
    intro:'People you add can read this project; a collaborator can also ask for work in it. Type the name of an account (any letter case) or its id: nothing lists the accounts for you. Only the owner changes who is in a project.',
    onClose:()=>{changed();}});
  sheet.body.append(make('p','quiet','Reading the people in this project…'));
  await drawMembers(sheet,id);
}
async function drawMembers(sheet,id){
  const shell=window.ForgeShell;let project=null;
  try{
    const response=await shell.get('/api/v1/work-projects/'+encodeURIComponent(id));
    if(response.notController){sheet.body.replaceChildren();sheetFail(sheet,(await response.json()).message);return;}      /* (R22-READ-REFUSALS) */
    if(response.status===404){sheet.body.replaceChildren();sheetFail(sheet,'This project was not found. It may have been deleted, or you may no longer be a member.');return;}
    if(!response.ok)throw new Error('The controller could not read this project, so the people in it are not shown. Close this window and try again.');
    const body=await response.json();project=body&&body.work_project;
    if(!project||!Array.isArray(project.members))throw new Error('The controller answered with something this page cannot read. Close this window and try again.');
  }catch(error){sheet.body.replaceChildren();sheetFail(sheet,failureWords(error));return;}
  sheet.body.replaceChildren();
  const owner=ownerLike(project);
  const list=make('ul','member-list');list.setAttribute('aria-label','People in '+String(project.name||'this project'));
  project.members.forEach(member=>{
    if(!member||typeof member!=='object')return;
    const name=String(member.name||member.member_id||'Someone');
    const item=make('li');item.append(make('span','who-name',name));
    if(member.role==='owner'||!owner){item.append(make('span','quiet',ROLE_NAMES[member.role]||String(member.role)));list.append(item);return;}
    const select=roleSelect(member.role);select.setAttribute('aria-label','Role of '+name);
    const save=make('button','secondary','Save role');save.type='button';save.setAttribute('aria-label','Save the role of '+name);
    const remove=make('button','secondary','Remove');remove.type='button';remove.setAttribute('aria-label','Remove '+name+' from this project');
    save.addEventListener('click',()=>changeMember(sheet,id,'work_project.member_set',{member_id:String(member.member_id),role:select.value},'The role of '+name+' is now '+(ROLE_NAMES[select.value]||select.value).toLowerCase()+'.'));
    remove.addEventListener('click',()=>changeMember(sheet,id,'work_project.member_remove',{member_id:String(member.member_id)},name+' is no longer in this project.'));
    item.append(select,save,remove);list.append(item);
  });
  sheet.body.append(list);
  if(!owner){sheet.body.append(make('p','quiet','Only the owner of this project can change who is in it.'));return;}
  const add=make('div','add-row');
  const wrap=make('div','stack');const label=make('label','','Add a person: account name or account id');label.setAttribute('for','proj-share-name');
  const input=make('input');input.type='text';input.id='proj-share-name';input.maxLength=200;input.setAttribute('autocomplete','off');wrap.append(label,input);
  const role=roleSelect('viewer');role.setAttribute('aria-label','Role of the new person');
  const button=make('button','','Add person');button.type='button';
  const submit=()=>{
    const typed=String(input.value||'').trim();
    if(!typed){sheetFail(sheet,'Type the name or id of the account to add.');input.focus();return;}
    changeMember(sheet,id,'work_project.member_set',{member_id:typed,role:role.value},'Added. They can open this project now.');
  };
  button.addEventListener('click',submit);
  input.addEventListener('keydown',event=>{if(event.key==='Enter'){event.preventDefault();submit();}});
  add.append(wrap,role,button);sheet.body.append(add);
}
function roleSelect(current){
  const select=make('select');
  [['viewer','Viewer (can read)'],['collaborator','Collaborator (can read and ask for work)']].forEach(([value,words])=>{const option=make('option','',words);option.value=value;if(value===current)option.selected=true;select.append(option);});
  select.value=current==='collaborator'?'collaborator':'viewer';
  return select;
}
async function changeMember(sheet,id,intent,params,done){
  if(N.busy)return;
  N.busy=true;sheet.error.hidden=true;sheet.status.hidden=true;
  try{
    const result=await sendProject(intent,id,params);
    if(result.ok){sheet.status.textContent=done;sheet.status.hidden=false;announce(done);await drawMembers(sheet,id);}
    else sheetFail(sheet,result.message);
  }catch(error){sheetFail(sheet,failureWords(error));}
  finally{N.busy=false;}
}


/* ---- FC-32.1b (D-093): the person's own folders ----------------------------------------------------------------------------------------------------------------------------------------------------------
   The folders are presentation: they grant nothing and the controller leaves out every project the person cannot read.  They are read after the list; when they cannot be read (or this sign-in may not save
   a layout) no folder is shown and no folder choice is offered, never half of them.  Every change is made on a copy of the saved folders and saved with the version last read; the changes of one window are
   sent one after the other. */
function mayFile(){const shell=window.ForgeShell;return N.foldersKnown&&!!shell&&typeof shell.allowed==='function'&&shell.allowed('ui.layout.save')&&!!shell.act;}
function folderOf(id){return N.folders.find(folder=>folder.projects.indexOf(id)>=0)||null;}
function cleanFolders(list){
  return (Array.isArray(list)?list:[]).filter(folder=>folder&&typeof folder==='object'&&typeof folder.id==='string'&&typeof folder.name==='string'&&Array.isArray(folder.projects)).map(folder=>({id:folder.id,name:folder.name,open:folder.open!==false,projects:folder.projects.filter(id=>typeof id==='string')}));
}
async function readFolders(){
  const shell=window.ForgeShell;
  if(!shell||typeof shell.allowed!=='function'||!shell.allowed('ui.layout.save')||typeof shell.get!=='function'){N.folders=[];N.foldersKnown=false;return;}
  try{
    const response=await shell.get('/api/v1/ui-layouts?page=sidebar-folders');
    if(!response.ok)throw new Error('folders unavailable');
    const body=await response.json();
    if(!body||!Array.isArray(body.folders)||!Number.isInteger(body.version))throw new Error('folders unusable');
    N.folders=cleanFolders(body.folders);N.folderVersion=body.version;N.foldersKnown=true;
    N.projectsOpen=typeof body.projects_open==='boolean'?body.projects_open:null;
    if(N.projectsWanted!==undefined&&N.projectsWanted===(N.projectsOpen!==false))N.projectsWanted=undefined;      /* (the saved choice caught up with the person's) */
  }catch(error){N.folders=[];N.foldersKnown=false;}
}
function newFolderId(){
  let id;
  do{
    let bytes=null;try{bytes=window.crypto&&typeof window.crypto.getRandomValues==='function'?window.crypto.getRandomValues(new Uint8Array(4)):null;}catch(error){bytes=null;}
    id='f-';for(let i=0;i<4;i+=1){const value=bytes?bytes[i]:Math.floor(Math.random()*256);id+=('0'+(value&255).toString(16)).slice(-2);}
  }while(N.folders.some(folder=>folder.id===id));
  return id;
}
function folderName(value){return String(value||'').split(/\s+/).filter(Boolean).join(' ');}
function nameProblem(name){
  if(!name||name.length>FOLDER_NAME_MAX||/[\u0000-\u001f]/.test(name))return 'A folder name is 1 to '+FOLDER_NAME_MAX+' characters on one line.';
  return '';
}
/* one change to the folders: `change` gets a copy of the saved folders and returns the new list (or null to change nothing); the answer is {ok, message}.  Changes are sent one after the other. */
function editFolders(change){
  const run=async()=>{
    if(N.folderTimer){clearTimeout(N.folderTimer);N.folderTimer=null;}
    const next=change(N.folders.map(folder=>({id:folder.id,name:folder.name,open:folder.open,projects:folder.projects.slice()})));
    if(typeof next==='string')return {ok:true,unchanged:true,message:next};      /* (the change refused itself, in words) */
    if(!next)return {ok:true,unchanged:true};
    const act=window.ForgeShell.act;
    const params={folders:next,expected_version:N.folderVersion},sendProjects=N.projectsWanted!==undefined?N.projectsWanted:N.projectsOpen;
    if(typeof sendProjects==='boolean')params.projects_open=sendProjects;      /* (FC-32.1d: every save carries the person's choice for "Your projects" once there is one) */
    try{
      const result=await act.sendIntent(act.buildEnvelope('ui.layout.save','sidebar-folders',params,null,act.randomKey()));
      const body=result.body||{};
      if(body.idempotent_replay===true){await readFolders();draw();announce(String(body.message||act.replayWords));return {ok:false,stale:true,message:String(body.message||act.replayWords)};}      /* (R1) */
      if(result.status===200&&body.outcome==='SUCCEEDED'){
        N.folders=next;N.folderVersion=Number(body.result&&body.result.version)||N.folderVersion+1;
        if(typeof sendProjects==='boolean'){N.projectsOpen=sendProjects;if(N.projectsWanted===sendProjects)N.projectsWanted=undefined;}
        draw();return {ok:true};
      }
      if(result.status===409){await readFolders();draw();announce(FOLDERS_STALE);return {ok:false,stale:true,message:FOLDERS_STALE};}
      if(result.status===401&&!(window.ForgeAnswer&&window.ForgeAnswer.notController(result)))return {ok:false,message:'Your sign-in ended or is not accepted. Sign in again; nothing was changed.'};
      const given=(body.error&&typeof body.error==='object'&&body.error.message)||body.message||'';
      if(result.status===400){await readFolders();draw();}      /* (a project that is no longer yours to file: the saved folders are read again) */
      return {ok:false,message:String(given||'The controller did not accept this (status '+result.status+'). Your folders were not changed.')};
    }catch(error){return {ok:false,message:act.unknownWords(error,'The controller did not answer, so your folders may not have been changed. Look at the sidebar and try again.')};}
  };
  const queued=N.folderQueue.then(run,run);
  N.folderQueue=queued.catch(()=>null);
  return queued;
}
/* a folder opened or closed is saved a moment later, quietly (a failure only means it opens as it was saved).  What the person chose waits in N.openWanted until then; the saved folders are not touched. */
function isOpen(folder){return N.openWanted[folder.id]!==undefined?N.openWanted[folder.id]:folder.open;}
function saveOpenState(){
  if(N.folderTimer)clearTimeout(N.folderTimer);
  N.folderTimer=setTimeout(()=>{
    N.folderTimer=null;
    const wanted=Object.assign({},N.openWanted);
    const settle=()=>{Object.keys(wanted).forEach(id=>{if(N.openWanted[id]===wanted[id])delete N.openWanted[id];});};
    const change=copy=>{
      let differs=projectsDiffer();
      copy.forEach(folder=>{if(wanted[folder.id]!==undefined&&folder.open!==wanted[folder.id]){folder.open=wanted[folder.id];differs=true;}});
      return differs?copy:null;
    };
    const hadProjects=projectsDiffer();
    /* a save of "Your projects" that was stale is sent once more on the reloaded version, so the person's latest choice is kept; one that failed is said, and the choice still holds for this page */
    editFolders(change).then(done=>{
      settle();
      if(!hadProjects||!done||done.ok)return;
      if(done.stale){if(projectsDiffer())return editFolders(change).then(again=>{if(again&&!again.ok&&!again.stale)announce(again.message);},()=>null);return;}
      announce(done.message);
    },settle);
  },FOLDER_SAVE_AFTER);
}
function folderBlock(folder,shown){
  const wrap=make('div','proj-folder');wrap.dataset.folder=folder.id;
  const box=group(folder.name,shown.length,isOpen(folder),open=>{if(isOpen(folder)===open)return;N.openWanted[folder.id]=open;saveOpenState();},shown.length?shown:[make('p','proj-note','No projects in this folder.')],'folder:'+folder.id);
  wrap.append(box);
  const item={folder:folder,name:'folder '+folder.name};
  const button=make('button','proj-menu secondary',MORE);button.type='button';
  button.setAttribute('data-focus-key','folder-menu:'+folder.id);button.setAttribute('aria-label','Actions for folder '+folder.name);button.setAttribute('aria-haspopup','menu');button.setAttribute('aria-expanded','false');
  button.addEventListener('click',()=>{if(N.menu&&N.menu.button===button)closeMenu(true);else openMenu(item,button,wrap);});
  button.addEventListener('keydown',event=>{if(event.key==='ArrowDown'||event.key==='ArrowUp'){event.preventDefault();if(!(N.menu&&N.menu.button===button))openMenu(item,button,wrap);}});
  const summary=box.children&&box.children[0];
  if(summary&&typeof summary.addEventListener==='function')summary.addEventListener('contextmenu',event=>{if(openMenu(item,button,wrap))event.preventDefault();});      /* (on the heading only: a project row inside has its own menu) */
  wrap.append(button);
  return wrap;
}
function takeOut(item){
  editFolders(copy=>{copy.forEach(folder=>{folder.projects=folder.projects.filter(id=>id!==item.work_project_id);});return copy;}).then(done=>{if(done.ok)announce('"'+String(item.name||'The project')+'" is back in your list.');else if(!done.stale)announce(done.message);});
  focusList();
}
function moveSheet(item,trigger){
  const id=item.work_project_id,current=folderOf(id);
  const sheet=sheetOpen({trigger:trigger,title:'Move to a folder',intro:'Choose one of your folders, or make a new one. Folders are only for you: they change nothing about the project and nobody else sees them.',input:{label:'Or make a new folder: type its name',maxLength:FOLDER_NAME_MAX},confirmLabel:'Make the folder and move the project'});
  const choices=make('ul','member-list');choices.setAttribute('aria-label','Your folders');
  N.folders.forEach(folder=>{
    const line=make('li');const pick=make('button','secondary',folder.name+(current&&current.id===folder.id?' (current)':''));pick.type='button';pick.dataset.folder=folder.id;
    pick.addEventListener('click',()=>filedIn(sheet,item,folder.id,null));
    line.append(pick);choices.append(line);
  });
  if(!N.folders.length)sheet.body.append(make('p','quiet','You have no folders yet.'));else sheet.body.append(choices);
  sheet.confirm.className='';sheet.confirm.disabled=false;
  sheet.onConfirm=()=>{
    const name=folderName(sheet.input.value),problem=nameProblem(name);
    if(problem){sheetFail(sheet,problem);sheet.input.focus();return;}
    filedIn(sheet,item,null,name);
  };
}
async function filedIn(sheet,item,folderId,newName){
  if(N.busy)return;N.busy=true;sheet.error.hidden=true;sheet.confirm.disabled=true;
  let where='';
  try{
    const done=await editFolders(copy=>{
      copy.forEach(folder=>{folder.projects=folder.projects.filter(id=>id!==item.work_project_id);});
      let into=folderId?copy.find(folder=>folder.id===folderId):null;
      if(!into&&newName){
        if(copy.length>=30)return TOO_MANY;
        into={id:newFolderId(),name:newName,open:true,projects:[]};copy.push(into);
      }
      if(!into)return GONE;
      into.projects.push(item.work_project_id);into.open=true;where=into.name;
      return copy;
    });
    if(done.ok&&!done.unchanged){closeSheet(false);announce('"'+String(item.name||'The project')+'" is in the folder "'+where+'".');focusList();}
    else if(done.ok){sheetFail(sheet,done.message||GONE);sheet.confirm.disabled=false;}
    else if(done.stale){closeSheet(false);}
    else{sheetFail(sheet,done.message);sheet.confirm.disabled=false;}
  }finally{N.busy=false;}
}
function newFolderSheet(trigger){
  const sheet=sheetOpen({trigger:trigger,title:'New folder',intro:'A folder is a section of your own in this menu. Folders are only for you and change nothing about any project.',input:{label:'Folder name (1 to '+FOLDER_NAME_MAX+' characters)',maxLength:FOLDER_NAME_MAX},confirmLabel:'Make the folder'});
  sheet.confirm.className='';sheet.confirm.disabled=false;
  sheet.onConfirm=async()=>{
    const name=folderName(sheet.input.value),problem=nameProblem(name);
    if(problem){sheetFail(sheet,problem);sheet.input.focus();return;}
    if(N.busy)return;N.busy=true;sheet.error.hidden=true;sheet.confirm.disabled=true;
    try{
      const done=await editFolders(copy=>{if(copy.length>=30)return TOO_MANY;copy.push({id:newFolderId(),name:name,open:true,projects:[]});return copy;});
      if(done.ok&&!done.unchanged){closeSheet(false);announce('The folder "'+name+'" was made.');focusList();}
      else if(done.ok){sheetFail(sheet,done.message||TOO_MANY);sheet.confirm.disabled=false;}
      else if(done.stale)closeSheet(false);
      else{sheetFail(sheet,done.message);sheet.confirm.disabled=false;}
    }finally{N.busy=false;}
  };
}
function renameFolderSheet(folder,trigger){
  const sheet=sheetOpen({trigger:trigger,title:'Rename this folder',intro:'Only the name changes.',input:{label:'New name (1 to '+FOLDER_NAME_MAX+' characters)',maxLength:FOLDER_NAME_MAX},confirmLabel:'Rename the folder'});
  sheet.input.value=folder.name;sheet.confirm.className='';sheet.confirm.disabled=false;
  sheet.onConfirm=async()=>{
    const name=folderName(sheet.input.value),problem=nameProblem(name);
    if(problem){sheetFail(sheet,problem);sheet.input.focus();return;}
    if(name===folder.name){closeSheet(true);return;}
    if(N.busy)return;N.busy=true;sheet.error.hidden=true;sheet.confirm.disabled=true;
    try{
      const done=await editFolders(copy=>{const found=copy.find(item=>item.id===folder.id);if(!found)return GONE;found.name=name;return copy;});
      if(done.ok&&!done.unchanged){closeSheet(false);announce('The folder is now called "'+name+'".');focusList();}
      else if(done.ok){sheetFail(sheet,done.message||GONE);sheet.confirm.disabled=false;}
      else if(done.stale)closeSheet(false);
      else{sheetFail(sheet,done.message);sheet.confirm.disabled=false;}
    }finally{N.busy=false;}
  };
}
function deleteFolderSheet(folder,trigger){
  const count=folder.projects.length;
  const sheet=sheetOpen({trigger:trigger,title:'Delete this folder',intro:'The folder "'+folder.name+'" is removed. '+(count?'Its projects go back to your list; ':'')+'nothing else changes: no project is deleted, archived or moved for anyone.',confirmLabel:'Delete the folder',danger:true});
  sheet.confirm.className='danger';sheet.confirm.disabled=false;
  sheet.onConfirm=async()=>{
    if(N.busy)return;N.busy=true;sheet.error.hidden=true;sheet.confirm.disabled=true;
    try{
      const done=await editFolders(copy=>{const left=copy.filter(item=>item.id!==folder.id);return left.length===copy.length?GONE:left;});
      if(done.ok&&!done.unchanged){closeSheet(false);announce('The folder "'+folder.name+'" was deleted. Its projects are back in your list.');focusList();}
      else if(done.ok){closeSheet(false);announce(GONE);}
      else if(done.stale)closeSheet(false);
      else{sheetFail(sheet,done.message);sheet.confirm.disabled=false;}
    }finally{N.busy=false;}
  };
}

/* FC-31.8d (C4): the Review link carries a count of the requests waiting for review: one read when the page loads and one after the review list changes it (no timer).  Hidden at zero, and when the read fails or is refused.
   FC-31.8b2: the count is read only for a signed-in person.  Signed out, or on an address with no sign-in, nothing is asked and the badge stays hidden; the shell's tick reads it once when a sign-in
   becomes known (or the person changes), not again on later ticks. */
const RB={who:null};
function reviewReader(){
  const shell=window.ForgeShell;if(!shell||typeof shell.session!=='function'||signedOutHere())return null;
  const session=shell.session();if(!session||typeof session!=='object')return null;
  return String(session.principal_id||session.device||'signed-in');
}
async function loadReviewBadge(again){
  const badge=$('review-badge');if(!badge)return;
  const hide=()=>{badge.replaceChildren();badge.hidden=true;};
  const shell=window.ForgeShell;if(!shell||typeof shell.get!=='function'){hide();return;}
  const who=reviewReader();
  if(!who){RB.who=null;hide();return;}
  if(!again&&RB.who===who)return;
  RB.who=who;
  try{
    const response=await shell.get('/api/v1/requests?waiting=review');
    if(!response.ok){hide();return;}
    const body=await response.json();
    const list=body&&Array.isArray(body.requests)?body.requests:null;if(!list||!list.length){hide();return;}
    const count=list.length;const text=body.more===true?'30+':String(count);
    badge.replaceChildren(make('span','visually-hidden',' '),make('span','',text),make('span','visually-hidden',count===1&&body.more!==true?' request waiting for review':' requests waiting for review'));
    badge.hidden=false;
  }catch(error){hide();}
}
function wire(){
  const out=$('nav-sign-out');if(out)out.addEventListener('click',signOut);
  const toggle=$('nav-projects-toggle');if(toggle)toggle.addEventListener('click',toggleProjects);
  paintProjects();
  if(typeof document.addEventListener==='function')document.addEventListener('click',event=>{const open=N.menu;if(!open)return;const target=event&&event.target;if(target&&typeof open.popup.contains==='function'&&(open.popup.contains(target)||open.button.contains(target)))return;closeMenu(false);});
  renderUser();loadProjects();loadReviewBadge();
  if(typeof document.addEventListener==='function')document.addEventListener('forgecommand:review-changed',()=>{loadReviewBadge(true);});      /* FC-31.8d: the review list changed a request's state */
  if(typeof document.addEventListener==='function')document.addEventListener('forgecommand:projects-changed',event=>{if(event&&event.detail&&event.detail.source==='work')loadProjects(true);});      /* FC-33.4 (D1): the Work page answered or saw a decision change, so the badges are read again now, not at the next slow refresh */
  const shell=window.ForgeShell;
  if(shell&&typeof shell.onTick==='function')shell.onTick(async()=>{
    renderUser();
    loadReviewBadge();      /* FC-31.8b2: reads only when a sign-in first becomes known or changes; hides the count at sign-out */
    N.ticks+=1;
    const out=signedOutHere();const first=out&&!N.sawOut;N.sawOut=out&&!N.loading;
    if(!N.loaded||N.ticks%REREAD_EVERY===0||first)await loadProjects(true);      /* (FC-37.6c2: read once when the refusal begins, then keep the slow re-read; N.sawOut stays false while a read is in progress, so the next tick tries again) */
  });
}
wire();
window.ForgeSidebar={reload:loadProjects,share:openShare};
})();
