"""FC-32.3, slice B: files and pictures in a project's messages, on the Work page.

The real ``dashboard.js`` runs under node against the fake page and the fake controller of ``tests/work_page_world.py`` (a fake upload and a fake download are added here).  Nothing reaches a network.

* **The + menu** enables Files and Images when the registry says attachments are possible (and says why when it does not); choosing one opens the file picker and nothing else.
* **The picker** uploads each file at once to ``POST /api/v1/documents`` with a status line and a file counter (the page has no bars or timers, and fetch cannot report bytes sent); a chip shows name, size, what the controller found and whether the text was read; Remove takes it away.
* **Errors are plain words** (too large, refused type, a possible secret, rate limit, network down), a refused file never blocks the others, and "send anyway" is offered for a file with findings.
* **Sending** names the files in ``document_ids`` (and ``send_anyway``) of the queue or steer intent; the chips are kept when the send fails and cleared when it succeeds; a file still uploading blocks sending.
* **The thread** shows each file of a message with its name, size, parse status and a Download button (a signed-in request saved as a file, never opened in the page); a removed file says so.
* **The question** about attachments the controller cannot read is a decision card; with no cloud option only Continue is offered.
* **Every text is set as text**, and the page works at 360 px.
"""
from __future__ import annotations

import re
import unittest

from tests import fast_fixtures
from tests.test_work_activity_page import BOOT
from tests.test_work_project_controls_page import EXTRA, ROLES
from tests.work_page_world import PROJECT, TEMPLATES, run_scenario
from tests.composed_pages import page_text


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


UPLOADS = EXTRA + ROLES + r"""
const FakeXHR={sent:[]};      // (the page uploads with fetch; each upload waits here until the scenario answers it)
const uploadFetch=fetchImpl;
fetchImpl=function(url,options){
  if(url==='/api/v1/documents'&&options&&options.method==='POST'){
    return new Promise((resolve,reject)=>{
      const up={url,method:options.method,headers:options.headers,body:options.body,
        respond(status,body){resolve(response(status,body));},fail(){reject(new TypeError('network down'));}};
      FakeXHR.sent.push(up);
    });
  }
  return uploadFetch(url,options);
};
const file=(name,size,type)=>({name,size,type:type||'text/markdown'});
const pick=(id,files)=>{const input=ids[id];input.files=files;fire(input,'change',{});};
const okFile=(n,name,over)=>Object.assign({document_id:'doc-'+String(n).padStart(16,'0'),name,media_type:'text/markdown',size:10,digest:'a'.repeat(64),scan:{status:'clean',summary:'No secrets were found by the controller\'s checks.',findings:[],needs_confirmation:false}},over||{});
const chips=()=>ids['msg-files'].children;
const chipText=()=>chips().map(c=>c.textContent);
const chipButtons=c=>all(c,x=>x.tag==='button').map(b=>b.textContent);
const sentTo=()=>FakeXHR.sent.map(x=>({url:x.url,method:x.method,name:decodeURIComponent(x.headers['X-ForgeCommand-Document-Name']||''),type:x.headers['Content-Type'],auth:!!x.headers['Authorization']}));
const openMenu=()=>{ids['plus-button'].click();};
const entryOf=name=>all(ids['plus-menu'],n=>n.getAttribute('role')==='menuitem'&&n.textContent===name)[0];
"""


def scenario(case: unittest.TestCase, body: str, *, actions: list[str] | None = None) -> dict:
    return run_scenario(case, BOOT + UPLOADS + body, actions=actions)


# ---------------------------------------------------------------------------------------------------- the + menu
class MenuTests(unittest.TestCase):
    def test_files_and_images_are_enabled_and_open_the_picker_and_nothing_else(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 await open_();const out={};
 const clicks={file:0,image:0};ids['msg-file-input'].click=()=>{clicks.file+=1;};ids['msg-image-input'].click=()=>{clicks.image+=1;};
 openMenu();
 out.items=all(ids['plus-menu'],n=>n.getAttribute('role')==='menuitem').map(n=>[n.textContent,n.getAttribute('aria-disabled')]);
 out.text=ids['plus-menu'].textContent;
 ids['msg-text'].value='keep';
 entryOf('Files').click();out.afterFiles={clicks:Object.assign({},clicks),hidden:ids['plus-menu'].hidden,value:ids['msg-text'].value};
 openMenu();entryOf('Images').click();out.afterImages=Object.assign({},clicks);
 out.posts=posts().length;out.sent=sentTo().length;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual([["Files", None], ["Images", None], ["Skills", None]], seen["items"])
        self.assertIn("Text, Markdown, CSV, JSON, PDF and Word (.docx) files, up to 10.0 MB each, 20 files and 25.0 MB in all.", seen["text"])
        self.assertEqual(({"file": 1, "image": 0}, True, "keep"), (seen["afterFiles"]["clicks"], seen["afterFiles"]["hidden"], seen["afterFiles"]["value"]), "the picker opens and the menu closes")
        self.assertEqual({"file": 1, "image": 1}, seen["afterImages"])
        self.assertEqual((0, 0), (seen["posts"], seen["sent"]), "choosing an entry uploads and sends nothing")

    def test_when_attachments_are_not_possible_both_say_why_and_do_nothing(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 world.caps=noAttachCaps();await open_();const out={};
 let clicks=0;ids['msg-file-input'].click=()=>{clicks+=1;};ids['msg-image-input'].click=()=>{clicks+=1;};
 openMenu();
 out.items=all(ids['plus-menu'],n=>n.getAttribute('role')==='menuitem').map(n=>[n.textContent,n.getAttribute('aria-disabled')]);
 out.text=ids['plus-menu'].textContent;
 entryOf('Files').click();entryOf('Images').click();out.clicks=clicks;out.open=!ids['plus-menu'].hidden;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual([["Files", "true"], ["Images", "true"], ["Skills", None]], seen["items"])
        self.assertIn("These credentials cannot ask for work, so they cannot attach files.", seen["text"])
        self.assertEqual((0, True), (seen["clicks"], seen["open"]), "a disabled entry does nothing and the menu stays")

    def test_a_reader_who_cannot_send_cannot_add_files_and_is_told_so(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 as('viewer');await open_();openMenu();
 const out={items:all(ids['plus-menu'],n=>n.getAttribute('role')==='menuitem').map(n=>[n.textContent,n.getAttribute('aria-disabled')]),text:ids['plus-menu'].textContent};
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual([["Files", "true"], ["Images", "true"], ["Skills", "true"]], seen["items"])
        self.assertIn("You cannot send messages in this project.", seen["text"])


# ---------------------------------------------------------------------------------------------------- the picker and the chips
class PickerTests(unittest.TestCase):
    def test_a_chosen_file_is_uploaded_at_once_with_a_status_line_and_becomes_a_chip(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 await open_();const out={};
 pick('msg-file-input',[file('notes.md',2048),file('more.md',10)]);await sleep(5);
 out.sent=sentTo();out.uploading=chipText();
 out.bars=all(ids['msg-files'],n=>n.tag==='progress'||n.tag==='meter').length;
 out.body=FakeXHR.sent[0].body.name;
 FakeXHR.sent[0].respond(200,okFile(1,'notes.md',{size:2048}));await sleep(20);
 out.second=chipText();out.sentNow=FakeXHR.sent.length;
 FakeXHR.sent[1].respond(200,okFile(2,'more.md'));await sleep(20);
 out.done=chipText();out.buttons=chips().map(chipButtons);out.listShown=!ids['msg-files'].hidden;out.progressGone=all(ids['msg-files'],n=>n.tag==='progress').length;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual([{"url": "/api/v1/documents", "method": "POST", "name": "notes.md", "type": "text/markdown", "auth": True}], seen["sent"], "one upload at a time")
        self.assertIn("notes.md (2.0 KB)", seen["uploading"][0])
        self.assertIn("Uploading and checking… file 1 of 2", seen["uploading"][0])
        self.assertIn("Waiting to upload…", seen["uploading"][1], "every chosen file has its chip at once")
        self.assertEqual(0, seen["bars"], "no bar or timer: the page says which file is being sent")
        self.assertEqual("notes.md", seen["body"], "the file itself is the body")
        self.assertIn("No secrets were found by the controller's checks.", seen["second"][0])
        self.assertIn("Uploading and checking… file 2 of 2", seen["second"][1])
        self.assertEqual(2, seen["sentNow"])
        self.assertIn("Text: read as it is.", seen["done"][0])
        self.assertEqual([["Remove"], ["Remove"]], seen["buttons"])
        self.assertEqual((True, 0), (seen["listShown"], seen["progressGone"]))

    def test_a_pdf_a_docx_and_a_picture_say_whether_their_text_was_read(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 await open_();
 pick('msg-file-input',[file('spec.pdf',100,'application/pdf'),file('plan.docx',100,'application/octet-stream'),file('scan.docx',100,'application/octet-stream')]);
 await sleep(5);FakeXHR.sent[0].respond(200,okFile(1,'spec.pdf',{media_type:'application/pdf',text:{status:'extracted',reason:null}}));await sleep(20);
 FakeXHR.sent[1].respond(200,okFile(2,'plan.docx',{media_type:'application/vnd.openxmlformats-officedocument.wordprocessingml.document',text:{status:'extracted',reason:'only the first 2 MB of its text is kept'}}));await sleep(20);
 FakeXHR.sent[2].respond(200,okFile(3,'scan.docx',{media_type:'application/vnd.openxmlformats-officedocument.wordprocessingml.document',scan:{status:'not_scanned',summary:'Not scanned: the document\'s text could not be read here (it has no text in it (it may be made of pictures)), so check it yourself before you send it.',findings:[],needs_confirmation:false},text:{status:'failed',reason:'it has no text in it (it may be made of pictures)'}}));await sleep(20);
 pick('msg-image-input',[file('shot.png',500,'image/png')]);await sleep(5);FakeXHR.sent[3].respond(200,okFile(4,'shot.png',{media_type:'image/png',scan:{status:'not_scanned',summary:'Not scanned: pictures and PDF files cannot be checked for secrets, so check this one yourself before you send it.',findings:[]}}));await sleep(20);
 console.log(JSON.stringify({chips:chipText()}));process.exit(0);})();
""")
        pdf, docx, unread, picture = seen["chips"]
        self.assertIn("Text read locally.", pdf)
        self.assertIn("Text read locally.", docx)
        self.assertIn("Could not be read as text (it has no text in it (it may be made of pictures)). It is still attached.", unread)
        self.assertIn("Picture: not read here.", picture)
        self.assertIn("only if cloud use is allowed for the request", picture)

    def test_remove_takes_a_chip_away_and_an_upload_that_was_removed_is_ignored(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 await open_();const out={};
 pick('msg-file-input',[file('a.md',10),file('b.md',10)]);
 FakeXHR.sent[0].respond(200,okFile(1,'a.md'));await sleep(20);
 FakeXHR.sent[1].respond(200,okFile(2,'b.md'));await sleep(20);
 labelled(chips()[0],'Remove').click();out.after=chipText();
 pick('msg-file-input',[file('c.md',10)]);labelled(chips()[1],'Remove').click();out.removedWhileUploading=chipText();
 FakeXHR.sent[2].respond(200,okFile(3,'c.md'));await sleep(20);out.late=chipText();
 ids['msg-text'].value='go';await 0;fire(ids.composer,'submit',{});await sleep(150);
 out.sent=posts().map(p=>p.params.document_ids);
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(1, len(seen["after"]))
        self.assertIn("b.md", seen["after"][0])
        self.assertEqual(1, len(seen["removedWhileUploading"]))
        self.assertEqual(1, len(seen["late"]), "the answer for a removed file changes nothing")
        self.assertEqual([["doc-0000000000000002"]], seen["sent"], "only the file still there is sent")


# ---------------------------------------------------------------------------------------------------- errors in plain words
class ErrorTests(unittest.TestCase):
    def test_each_refusal_is_in_words_and_never_blocks_the_other_files(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 await open_();
 pick('msg-file-input',[file('prog.sh',10),file('big.md',11*1024*1024),file('empty.md',0),file('a.md',10),file('b.md',10),file('c.md',10),file('d.md',10)]);
 await sleep(5);
 FakeXHR.sent[0].respond(400,{message:'This file looks like a program or another binary file, so it was not accepted. Attach text and Markdown files.'});await sleep(10);
 FakeXHR.sent[1].respond(200,okFile(1,'a.md'));await sleep(10);
 FakeXHR.sent[2].respond(429,{message:'You have uploaded 20 files in the last 10 minutes, which is the limit. Wait a few minutes, then try again.'});await sleep(10);
 FakeXHR.sent[3].fail();await sleep(10);
 FakeXHR.sent[4].respond(413,{});await sleep(10);
 console.log(JSON.stringify({chips:chipText(),uploads:FakeXHR.sent.length}));process.exit(0);})();
""")
        text = seen["chips"]
        self.assertIn("Not attached: This file looks like a program or another binary file, so it was not accepted.", text[0])
        self.assertIn("Not attached: This file is larger than 10.0 MB. Split it into smaller files, or attach only the part that matters.", text[1])
        self.assertIn("Not attached: This file is empty, so there is nothing to attach.", text[2])
        self.assertIn("No secrets were found", text[3])
        self.assertIn("Not attached: You have uploaded 20 files in the last 10 minutes", text[4])
        self.assertIn("Not attached: The controller could not be reached, so this file was not uploaded.", text[5])
        self.assertIn("Not attached: This file is larger than 10 MB. Split it into smaller files", text[6])
        self.assertEqual(5, seen["uploads"], "the too-large and the empty file never left the page")

    def test_a_message_can_hold_at_most_the_registrys_number_of_files_and_bytes(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 world.caps=defaultCaps();world.caps.attachments.work_messages.max_files=2;world.caps.attachments.work_messages.max_total_bytes=3000;
 await open_();
 pick('msg-file-input',[file('a.md',1000),file('b.md',1500),file('c.md',100),file('d.md',900)]);await sleep(5);
 FakeXHR.sent[0].respond(200,okFile(1,'a.md'));await sleep(20);FakeXHR.sent[1].respond(200,okFile(2,'b.md'));await sleep(20);
 console.log(JSON.stringify({chips:chipText(),uploads:FakeXHR.sent.length}));process.exit(0);})();
""")
        self.assertIn("A message can have at most 2 files.", seen["chips"][2])
        self.assertIn("A message can have at most 2 files.", seen["chips"][3])
        self.assertEqual(2, seen["uploads"])

    def test_a_signed_out_token_asks_for_a_new_one(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 await open_();pick('msg-file-input',[file('a.md',10)]);
 FakeXHR.sent[0].respond(401,{});await sleep(20);
 console.log(JSON.stringify({chips:chipText(),panel:ids['token-panel'].hidden,help:ids['token-help'].textContent}));process.exit(0);})();
""")
        self.assertIn("This controller no longer accepts the saved access token. Enter a new one.", seen["chips"][0])
        self.assertEqual(False, seen["panel"])

    def test_a_file_with_possible_secrets_needs_send_anyway_before_it_can_be_sent(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 await open_();const out={};
 pick('msg-file-input',[file('env.txt',40,'text/plain')]);
 FakeXHR.sent[0].respond(200,okFile(1,'env.txt',{media_type:'text/plain',scan:{status:'findings',summary:'1 possible secret found (line 1): aws-key.',findings:[{line:1,rule:'aws-key'}],needs_confirmation:true}}));await sleep(20);
 out.chip=chipText()[0];out.boxes=all(ids['msg-files'],n=>n.tag==='input').length;
 ids['msg-text'].value='Use the env file';fire(ids.composer,'submit',{});await sleep(100);
 out.refused=ids['msg-error'].textContent;out.posts=posts().length;
 const box=all(ids['msg-files'],n=>n.tag==='input')[0];box.checked=true;fire(box,'change',{});
 fire(ids.composer,'submit',{});await sleep(150);
 out.params=posts().map(p=>[p.intent,p.params.document_ids,p.params.send_anyway]);
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertIn("1 possible secret found (line 1): aws-key.", seen["chip"])
        self.assertIn("Send anyway (I have checked this file is safe to share)", seen["chip"])
        self.assertEqual(1, seen["boxes"])
        self.assertIn("The file env.txt may contain secrets. Remove it, or check \"Send anyway\"", seen["refused"])
        self.assertEqual(0, seen["posts"], "nothing was sent")
        self.assertEqual([["project.instruction.queue", ["doc-0000000000000001"], ["doc-0000000000000001"]]], seen["params"])


# ---------------------------------------------------------------------------------------------------- sending
class SendTests(unittest.TestCase):
    def test_queue_and_steer_carry_the_files_and_the_chips_are_cleared_after_a_success(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 world.project.active_request_id='rq-0123456789abcdef';world.project.requests=[{request_id:'rq-0123456789abcdef',state:'WORKING'}];
 await open_();const out={};
 pick('msg-file-input',[file('a.md',10),file('b.md',20)]);
 FakeXHR.sent[0].respond(200,okFile(1,'a.md'));await sleep(20);FakeXHR.sent[1].respond(200,okFile(2,'b.md'));await sleep(20);
 ids['msg-text'].value='Read both';fire(ids.composer,'submit',{});await sleep(150);
 out.queue=posts().map(p=>[p.intent,p.target,p.params]);out.chipsAfter=chips().length;out.hiddenAfter=ids['msg-files'].hidden;
 out.queued=ids['queued-list'].textContent;
 pick('msg-file-input',[file('c.md',5)]);FakeXHR.sent[2].respond(200,okFile(3,'c.md'));await sleep(20);
 fire(ids['mode-steer'],'click',{});ids['msg-text'].value='Look at c too';fire(ids.composer,'submit',{});await sleep(150);
 out.steer=posts().slice(1).map(p=>[p.intent,p.target,p.params]);
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual([["project.instruction.queue", PROJECT, {"text": "Read both", "document_ids": ["doc-0000000000000001", "doc-0000000000000002"]}]], seen["queue"])
        self.assertEqual((0, True), (seen["chipsAfter"], seen["hiddenAfter"]))
        self.assertEqual([["request.direction", "rq-0123456789abcdef", {"direction": "Look at c too", "interrupt": False, "document_ids": ["doc-0000000000000003"]}]], seen["steer"])

    def test_a_file_still_uploading_blocks_sending_and_a_failed_send_keeps_the_chips(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 await open_();const out={};
 pick('msg-file-input',[file('a.md',10)]);
 ids['msg-text'].value='Go';fire(ids.composer,'submit',{});await sleep(100);
 out.waiting=ids['msg-error'].textContent;out.posts=posts().length;
 FakeXHR.sent[0].respond(200,okFile(1,'a.md'));await sleep(20);
 world.intentStatus=422;world.intentBody={message:'One of the attached files is not available any more. Attach the file again. Nothing was queued.'};
 fire(ids.composer,'submit',{});await sleep(150);
 out.failed={error:ids['msg-error'].textContent,chips:chips().length,text:ids['msg-text'].value};
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertIn("Wait for the files to finish uploading first. Your message is still in the box.", seen["waiting"])
        self.assertEqual(0, seen["posts"])
        self.assertIn("One of the attached files is not available any more.", seen["failed"]["error"])
        self.assertEqual((1, "Go"), (seen["failed"]["chips"], seen["failed"]["text"]), "the file and the words are kept so the person can try again")


# ---------------------------------------------------------------------------------------------------- the thread
class ThreadTests(unittest.TestCase):
    ATTACHED = r"""
setMessages(3);
world.messages[2]=mkMessage(3,{body:'Please read these',attachments:[
  {document_id:'doc-0000000000000001',name:'notes.md',media_type:'text/markdown',size_bytes:2048,kind:'text',parse:'plain',parse_words:'Text: read as it is.',removed:false,download:'/api/v1/documents/doc-0000000000000001'},
  {document_id:'doc-0000000000000002',name:'<img src=x onerror=alert(1)>.docx',media_type:'x',size_bytes:300,kind:'docx',parse:'unread',parse_words:'Could not be read as text (it has no text in it). It is attached, and agents get the file itself.',removed:false,download:'/api/v1/documents/doc-0000000000000002'},
  {document_id:'doc-0000000000000003',name:'old.pdf',media_type:'application/pdf',size_bytes:100,kind:'pdf',parse:'read',parse_words:'Text read locally.',removed:true,download:'/api/v1/documents/doc-0000000000000003'},
  {document_id:'doc-0000000000000004',name:'evil',media_type:'x',size_bytes:1,kind:'text',parse:'plain',parse_words:'x',removed:false,download:'https://elsewhere.example.test/x'}]});
"""

    def test_a_message_shows_each_file_with_name_size_status_and_a_download(self) -> None:
        seen = scenario(self, self.ATTACHED + r"""
(async()=>{
 await open_();const out={};
 const node=thread().children[2];const list=all(node,n=>n.className==='msg-files plain')[0];
 out.rows=list.children.map(r=>r.textContent);out.buttons=list.children.map(chipButtons);
 out.tags=[];walk(node,n=>out.tags.push(n.tag));
 out.other=all(thread().children[0],n=>n.className==='msg-files plain').length;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        rows = seen["rows"]
        self.assertIn("notes.md (2.0 KB)", rows[0])
        self.assertIn("Text: read as it is.", rows[0])
        self.assertIn("<img src=x onerror=alert(1)>.docx (300 bytes)", rows[1], "a name is only text")
        self.assertIn("Could not be read as text (it has no text in it).", rows[1])
        self.assertIn("This file was removed.", rows[2])
        self.assertEqual([["Download"], ["Download"], [], []], seen["buttons"], "no download for a removed file or for an address that is not the controller's own")
        self.assertEqual([], [tag for tag in seen["tags"] if tag in {"img", "script", "iframe"}])
        self.assertEqual(0, seen["other"], "a message with no files shows none")

    def test_download_is_a_signed_in_request_saved_as_a_file_and_never_opened_in_the_page(self) -> None:
        seen = scenario(self, self.ATTACHED + r"""
(async()=>{
 const gets=[];const links=[];
 const inner=fetchImpl;fetchImpl=async function(url,options){if(url.startsWith('/api/v1/documents/')){gets.push({url,auth:!!(options&&options.headers&&options.headers.Authorization)});return {status:200,ok:true,headers:{get:()=>null},blob:async()=>({size:5})};}return inner(url,options);};
 URL.createObjectURL=()=>'blob:test';URL.revokeObjectURL=()=>{};
 const make=doc.createElement.bind(doc);doc.createElement=tag=>{const n=make(tag);if(tag==='a')links.push(n);return n;};
 await open_();
 const list=all(thread().children[2],n=>n.className==='msg-files plain')[0];
 labelled(list.children[0],'Download').click();await sleep(60);
 console.log(JSON.stringify({gets,links:links.map(l=>({download:l.download,href:l.href,rel:l.rel}))}));process.exit(0);})();
""")
        self.assertEqual([{"url": "/api/v1/documents/doc-0000000000000001", "auth": True}], seen["gets"])
        self.assertEqual([{"download": "notes.md", "href": "blob:test", "rel": "noopener"}], seen["links"], "saved under its name through a temporary link")

    def test_a_download_the_controller_refuses_is_told_in_words(self) -> None:
        seen = scenario(self, self.ATTACHED + r"""
(async()=>{
 const inner=fetchImpl;fetchImpl=async function(url,options){if(url.startsWith('/api/v1/documents/'))return response(404,{message:'Document doc-0000000000000001 is not known.'});return inner(url,options);};
 await open_();
 labelled(all(thread().children[2],n=>n.className==='msg-files plain')[0].children[0],'Download').click();await sleep(60);
 console.log(JSON.stringify({status:ids['project-status'].textContent}));process.exit(0);})();
""")
        self.assertEqual("This file is not available to you any more, so it was not downloaded.", seen["status"])

    def test_the_queued_box_lists_the_files_an_instruction_holds(self) -> None:
        seen = scenario(self, r"""
(async()=>{
 world.instructions=[{instruction_id:'in-0000000000000001',position:1,text:'Later',author_id:'p-alice',state:'QUEUED',reason_code:null,request_id:null,created_at:'t',state_at:'t',
   attachments:[{document_id:'doc-0000000000000001',name:'notes.md',media_type:'text/markdown',size_bytes:2048,kind:'text',parse:'plain',parse_words:'Text: read as it is.',removed:false,download:'/api/v1/documents/doc-0000000000000001'}]}];
 world.project.queued_instructions=1;
 await open_();ids['queued-toggle'].click();await sleep(20);
 console.log(JSON.stringify({text:ids['queued-list'].textContent}));process.exit(0);})();
""")
        self.assertIn("notes.md (2.0 KB)", seen["text"])
        self.assertIn("Text: read as it is.", seen["text"])


# ---------------------------------------------------------------------------------------------------- FC-37.10: a failed file asks before the message goes
class FailedFileTests(unittest.TestCase):
    ASK = r"""
const refuse=async(name,message)=>{pick('msg-file-input',[file(name,10)]);const up=FakeXHR.sent[FakeXHR.sent.length-1];up.respond(400,{message:message||'Not accepted.'});await sleep(20);};
const accept=async(n,name)=>{pick('msg-file-input',[file(name,10)]);FakeXHR.sent[FakeXHR.sent.length-1].respond(200,okFile(n,name));await sleep(20);};
const sheet=()=>({title:ids['sheet-title'].textContent,body:ids['sheet-body'].textContent,confirm:ids['sheet-confirm'].textContent,intro:ids['sheet-intro'].textContent});
const submit=async()=>{fire(ids.composer,'submit',{});await sleep(150);};
const ask=(n,over)=>dec(n,Object.assign({source:'clarification',source_ref:'rq-0123456789abcdef:abcdef012345',prompt:'Which file should change?',recommended:null,alternative:null,allows_text:true,typed_answer:true,text_answer:{allowed:true,why:null},created_at:'2026-10-26T09:0'+n+':00+00:00'},over||{}));
"""

    def run_(self, body: str) -> dict:
        return scenario(self, self.ASK + body)

    def test_queue_and_steer_ask_and_confirming_sends_once_with_only_the_ready_file(self) -> None:
        seen = self.run_(r"""
(async()=>{
 world.project.active_request_id='rq-0123456789abcdef';world.project.requests=[{request_id:'rq-0123456789abcdef',state:'WORKING'}];
 await open_();const out={};
 await accept(1,'ok.md');await refuse('bad.exe','Programs are not accepted.');
 ids['msg-text'].value='Queue this';await submit();
 out.queueAsk=sheet();out.queuePosts=posts().length;out.queueBox=ids['msg-text'].value;out.queueRows=chips().length;
 ids['sheet-confirm'].click();await sleep(250);
 out.queue=posts().map(p=>[p.intent,p.params.document_ids]);out.rowsAfter=chipText();
 await accept(3,'two.md');await refuse('bad2.exe','Still no.');
 fire(ids['mode-steer'],'click',{});ids['msg-text'].value='Steer this';await submit();
 out.steerAsk=sheet();out.steerPosts=posts().length;
 ids['sheet-confirm'].click();await sleep(250);
 out.steer=posts().slice(1).map(p=>[p.intent,p.params.document_ids]);
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual("Send without this file?", seen["queueAsk"]["title"])
        self.assertEqual("Send without it", seen["queueAsk"]["confirm"])
        self.assertIn("bad.exe: Programs are not accepted.", seen["queueAsk"]["body"])
        self.assertNotIn("ok.md", seen["queueAsk"]["body"])
        self.assertEqual((0, "Queue this", 2), (seen["queuePosts"], seen["queueBox"], seen["queueRows"]))
        self.assertEqual([["project.instruction.queue", ["doc-0000000000000001"]]], seen["queue"])
        self.assertEqual(0, len(seen["rowsAfter"]))                                             # sent: the chips are cleared as for any success
        self.assertEqual(("Send without this file?", 1), (seen["steerAsk"]["title"], seen["steerPosts"]))
        self.assertEqual([["request.direction", ["doc-0000000000000003"]]], seen["steer"])

    def test_an_answer_with_a_refused_file_asks_and_confirming_sends_the_answer_once(self) -> None:
        seen = self.run_(r"""
(async()=>{
 setMessages(6);D.decisions=[ask(5)];world.project.pending_decisions=1;world.facts={state:'PENDING'};
 await open_();const out={};
 await refuse('bad.exe','No programs.');
 ids['msg-text'].value='Change docs/index.md';await submit();
 out.ask=sheet();out.answers=posts().filter(p=>p.intent==='decision.answer').length;
 ids['sheet-confirm'].click();await sleep(250);
 out.sent=posts().filter(p=>p.intent==='decision.answer').map(p=>[p.target,p.params]);out.all=posts().length;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual("Send without this file?", seen["ask"]["title"])
        self.assertEqual(0, seen["answers"])
        self.assertEqual([["dc-0000000000000005", {"choice": "other", "text": "Change docs/index.md"}]], seen["sent"])
        self.assertEqual(1, seen["all"])

    def test_cancel_and_escape_keep_the_row_and_the_words_and_the_next_send_asks_again(self) -> None:
        seen = self.run_(r"""
(async()=>{
 await open_();const out={};ids['msg-text'].parent=doc.body;
 await refuse('bad.exe');ids['msg-text'].value='Words';
 const state=()=>({title:ids['sheet-title'].textContent,hidden:ids['action-sheet'].hidden,posts:posts().length,box:ids['msg-text'].value,rows:chips().length,focus:doc.activeElement===ids['msg-text']});
 await submit();out.first=state();
 ids['sheet-cancel'].click();await sleep(20);out.cancel=state();
 await submit();out.second=state();
 key(ids['action-sheet'],'Escape');await sleep(20);out.escape=state();
 await submit();out.third=state();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertFalse(seen["first"]["hidden"])
        for step in ("cancel", "escape"):
            self.assertEqual((True, 0, "Words", 1, True), tuple(seen[step][k] for k in ("hidden", "posts", "box", "rows", "focus")), step)
        self.assertFalse(seen["second"]["hidden"])
        self.assertFalse(seen["third"]["hidden"])

    def test_no_refused_file_means_no_sheet_and_removing_the_refused_file_first_means_no_question(self) -> None:
        seen = self.run_(r"""
(async()=>{
 await open_();const out={};
 await accept(1,'ok.md');ids['msg-text'].value='Plain';await submit();
 out.plain={title:ids['sheet-title'].textContent,posts:posts().length};
 await refuse('bad.exe');
 const remove=all(ids['msg-files'],n=>n.tag==='button').filter(b=>b.textContent==='Remove')[0];remove.click();await sleep(20);
 ids['msg-text'].value='After removing';await submit();
 out.removed={title:ids['sheet-title'].textContent,posts:posts().length};
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(("", 1), (seen["plain"]["title"], seen["plain"]["posts"]))
        self.assertEqual(("", 2), (seen["removed"]["title"], seen["removed"]["posts"]))

    def test_an_upload_running_an_unticked_finding_or_files_with_an_answer_keep_their_own_words_and_open_no_sheet(self) -> None:
        seen = self.run_(r"""
(async()=>{
 await open_();const out={};
 await refuse('bad.exe');
 pick('msg-file-input',[file('slow.md',10)]);
 ids['msg-text'].value='Wait';await submit();
 out.uploading={title:ids['sheet-title'].textContent,error:ids['msg-error'].textContent,posts:posts().length};
 FakeXHR.sent[FakeXHR.sent.length-1].respond(200,okFile(1,'env.txt',{media_type:'text/plain',scan:{status:'findings',summary:'1 possible secret found.',findings:[{line:1}],needs_confirmation:true}}));await sleep(20);
 await submit();
 out.found={title:ids['sheet-title'].textContent,error:ids['msg-error'].textContent,posts:posts().length};
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(("", 0), (seen["uploading"]["title"], seen["uploading"]["posts"]))
        self.assertIn("Wait for the files to finish uploading first", seen["uploading"]["error"])
        self.assertEqual(("", 0), (seen["found"]["title"], seen["found"]["posts"]))
        self.assertIn("may contain secrets", seen["found"]["error"])
        seen = self.run_(r"""
(async()=>{
 setMessages(6);D.decisions=[ask(5)];world.project.pending_decisions=1;world.facts={state:'PENDING'};
 await open_();
 await accept(1,'ok.md');await refuse('bad.exe');
 ids['msg-text'].value='An answer';await submit();
 console.log(JSON.stringify({title:ids['sheet-title'].textContent,error:ids['msg-error'].textContent,posts:posts().length}));process.exit(0);})();
""")
        self.assertEqual(("", 0), (seen["title"], seen["posts"]))
        self.assertIn("Files cannot go with an answer", seen["error"])

    def test_a_file_refused_while_the_question_is_open_stays_and_is_asked_about_next_and_markup_is_text(self) -> None:
        seen = self.run_(r"""
(async()=>{
 await open_();const out={};
 await refuse('<b>x</b>.exe','No <i>programs</i>.');
 ids['msg-text'].value='Words';await submit();
 out.markup=all(ids['sheet-body'],n=>n.tag==='b'||n.tag==='i').length;out.text=ids['sheet-body'].textContent;
 await refuse('late.exe','Late.');
 ids['sheet-confirm'].click();await sleep(250);
 out.again={body:ids['sheet-body'].textContent,posts:posts().length,rows:chipText().length};
 ids['sheet-confirm'].click();await sleep(250);
 out.done=posts().length;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(0, seen["markup"])
        self.assertIn("<b>x</b>.exe: No <i>programs</i>.", seen["text"])
        self.assertIn("late.exe: Late.", seen["again"]["body"])
        self.assertNotIn("<b>x</b>", seen["again"]["body"])
        self.assertEqual((0, 1), (seen["again"]["posts"], seen["again"]["rows"]))
        self.assertEqual(1, seen["done"])

    def test_a_project_that_changed_while_the_question_was_open_sends_and_removes_nothing(self) -> None:
        seen = self.run_(r"""
(async()=>{
 await open_();const out={};
 await refuse('bad.exe');ids['msg-text'].value='Words';await submit();
 world.projectStatus=404;ids.refresh.click();await sleep(150);      // the project is no longer here: the page's place changes under the open question
 out.open=ids['sheet-title'].textContent;
 ids['sheet-confirm'].click();await sleep(250);
 out.posts=posts().length;out.rows=chipText().length;out.said=ids['action-status'].textContent+'|'+ids['project-status'].textContent;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual("Send without this file?", seen["open"])
        self.assertEqual((0, 1), (seen["posts"], seen["rows"]))
        self.assertIn("nothing was sent", seen["said"])


# ---------------------------------------------------------------------------------------------------- the question about attachments
class QuestionTests(unittest.TestCase):
    CARD = r"""
const analysis=(n,over)=>dec(n,Object.assign({source:'cloud_analysis',source_ref:'rq-0123456789abcdef',
  prompt:'No local image or document analysis is available for this request.\nThis request has 1 picture.',
  recommended:{label:'Allow cloud access for this request',action:'request.allow_cloud'},alternative:{label:'Continue without image or document analysis',action:'request.continue_without_analysis'},allows_text:false},over||{}));
function seed(over){setMessages(6);world.messages[4]=mkMessage(5,{kind:'decision',author:'controller',body:'No local image or document analysis is available for this request.',refs:{decision:'dc-0000000000000005'}});
  world.project.pending_decisions=1;D.decisions=[analysis(5,over)];}
const card=()=>thread().children[4].children.find(c=>c.className==='decision-card');
const cardButtons=()=>all(card(),x=>x.tag==='button').map(b=>b.textContent);
"""

    def test_both_answers_are_offered_with_what_each_does_and_only_continue_when_cloud_cannot_be_offered(self) -> None:
        seen = scenario(self, self.CARD + r"""
(async()=>{
 as('owner');seed();start(process.argv[1],'/work/__PROJECT__');await sleep(250);world.facts={state:'PENDING'};
 const radios=()=>all(card(),x=>x.tag==='input');const labels=()=>all(card(),x=>x.className==='opt-label').map(x=>x.textContent);
 const out={both:labels(),values:radios().map(r=>r.value),checked:radios().filter(r=>r.checked).length,descs:all(card(),x=>x.className==='opt-desc').map(x=>x.textContent)};
 const first=radios()[0];first.checked=true;fire(first,'change');all(card(),x=>x.tag==='button')[0].click();await sleep(120);out.sent=posts();out.sheet=ids['sheet-title'].textContent;
 seed({recommended:null});fire(ids.refresh,'click');await sleep(250);out.only=labels();out.onlyValues=radios().map(r=>r.value);
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(["Allow cloud access for this request", "Continue without image or document analysis"], seen["both"])
        self.assertEqual((["recommended", "alternative"], 0), (seen["values"], seen["checked"]))
        self.assertIn("allows cloud access for this request only", seen["descs"][0])      # the fixture has no record description, so the action words are shown
        self.assertEqual("", seen["sheet"], "the answer is sent directly, with no confirmation sheet")
        (sent,) = seen["sent"]
        self.assertEqual(("decision.answer", "dc-0000000000000005", {"choice": "recommended"}, "d" * 64), (sent["intent"], sent["target"], sent["params"], sent["digest"]))
        self.assertEqual((["Continue without image or document analysis"], ["alternative"]), (seen["only"], seen["onlyValues"]))


# ---------------------------------------------------------------------------------------------------- the markup and the style
class MarkupTests(unittest.TestCase):
    HTML = page_text("dashboard.html")
    CSS = (TEMPLATES / "dashboard.css").read_text(encoding="utf-8")
    JS = (TEMPLATES / "dashboard.js").read_text(encoding="utf-8")

    def test_the_chips_and_the_two_pickers_sit_in_the_composer_and_nothing_is_inline(self) -> None:
        order = [self.HTML.index(marker) for marker in ('id="msg-text"', 'id="msg-files"', 'id="msg-file-input"', 'id="msg-image-input"', 'class="composer-bar"')]
        self.assertEqual(sorted(order), order)
        self.assertRegex(self.HTML, r'<input id="msg-image-input" type="file" multiple accept="image/png,image/jpeg,image/webp,image/gif" hidden')
        self.assertNotRegex(self.HTML, r"<[^>]+\sstyle=")
        self.assertNotRegex(self.HTML, r"\son[a-z]+=")

    def test_nothing_is_built_from_markup_and_no_file_content_is_read(self) -> None:
        block = self.JS[self.JS.index("FC-32.3: files and pictures in a message"):self.JS.index("FC-31.3 (D-091): the activity pill")]
        for forbidden in ("innerHTML", "insertAdjacentHTML", "outerHTML", "document.write", "FileReader", "eval(", "new Function"):
            self.assertNotIn(forbidden, block, forbidden)
        self.assertIn("textContent", self.JS)

    def test_the_chips_work_at_a_phone_width(self) -> None:
        self.assertRegex(self.CSS, r"\.msg-file\{[^}]*overflow-wrap:anywhere[^}]*min-inline-size:0")
        self.assertRegex(self.CSS, r"@media \(max-width:480px\)\{\.msg-file\{")


if __name__ == "__main__":
    unittest.main()
