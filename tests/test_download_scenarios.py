"""R22-DOWNLOADS: a download on the Work page saves the controller's bytes exactly, through the shared answer reader.

The real served page and its real scripts, ``theme.js`` and ``shell.js`` included, run on the small DOM of ``tests/modal_world.py``.  Every answer is a real ``Response``, so a body
can be read only once.  The file served for a download holds a byte order mark and bytes that are not UTF-8, so a download that goes through text cannot pass.
"""
from __future__ import annotations

import json
import unittest

from tests import fast_fixtures
from tests.modal_world import run_scenario
from tests.test_admin_pages import run_node
from tests.test_modal_sheets import BASE, REQUEST_VIEW
from tests.test_post_refusal_scenarios import READER
from tests.test_read_refusal_scenarios import words_for


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


PJ_ID = REQUEST_VIEW["work_project_id"]
# a UTF-8 byte order mark, "# ", then bytes that no UTF-8 decoder gives back unchanged
FILE_BYTES = [0xEF, 0xBB, 0xBF, 0x23, 0x20, 0xFF, 0xFE, 0x00, 0x80, 0xC3, 0x0D, 0x0A]
FILE_TYPE = "application/octet-stream"
DOCUMENT_ID = "doc-0123456789abcdef"
DOWNLOAD = "/api/v1/documents/" + DOCUMENT_ID

DOCUMENT = {"document_id": DOCUMENT_ID, "name": "plan.md", "media_type": "text/markdown", "size_bytes": len(FILE_BYTES), "digest": "a" * 64, "kind": "text",
            "scan": {"status": "clean", "summary": "No secrets were found.", "sent_anyway": False}, "direction_id": None, "download": DOWNLOAD}
ATTACHMENT = {"document_id": DOCUMENT_ID, "name": "notes.md", "media_type": "text/markdown", "size_bytes": len(FILE_BYTES), "kind": "text", "parse": "plain",
              "parse_words": "Text: read as it is.", "removed": False, "download": DOWNLOAD}
MESSAGE = {"message_id": "m-0000000000000001", "seq": 1, "kind": "operator", "author": "person:member-alice", "model_text": False, "body": "Please read this", "refs": {},
           "created_at": "2026-10-26T09:01:00+00:00", "attachments": [ATTACHMENT]}

# every answer is a real Response; what was read from each body, and how often, is kept in `answers`
REAL = r"""
const answers=[];const saved=[];const links=[];
const real=(url,status,data,type,ours)=>{
  const headers={'Content-Type':type};if(ours)headers['X-ForgeCommand-Data-Boundary']='private-network';
  const made=new Response(data,{status:status,headers:headers});const record={url:url,status:status,calls:[]};answers.push(record);
  for(const name of ['arrayBuffer','text','json','blob']){const inner=made[name].bind(made);made[name]=()=>{record.calls.push(name);return inner();};}
  return made;};
const asJson=(url,status,body)=>real(url,status,JSON.stringify(body),'application/json',true);
URL.createObjectURL=blob=>{saved.push(blob);return 'blob:test';};URL.revokeObjectURL=()=>{};
const make=doc.createElement.bind(doc);doc.createElement=tag=>{const node=make(tag);if(tag==='a')links.push(node);return node;};
const DOWNLOAD=__DOWNLOAD__;
const FILE=()=>real(DOWNLOAD,200,new Uint8Array(__BYTES__),__TYPE__,true);
const downloaded=async()=>{const list=[];for(const blob of saved)list.push({type:blob.type,bytes:Array.from(new Uint8Array(await blob.arrayBuffer()))});return list;};
""".replace("__DOWNLOAD__", json.dumps(DOWNLOAD)).replace("__BYTES__", json.dumps(FILE_BYTES)).replace("__TYPE__", json.dumps(FILE_TYPE))

REQUEST_PAGE = r"""
const VIEWS=__VIEWS__;
ROUTES=(url,method,body)=>{
  if(url===DOWNLOAD)return SERVE();
  if(url.startsWith('/api/v1/requests'))return asJson(url,200,{requests:VIEWS});
  if(url.startsWith('/api/v1/attention'))return asJson(url,200,{items:[]});
  if(url.startsWith('/api/v1/repositories'))return asJson(url,200,{data:[{repository_id:'example/repository'}]});
  const known=common(url,method,body);return known?asJson(url,known[0],known[1]):asJson(url,404,{schema_version:'1.0',error:'not_found'});};
boot(['theme.js','shell.js','sidebar.js','dashboard.js']);await sleep(500);
['card-requests-body','card-needs-body'].forEach(id=>{const n=$(id);if(n)n.hidden=false;});
const LABEL='Download plan.md';const STATUS='action-status';
""".replace("__VIEWS__", json.dumps([dict(REQUEST_VIEW, documents=[DOCUMENT])]))

ATTACHMENT_PAGE = r"""
const PROJECT=__PROJECT__;
const WORK_PROJECT={work_project_id:PROJECT,name:'Project 1',state:'ACTIVE',role:'owner',pending_decisions:0,latest_seq:1,updated_at:'2026-10-26T09:30:00+00:00',created_at:'2026-10-26T09:00:00+00:00',
  members:[{member_id:'member-alice',role:'owner'}],repositories:['example/repository'],requests:[],active_request_id:null,queued_instructions:0};
const MESSAGES={schema_version:'1.0',work_project_id:PROJECT,first_seq:1,last_seq:1,latest_seq:1,has_more:false,messages:[__MESSAGE__]};
const base='/api/v1/work-projects/'+PROJECT;
ROUTES=(url,method,body)=>{
  if(url===DOWNLOAD)return SERVE();
  if(url===base)return asJson(url,200,{schema_version:'1.0',work_project:WORK_PROJECT});
  if(url.startsWith(base+'/messages'))return asJson(url,200,url.includes('after=')?Object.assign({},MESSAGES,{messages:[]}):MESSAGES);
  if(url===base+'/instructions')return asJson(url,200,{schema_version:'1.0',work_project_id:PROJECT,instructions:[]});
  if(url.startsWith('/api/v1/requests'))return asJson(url,200,{requests:[]});
  if(url.startsWith('/api/v1/attention'))return asJson(url,200,{items:[]});
  const known=common(url,method,body);return known?asJson(url,known[0],known[1]):asJson(url,404,{schema_version:'1.0',error:'not_found'});};
boot(['theme.js','shell.js','sidebar.js','dashboard.js']);await sleep(500);
const LABEL='Download notes.md';const STATUS='project-status';
""".replace("__PROJECT__", json.dumps(PJ_ID)).replace("__MESSAGE__", json.dumps(MESSAGE))

CLICK = r"""
const found=select(doc.body,'button').find(b=>b.getAttribute('aria-label')===LABEL);
out.found=!!found;if(found)found.click();await sleep(150);
out.said=$(STATUS).textContent;out.saved=await downloaded();
out.names=links.filter(l=>l.download).map(l=>l.download);
out.downloads=answers.filter(a=>a.url===DOWNLOAD);out.answers=answers;
out.token=store['forgecommand.token']||null;
"""

PROXY_403 = "()=>real(DOWNLOAD,403,'<html><body><h1>403 Forbidden</h1></body></html>','text/html',false)"
GONE_404 = "()=>asJson(DOWNLOAD,404,{schema_version:'1.0',error:'not_found',message:'Document is not known.'})"


class Downloads(unittest.TestCase):
    def run_download(self, kind: str, serve: str) -> dict:
        page, path, boot = (("dashboard.html", "/work", REQUEST_PAGE) if kind == "request" else ("dashboard.html", "/work/" + PJ_ID, ATTACHMENT_PAGE))
        seen = run_scenario(self, page, path, BASE + REAL + "const SERVE=" + serve + ";\n" + boot + CLICK)
        self.assertTrue(seen["found"], "the page shows the Download button")
        return seen

    def check_saved(self, kind: str, name: str) -> None:
        seen = self.run_download(kind, "FILE")
        self.assertEqual([{"type": FILE_TYPE, "bytes": FILE_BYTES}], seen["saved"], "the page said: " + repr(seen["said"]))
        self.assertEqual([name], seen["names"])
        self.assertEqual([[]], [answer["calls"] for answer in seen["downloads"]], "the download's body is read once, through its stream (row 124), and by no whole-body method")
        # every other answer of the page is read once as bytes, and its JSON still parsed (the Download button came from it)
        self.assertGreater(len(seen["answers"]), 3)
        self.assertEqual([], [answer for answer in seen["answers"] if answer["url"] != DOWNLOAD and answer["calls"] != ["arrayBuffer"]])

    def check_refused(self, kind: str, serve: str, words: str) -> None:
        seen = self.run_download(kind, serve)
        self.assertEqual(words, seen["said"])
        self.assertEqual([], seen["saved"])
        self.assertEqual([], seen["names"])
        self.assertEqual([["arrayBuffer"]], [answer["calls"] for answer in seen["downloads"]])
        self.assertEqual("tok", seen["token"])

    def test_a_request_document_is_saved_byte_for_byte(self) -> None:
        self.check_saved("request", "plan.md")

    def test_a_message_attachment_is_saved_byte_for_byte(self) -> None:
        self.check_saved("attachment", "notes.md")

    def test_a_request_document_refused_by_a_proxy_says_so_and_saves_nothing(self) -> None:
        self.check_refused("request", PROXY_403, words_for(DOWNLOAD, 403))

    def test_a_message_attachment_refused_by_a_proxy_says_so_and_saves_nothing(self) -> None:
        self.check_refused("attachment", PROXY_403, words_for(DOWNLOAD, 403))

    def test_a_request_document_the_controller_does_not_have_keeps_its_words(self) -> None:
        self.check_refused("request", GONE_404, "The controller did not send this document.")

    def test_a_message_attachment_the_controller_does_not_have_keeps_its_words(self) -> None:
        self.check_refused("attachment", GONE_404, "This file is not available to you any more, so it was not downloaded.")


# Row 124.  A clock the scenario moves by hand: only 20-second timers (a read's limit, and the longest silence a download is allowed) wait for it; every other timer runs as usual.
CLOCK = r"""
const realSet=setTimeout,realClear=clearTimeout;let NOW=0;const HELD=new Map();
global.setTimeout=(f,ms,...rest)=>{if(ms!==20000)return realSet(f,ms,...rest);const mine={held:true};HELD.set(mine,{at:NOW+ms,f:f});return mine;};
global.clearTimeout=timer=>{if(timer&&timer.held)HELD.delete(timer);else realClear(timer);};
const pass=ms=>{NOW+=ms;for(const [timer,entry] of Array.from(HELD))if(entry.at<=NOW){HELD.delete(timer);entry.f();}};
const CONTROLLERS=[];const Abort=AbortController;global.AbortController=class extends Abort{constructor(){super();CONTROLLERS.push(this);}};
let SENT=null;      /* the abort controller of the download's own fetch */
const tick=()=>new Promise(r=>realSet(r,1));
/* the headers come after `head` ms, then one part of the file after each of `waits`; with `stall`, that much silence follows the last part and the body never ends */
const SLOW=(head,waits,stall)=>async()=>{SENT=CONTROLLERS[CONTROLLERS.length-1];await tick();pass(head);
  const bytes=__BYTES__;const size=Math.ceil(bytes.length/waits.length);let at=0;
  const stream=new ReadableStream({pull:async out=>{await tick();
    if(at<waits.length){pass(waits[at]);out.enqueue(new Uint8Array(bytes.slice(at*size,(at+1)*size)));at+=1;return;}
    if(stall){pass(stall);await new Promise(()=>{});}
    out.close();}},{highWaterMark:0});
  return real(DOWNLOAD,200,stream,__TYPE__,true);};
/* a browser (or a stand-in) that gives no response.body: the whole file arrives at once, after `wait` ms */
const NO_BODY=wait=>()=>{SENT=CONTROLLERS[CONTROLLERS.length-1];const made=FILE();Object.defineProperty(made,'body',{value:null});
  const whole=made.arrayBuffer;made.arrayBuffer=async()=>{await tick();pass(wait);return whole();};return made;};
""".replace("__BYTES__", json.dumps(FILE_BYTES)).replace("__TYPE__", json.dumps(FILE_TYPE))
AFTER = "out.aborted=SENT.signal.aborted;out.held=HELD.size;"
STOPPED = "The download did not finish in time, so the file was not saved. You can try again."
READ_STOPPED = "The controller did not answer in time. Nothing was changed."


class SlowDownloads(unittest.TestCase):
    """Row 124: a download is limited by its silences, not by its length.  Every other read keeps its 20 seconds for the whole answer."""

    def run_slow(self, kind: str, serve: str) -> dict:
        path, boot = ("/work", REQUEST_PAGE) if kind == "request" else ("/work/" + PJ_ID, ATTACHMENT_PAGE)
        seen = run_scenario(self, "dashboard.html", path, BASE + REAL + CLOCK + "const SERVE=" + serve + ";\n" + boot + CLICK + AFTER)
        self.assertTrue(seen["found"], "the page shows the Download button")
        return seen

    def check_arrived(self, seen: dict, name: str) -> None:
        self.assertEqual([{"type": FILE_TYPE, "bytes": FILE_BYTES}], seen["saved"], "the page said: " + repr(seen["said"]))
        self.assertEqual([name], seen["names"])
        self.assertEqual((False, 0), (seen["aborted"], seen["held"]), "nothing was aborted and no limit is left running")

    def check_stopped(self, seen: dict) -> None:
        self.assertEqual(STOPPED, seen["said"])
        self.assertEqual(([], []), (seen["saved"], seen["names"]))
        self.assertEqual((True, 0), (seen["aborted"], seen["held"]), "the fetch was aborted and no limit is left running")
        self.assertEqual("tok", seen["token"])

    def test_a_request_document_that_keeps_arriving_for_longer_than_the_limit_is_saved(self) -> None:
        self.check_arrived(self.run_slow("request", "SLOW(15000,[15000,15000,15000,15000])"), "plan.md")

    def test_a_message_attachment_that_keeps_arriving_for_longer_than_the_limit_is_saved(self) -> None:
        self.check_arrived(self.run_slow("attachment", "SLOW(19999,[19999,19999,19999,19999,19999,19999])"), "notes.md")

    def test_a_download_whose_headers_do_not_come_in_time_stops(self) -> None:
        self.check_stopped(self.run_slow("request", "SLOW(20000,[1])"))

    def test_a_request_document_that_goes_silent_part_way_stops(self) -> None:
        self.check_stopped(self.run_slow("request", "SLOW(1000,[15000,15000],20000)"))

    def test_a_message_attachment_with_too_long_a_gap_between_two_parts_stops(self) -> None:
        self.check_stopped(self.run_slow("attachment", "SLOW(1000,[1000,20000,1000])"))

    def test_without_a_body_stream_the_limit_still_covers_the_whole_download(self) -> None:
        self.check_stopped(self.run_slow("request", "NO_BODY(20000)"))

    def test_without_a_body_stream_a_download_inside_the_limit_is_saved(self) -> None:
        self.check_arrived(self.run_slow("request", "NO_BODY(19999)"), "plan.md")

    def test_every_other_address_keeps_one_limit_for_the_whole_answer(self) -> None:
        others = ["/api/v1/requests?slow=1", "/api/v1/documents", DOWNLOAD + "/text", DOWNLOAD + "?inline=1", "/api/v1/documents/doc-0123456789abcdeg",
                  "/api/v1/intents/precondition?type=x&target=" + DOWNLOAD]
        seen = run_scenario(self, "dashboard.html", "/work", BASE + REAL + CLOCK + "const SERVE=FILE;\n" + REQUEST_PAGE + "const OTHERS=" + json.dumps(others) + r""";
const usual=ROUTES;ROUTES=(url,method,body)=>OTHERS.includes(url)?SLOW(1000,[15000,15000])():usual(url,method,body);
out.got=[];for(const url of OTHERS){try{await win.ForgeShell.get(url);out.got.push([url,'answered']);}catch(error){out.got.push([url,error.kind,error.message,SENT.signal.aborted]);}await sleep(30);}""")
        self.assertEqual([[url, "read", READ_STOPPED, True] for url in others], seen["got"])


class ReaderOnBytes(unittest.TestCase):
    def test_a_real_response_is_read_once_and_handed_on_as_bytes_text_and_json(self) -> None:
        seen = run_node(self, READER + r"""
(async()=>{const out={};const w={};loadReader(w);const R=w.ForgeAnswer;
  const make=(status,data,headers)=>{const made=new Response(data,{status:status,headers:headers||{}});made.calls=[];
    for(const name of ['arrayBuffer','text','json','blob']){const inner=made[name].bind(made);made[name]=()=>{made.calls.push(name);return inner();};}return made;};
  const BOM=[0xEF,0xBB,0xBF];const enc=value=>Array.from(new TextEncoder().encode(value));
  const body=new Uint8Array(BOM.concat(enc('{"name":"café"}')));
  const response=make(200,body,{'Content-Type':'application/json'});
  const answer=await R.read('/api/v1/session',{},response);
  out.text=await answer.text();out.json=await answer.json();out.again=await answer.text();
  const first=await answer.arrayBuffer();new Uint8Array(first)[0]=0;
  out.copy=Array.from(new Uint8Array(await answer.arrayBuffer()));out.expected=Array.from(body);
  const blob=await answer.blob();out.blob=[blob.type,Array.from(new Uint8Array(await blob.arrayBuffer()))];
  out.calls=response.calls.slice();
  let second='';try{await response.arrayBuffer();}catch(error){second=error.name;}out.second=second;
  out.native=await new Response(new Uint8Array([0xEF,0xBB,0xBF,0xFF,0x41])).text();
  out.decoded=await (await R.read('/x',{},make(200,new Uint8Array([0xEF,0xBB,0xBF,0xFF,0x41])))).text();
  const broken=await R.read('/x',{},make(200,'<html>page</html>'));let failed='';try{await broken.json();}catch(error){failed=error.name;}
  out.broken=[broken.ok,broken.notController,failed];
  const look=async(response,init)=>{const a=await R.read('/api/v1/session?x=1',init,response);let got;try{got=await a.json();}catch(error){got='unreadable';}return {not:a.notController,body:got,text:await a.text(),calls:response.calls};};
  out.proxy=await look(make(401,'<html>no</html>'));
  out.controller=await look(make(401,'{"schema_version":"1.0","error":"unauthenticated"}'));
  out.empty405=await look(make(405,null,{'X-ForgeCommand-Data-Boundary':'private-network'}),{method:'GET'});
  out.bare405=await look(make(405,null));
  console.log(JSON.stringify(out));process.exit(0);})();""", "theme.js")
        self.assertEqual('{"name":"café"}', seen["text"])            # (the byte order mark is left off, as Response.text() leaves it off)
        self.assertEqual(seen["text"], seen["again"])
        self.assertEqual({"name": "café"}, seen["json"])
        self.assertEqual(seen["expected"], seen["copy"])                  # (what a caller does to its copy changes nothing)
        self.assertEqual(["application/json", seen["expected"]], seen["blob"])
        self.assertEqual(["arrayBuffer"], seen["calls"])
        self.assertEqual("TypeError", seen["second"])                     # (the stand-in is a real Response: a second read throws)
        self.assertEqual(seen["native"], seen["decoded"])
        self.assertEqual([True, False, "SyntaxError"], seen["broken"])
        self.assertTrue(seen["proxy"]["not"])
        self.assertEqual(words_for("/api/v1/session"), seen["proxy"]["body"]["message"])
        self.assertEqual("<html>no</html>", seen["proxy"]["text"])
        self.assertFalse(seen["controller"]["not"])
        self.assertEqual("unauthenticated", seen["controller"]["body"]["error"])
        self.assertEqual((False, "unreadable"), (seen["empty405"]["not"], seen["empty405"]["body"]))
        self.assertTrue(seen["bare405"]["not"])
        for name in ("proxy", "controller", "empty405", "bare405"):
            self.assertEqual(["arrayBuffer"], seen[name]["calls"], name)


if __name__ == "__main__":
    unittest.main()
