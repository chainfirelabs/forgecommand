"""Stage 17a.2 (D-028): the Admin page script run under node against a tiny fake DOM and a fake controller.

The controller is the authority (see test_admin_sessions, test_admin_changes and test_admin_emergency for what it refuses).  Here the page is checked to show what
the controller says in words and offer only what applies, to ask the controller for a preview and send each change bound to that preview, to show a new token
once as text, a link and a QR picture and then remove it, and to keep the emergency session in memory and send it in a header.
"""
from __future__ import annotations

import json
import unittest

from tests import fast_fixtures
from tests.modal_world import TEMPLATES
from tests.test_admin_pages import run_node
from tests.test_status_pages import SHELL_DOM
from tests.test_technical_details import REAL_TECH


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


# FC-31.6f3 (D-128): Admin draws Technical details through the REAL shell helper, cut from shell.js, so a stand-in cannot drift from it
# FC-31.9g2 (r1, r2): the REAL codeInto and codeText, cut from shell.js with its el helper, so the denied panel is drawn as the page draws it
REAL_CODE_INTO = r"""const realCode=(()=>{const src=fs.readFileSync(__SHELL__,'utf8');const elFn=/function el\(tag[^\n]*\n/.exec(src);const found=/function codeInto[^\n]*\nfunction codeText[^\n]*\n/.exec(src);if(!elFn||!found)throw new Error('codeInto and codeText were not found in shell.js');return new Function('document',elFn[0]+found[0]+';return {codeInto:codeInto,codeText:codeText};')(doc);})();const realCodeInto=realCode.codeInto;"""
ADMIN_NODE = SHELL_DOM + REAL_TECH.replace("__SHELL__", json.dumps(str(TEMPLATES / "shell.js"))) + r"""
const TOKEN='fct1.0123456789abcdef.'+'ab'.repeat(32);
__CODEINTO__
const stores={'forgecommand.token':TOKEN};
const log=[];const tickers=[];
function boot(routes,origin){
  const w=win('/admin');
  w.location={pathname:'/admin',search:'',hash:'',origin:origin||'https://forge.example.test'};
  w.sessionStorage={getItem:k=>stores[k]??null,setItem:(k,v)=>{stores[k]=v;}};
  w.ForgeShell={act:{buildEnvelope:(intent,target,params,digest,key)=>({intent_type:intent,target:target,params:params,precondition_digest:digest,idempotency_key:key}),randomKey:()=>'ui-key-'+log.length},pill:realPill,techDetails:realTech,codeInto:realCode.codeInto,codeText:realCode.codeText,
    onTick:cb=>{tickers.push(cb);},markUpdated(){},refreshNow(){}};
  const fetchImpl=async(url,options)=>{
    const method=(options&&options.method)||'GET';const body=options&&options.body?JSON.parse(options.body):null;
    log.push({url:url,method:method,headers:(options&&options.headers)||{},body:body});
    const key=Object.keys(routes).find(k=>url===k||url.startsWith(k));
    if(!key)return response(404,{message:'no route '+url});
    const value=routes[key];const result=typeof value==='function'?value(url,method,body):value;
    return result&&result.status&&result.json?result:response(200,result);};
  new Function('document','window','fetch','setTimeout','clearTimeout',fs.readFileSync(process.argv[1],'utf8'))(doc,w,fetchImpl,setTimeout,clearTimeout);
  return w;
}
const E=id=>doc.getElementById(id);
const field=id=>all(E('admin-fields'),n=>n.id===id)[0];
const trigger=(node,type,event)=>(node.listeners[type]||[]).forEach(f=>f(event||{preventDefault(){}}));
const said_=id=>ids[id].textContent;
const people=[
  {account_id:'ac-1111111111111111',name:'Alex',role:'admin',state:'active',removed:false,created_at:'t',devices:['alex-phone','alex-reader'],last_admin:true},
  {account_id:'ac-2222222222222222',name:'team-reviewer',role:'operator',state:'active',removed:false,created_at:'t',devices:['team-phone'],last_admin:false},
  {account_id:'ac-3333333333333333',name:'Gone',role:'operator',state:'removed',removed:true,created_at:'t',devices:[],last_admin:false}];
const OVERVIEW={schema_version:'1.0',mode:'token',session:{active:true,idle_seconds_left:880,idle_limit_seconds:900,account:'Alex'},people:people,
  devices:[
    {token_id:'a'.repeat(16),device:'alex-phone',label:'the phone',kind:'human',account:'Alex',account_id:'ac-1111111111111111',access:'full',restricted:false,can_make_full:false,can_reissue:true,issued_at:'2026-10-01T10:00:00+00:00',expires_at:'2027-01-01T10:00:00+00:00',last_sign_in:'2026-10-09T10:00:00+00:00',status:'ACTIVE',you:true,your_device:true},
    {token_id:'b'.repeat(16),device:'alex-reader',label:'the reader',kind:'human',account:'Alex',account_id:'ac-1111111111111111',access:'read-only',restricted:false,can_make_full:false,can_reissue:true,issued_at:'t',expires_at:'t',last_sign_in:null,status:'ACTIVE',you:false,your_device:false},
    {token_id:'c'.repeat(16),device:'team-phone',label:'the phone',kind:'human',account:'team-reviewer',account_id:'ac-2222222222222222',access:'read-only',restricted:true,can_make_full:true,can_reissue:true,issued_at:'t',expires_at:'t',last_sign_in:null,status:'ACTIVE',you:false,your_device:false},
    {token_id:'d'.repeat(16),device:'old-phone',label:'the phone',kind:'human',account:null,account_id:null,access:'full',restricted:false,can_make_full:false,issued_at:'t',expires_at:'t',last_sign_in:null,status:'REVOKED',you:false,your_device:false}],
  unattached_devices:['stray-phone'],
  sharing:{projects:[{project:'acme/second',grants:[{account:'team-reviewer',account_id:'ac-2222222222222222',level:'review',state:'active'}]},{project:'example/forgecommand',grants:[]}],levels:['read','edit','review','approve'],level_words:{}},
  sign_in_activity:[{audit_id:7,at:'2026-10-09T10:00:00+00:00',result:'signed in',what:'A device signed in',account:'team-reviewer',device:'team-phone',address:'10.0.0.5',method:'token',can_block:true},
    {audit_id:6,at:'2026-10-09T09:00:00+00:00',result:'refused',what:'A sign-in was refused',account:null,device:null,address:'203.0.113.9',method:null,can_block:false}],
  emergency:{set_up:false,state:null,spent:false,waiting_for_acknowledgement:false,last_used_at:null},allowed_origins:['https://forge.example.test'],token_defaults:{days:90,min_days:1,max_days:366,presets:['read-only','full']}};
const ADMINSESSION=(page)=>({principal_id:'alex-phone',scopes:['read'],actions:[],admin_page:page});
const ACTIVE={available:true,reason:null,needs_session:true,session:{active:true,idle_seconds_left:880,idle_limit_seconds:900,account:'Alex'}};
const PREVIEW=(title,changes,extra)=>({schema_version:'1.0',precondition_digest:'f'.repeat(64),preview:Object.assign({title:title,changes:changes,warnings:[],blocked:null,ends_your_session:false,confirm_label:'Confirm it'},extra||{})});
"""
ADMIN_NODE = ADMIN_NODE.replace("__CODEINTO__", REAL_CODE_INTO.replace("__SHELL__", json.dumps(str(TEMPLATES / "shell.js"))))


class AdminPageUnderNodeTests(unittest.TestCase):
    def scenario(self, body: str) -> dict:
        return run_node(self, ADMIN_NODE + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def test_the_role_command_in_the_refusal_is_drawn_as_code_and_an_unmatched_backtick_stays_text(self) -> None:
        # FC-31.9g2 (r1): the controller marks the command with backticks; the panel shows it as code, the words around it as text
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION({available:false,reason:'Only an administrator can use the admin page, and Alice is an operator. An administrator can change the role: `forgecommand account set-role Alice --role admin`',session:null})});
          await sleep(80);
          const reason=E('denied-reason');out.hidden=reason.hidden;out.text=reason.textContent;
          out.codes=all(reason,n=>n.tag==='code').map(n=>n.textContent);
          out.odd=realCodeInto(doc.createElement('p'),'a `b c').textContent;out.oddCodes=all(realCodeInto(doc.createElement('p'),'a `b c'),n=>n.tag==='code').length;
        """)
        self.assertFalse(seen["hidden"])
        self.assertEqual(["forgecommand account set-role Alice --role admin"], seen["codes"])
        self.assertNotIn("`", seen["text"])
        self.assertIn("An administrator can change the role: forgecommand account set-role Alice --role admin", seen["text"])
        self.assertEqual("a `b c", seen["odd"])
        self.assertEqual(0, seen["oddCodes"])

    def test_a_reader_the_controller_does_not_let_in_sees_why_and_none_of_the_page(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION({available:false,reason:'Only an administrator can use the admin page, and team-reviewer is an operator.',session:null})});
          await sleep(80);
          out.text=said_('session-text');out.startHidden=E('session-start').hidden;out.sectionsHidden=E('admin-sections').hidden;
          out.asked=log.map(c=>c.url);
        """)
        self.assertIn("Only an administrator can use the admin page", seen["text"])
        self.assertTrue(seen["startHidden"])
        self.assertTrue(seen["sectionsHidden"])
        self.assertFalse(any("/admin/overview" in url or "/admin/preview" in url for url in seen["asked"]))

    def test_the_status_line_is_empty_while_all_is_well_and_speaks_for_trouble_and_instructions(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':()=>{out.atOverview=said_('state');return OVERVIEW;}});
          await sleep(80);
          out.active=said_('state');out.activeSession=said_('session-text');
        """)
        self.assertEqual("", seen["atOverview"])                                                  # (the session read leaves the line empty before the overview answers)
        failed = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':response(500,{message:'x'})});
          await sleep(80);
          out.afterFailedOverview=said_('state');
        """)
        self.assertEqual("x", failed["afterFailedOverview"])                                      # (FC-31.6e2b repair 1: the refused overview's sentence survives the session read that follows)
        thrown = self.scenario("""
          let down=true;
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':()=>{if(down)throw new Error('down');return OVERVIEW;}});
          await sleep(80);
          out.first=said_('state');
          E('refresh').click();await sleep(80);out.again=said_('state');
          down=false;E('refresh').click();await sleep(80);out.good=said_('state');
        """)
        self.assertEqual("The controller did not answer. Select Refresh to try again.", thrown["first"])
        self.assertEqual("The controller did not answer. Select Refresh to try again.", thrown["again"])
        self.assertEqual("", thrown["good"])                                                      # (a later good overview ends empty)
        self.assertEqual("", seen["active"])                                                      # (FC-31.6e2b: "Admin session active." is gone)
        self.assertIn("An admin session is active for Alex", seen["activeSession"])
        none = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION({available:true,reason:null,needs_session:true,session:null}),
            '/api/v1/admin/overview':response(403,{message:'Start an admin session first'})});
          await sleep(80);
          out.none=said_('state');
        """)
        self.assertEqual("Start an admin session to continue.", none["none"])
        refused = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':response(403,{message:'This device may not use the admin page.'})});
          await sleep(80);
          out.refused=said_('state');
        """)
        self.assertEqual("", refused["refused"])   # (FC-31.9g2: the "Admin is for administrators" panel carries the reason; no status line above it)
        recovered = self.scenario("""
          let failing=true;
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),
            '/api/v1/admin/overview':()=>{if(failing)throw new Error('down');return OVERVIEW;}});
          await sleep(80);
          out.failed=said_('state');
          failing=false;E('refresh').click();await sleep(80);
          out.good=said_('state');
        """)
        self.assertEqual("The controller did not answer. Select Refresh to try again.", recovered["failed"])
        self.assertEqual("", recovered["good"])                                                   # (a good read clears the failure line)

    def test_starting_a_session_is_previewed_confirmed_and_bound_to_the_preview_then_the_lists_appear(self) -> None:
        seen = self.scenario("""
          let started=false;
          boot({'/api/v1/admin/emergency/state':response(404,{}),
            '/api/v1/session':()=>ADMINSESSION({available:true,reason:null,needs_session:true,session:started?{active:true,idle_seconds_left:900,idle_limit_seconds:900,account:'Alex'}:null}),
            '/api/v1/admin/preview':PREVIEW('Start an admin session',['Admin session: none → active on this device'],{confirm_label:'Start the session'}),
            '/api/v1/admin/overview':()=>started?OVERVIEW:response(403,{message:'Start an admin session first'}),
            '/api/v1/intents':(url,method,body)=>{started=true;return response(200,{outcome:'SUCCEEDED',result:{session:{active:true}}});}});
          await sleep(80);
          out.before={start:E('session-start').hidden,end:E('session-end').hidden,sections:E('admin-sections').hidden,text:said_('session-text')};
          E('session-start').click();await sleep(60);
          out.sheet={title:said_('admin-sheet-title'),body:said_('admin-sheet-body'),confirm:said_('admin-confirm'),disabled:E('admin-confirm').disabled};
          E('admin-confirm').click();await sleep(120);
          out.post=log.filter(c=>c.method==='POST').map(c=>c.body);
          out.auth=log.filter(c=>c.method==='POST').map(c=>c.headers.Authorization);
          out.after={sections:E('admin-sections').hidden,end:E('session-end').hidden,message:said_('admin-message'),people:said_('people')};
        """)
        self.assertFalse(seen["before"]["start"])
        self.assertTrue(seen["before"]["end"])
        self.assertTrue(seen["before"]["sections"])
        self.assertIn("No admin session is active", seen["before"]["text"])
        self.assertEqual("Start an admin session", seen["sheet"]["title"])
        self.assertIn("none → active", seen["sheet"]["body"])
        self.assertEqual(("Start the session", False), (seen["sheet"]["confirm"], seen["sheet"]["disabled"]))
        (posted,) = seen["post"]
        self.assertEqual(("admin.session.start", "session", "f" * 64), (posted["intent_type"], posted["target"], posted["precondition_digest"]))
        self.assertTrue(seen["auth"][0].startswith("Bearer fct1."))
        self.assertFalse(seen["after"]["sections"])
        self.assertFalse(seen["after"]["end"])
        self.assertEqual("The admin session started.", seen["after"]["message"])
        self.assertIn("Alex", seen["after"]["people"])

    START_ROUTES = """
          let started=false;
          boot({'/api/v1/admin/emergency/state':response(404,{}),
            '/api/v1/session':()=>ADMINSESSION({available:true,reason:null,needs_session:true,session:started?{active:true,idle_seconds_left:900,idle_limit_seconds:900,account:'Alex'}:null}),
            '/api/v1/admin/preview':PREVIEW('Start an admin session',['Admin session: none -> active on this device'],{confirm_label:'Start the session',step_up:{purpose:'admin.session.start',target:'session'}}),
            '/api/v1/admin/overview':()=>started?OVERVIEW:response(403,{message:'Start an admin session first'}),
            '/api/v1/step-up':()=>response(200,{step_up:{proof:'p'.repeat(20)}}),
            '/api/v1/intents':()=>{started=true;return response(200,{outcome:'SUCCEEDED',result:{session:{active:true}}});}});
          await sleep(80);
          const enter=node=>{let stopped=0;trigger(E('admin-sheet'),'keydown',{key:'Enter',target:node,preventDefault(){stopped+=1;}});return stopped;};
          E('session-start').click();await sleep(60);
    """

    def test_enter_in_the_password_field_of_the_session_sheet_reviews_then_confirms_once(self) -> None:
        seen = self.scenario(self.START_ROUTES + """
          const password=field('admin-field-password');password.tag='input';password.type='password';
          out.previews=log.filter(c=>c.url.startsWith('/api/v1/admin/preview')).length;
          out.confirmEnabled=!E('admin-confirm').disabled;
          enter(password);await sleep(60);
          out.emptyPosts=log.filter(c=>c.method==='POST').length;
          out.emptyError=said_('admin-sheet-error');
          password.value='pw-1';
          out.stopped=enter(password)+enter(password);await sleep(250);
          out.posts=log.filter(c=>c.method==='POST'&&c.url==='/api/v1/intents').length;
          out.proofs=log.filter(c=>c.url==='/api/v1/step-up').length;
          out.message=said_('admin-message');
        """)
        self.assertEqual(1, seen["previews"])
        self.assertTrue(seen["confirmEnabled"])
        self.assertEqual(0, seen["emptyPosts"], "Enter with nothing typed asks for the password and sends nothing")
        self.assertIn("Type your password", seen["emptyError"])
        self.assertEqual(1, seen["posts"], "Enter pressed twice must submit the change once")
        self.assertEqual(1, seen["proofs"])
        self.assertEqual("The admin session started.", seen["message"])

    def test_enter_never_skips_the_review_of_a_two_step_dialog(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':OVERVIEW,
            '/api/v1/admin/preview':PREVIEW('Create an account',['Create the account Sam'],{confirm_label:'Create it'}),
            '/api/v1/intents':()=>response(200,{outcome:'SUCCEEDED',result:{}})});
          await sleep(80);
          E('people-create').click();await sleep(60);
          const name=field('admin-field-name');name.tag='input';name.type='text';name.value='Sam';
          const enter=()=>trigger(E('admin-sheet'),'keydown',{key:'Enter',target:name,preventDefault(){}});
          out.reviewShown=!E('admin-review').hidden;
          enter();await sleep(120);
          out.previewsAfterFirst=log.filter(c=>c.url.startsWith('/api/v1/admin/preview')).length;
          out.confirmOnAfterFirst=!E('admin-confirm').disabled;
          enter();await sleep(120);
          out.intents=log.filter(c=>c.method==='POST').length;
          out.sheetStillOpen=!E('admin-sheet').hidden;
        """)
        self.assertTrue(seen["reviewShown"])
        self.assertEqual(1, seen["previewsAfterFirst"], "the first Enter reviews")
        self.assertTrue(seen["confirmOnAfterFirst"])
        self.assertEqual(0, seen["intents"], "the second Enter must not confirm a change that has a Review step")
        self.assertTrue(seen["sheetStillOpen"])

    def test_the_session_sheet_shows_its_title_once_after_the_review(self) -> None:
        seen = self.scenario(self.START_ROUTES + """
          E('admin-review').click();await sleep(120);
          const title='Start an admin session';
          out.inBody=all(E('admin-sheet-body'),n=>n.kids.length===0&&n._text===title).length;
          out.heading=said_('admin-sheet-title');
          out.changes=said_('admin-sheet-body');
        """)
        self.assertEqual("Start an admin session", seen["heading"])
        self.assertEqual(0, seen["inBody"], "the preview must not repeat the dialog title")
        self.assertIn("none -> active", seen["changes"])

    def test_a_read_that_started_before_the_session_did_cannot_redraw_over_it(self) -> None:
        """F16: loadSession and loadOverview number their reads and drop an answer that is not from the newest read."""
        source = (TEMPLATES / "admin.js").read_text(encoding="utf-8")
        self.assertIn("const seq=A.sessionSeq=(A.sessionSeq||0)+1;", source)
        self.assertIn("if(seq!==A.sessionSeq)return;", source)
        self.assertIn("const seq=A.overviewSeq=(A.overviewSeq||0)+1;", source)
        self.assertIn("if(seq!==A.overviewSeq)return false;", source)

    def test_each_box_of_the_checkbox_form_builder_sits_level_with_its_label(self) -> None:
        """The checkbox rows of the admin forms centre each box on its text with the usual gap, and a filtered-out row stays hidden."""
        source = (TEMPLATES / "admin.js").read_text(encoding="utf-8")
        css = (TEMPLATES / "dashboard.css").read_text(encoding="utf-8")
        self.assertIn("const line=el('div','check-row');", source)
        self.assertIn(".check-row{display:flex;align-items:center;gap:.6rem}", css)
        self.assertIn(".check-row input[type=checkbox]{flex:none;margin:0}", css)
        self.assertIn("[hidden]{display:none!important}", css)

    PERSON_ROWS = """
          const P=(name,over)=>Object.assign({name:name,account_id:'ac-'+name,role:'operator',state:'active',removed:false,last_admin:false,devices:[],password:true,sessions:0,setup_code:null,setup_code_expired:false},over);
          const rows=[P('r-removed',{state:'removed',removed:true}),P('r-removed-state',{state:'removed'}),P('r-disabled',{state:'disabled'}),P('r-unused',{setup_code:{expires_at:'2027-01-01T00:00:00+00:00'}}),
            P('r-expired',{setup_code_expired:true,password:false}),P('r-expired-set',{setup_code_expired:true,password:true}),P('r-active'),P('r-unknown',{state:'paused'}),P('r-nostate',{state:undefined}),P('r-upper',{state:'Active'}),
            P('r-last',{last_admin:true,role:'admin'})];
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':Object.assign({},OVERVIEW,{people:rows})});
          await sleep(120);
          const pillsOf=node=>all(node,n=>/(^| )pill( |$)/.test(n.className||''));
          out.rows={};
          all(ids.people,n=>n.tag==='tr'&&n.kids.some(k=>k.tag==='th'&&k.attrs.scope==='row')).forEach(h=>{const mark=pillsOf(h)[0];const kids=mark.kids;out.rows[all(h,n=>n.tag==='strong')[0].textContent]={cls:mark.className,glyph:kids[0].textContent,word:kids[1].textContent,iconHidden:kids[0].attrs['aria-hidden']};});
          out.pillCount=pillsOf(ids.people).length;
          out.text=said_('people');
    """

    def test_an_account_state_is_a_pill_by_exact_match_and_nothing_unknown_is_green(self) -> None:
        seen = self.scenario(self.PERSON_ROWS)
        table = {"r-removed": ("pill", "", "Removed"), "r-removed-state": ("pill", "", "Removed"), "r-disabled": ("pill warn", "\u26a0", "Disabled"),
                 "r-unused": ("pill warn", "\u26a0", "Setup code unused"), "r-expired": ("pill warn", "\u26a0", "Setup code expired"),
                 "r-expired-set": ("pill ok", "\u2713", "Active"), "r-active": ("pill ok", "\u2713", "Active"), "r-unknown": ("pill", "", "State not recognized"),
                 "r-nostate": ("pill", "", "State not recognized"), "r-upper": ("pill", "", "State not recognized"), "r-last": ("pill ok", "\u2713", "Active")}
        self.assertEqual(sorted(table), sorted(seen["rows"]))
        for name, (cls, glyph, word) in table.items():
            self.assertEqual({"cls": cls, "glyph": glyph, "word": word, "iconHidden": "true"}, seen["rows"][name], name)
        self.assertEqual(len(table), seen["pillCount"])                                          # one pill per account, and none in the body line
        self.assertIn("Removed (cannot be used again)", seen["text"])
        self.assertIn("The last active administrator", seen["text"])
        self.assertNotIn("paused", seen["text"])

    def test_the_lists_say_everything_in_words_and_offer_only_what_applies(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':OVERVIEW});
          await sleep(120);
          const labels=id=>buttons(ids[id]).map(b=>b.textContent);
          out.people=said_('people');out.peopleButtons=labels('people');
          out.devices=said_('devices');out.deviceButtons=labels('devices');
          out.unattached=said_('unattached');out.unattachedButtons=labels('unattached');
          out.sharing=said_('sharing');out.signins=said_('signins');out.signinButtons=labels('signins');out.emergency=said_('emergency-status');
          out.session=said_('session-text');out.sections=E('admin-sections').hidden;
        """)
        self.assertIn("The last active administrator", seen["people"])
        self.assertIn("Removed (cannot be used again)", seen["people"])
        self.assertEqual(2, seen["peopleButtons"].count("Rename"))                         # not for the removed account
        self.assertEqual(2, seen["peopleButtons"].count("Remove account"))
        self.assertIn("Make an operator", seen["peopleButtons"])
        self.assertIn("Make an administrator", seen["peopleButtons"])
        self.assertIn("Full access · active · the token you are using", seen["devices"])
        self.assertIn("Read only · restricted by an administrator · active", seen["devices"])
        self.assertIn("Belongs to nobody · Full access · revoked", seen["devices"])
        self.assertEqual(1, seen["deviceButtons"].count("Make full again"))               # only the restricted device
        self.assertEqual(1, seen["deviceButtons"].count("Make read-only"))                # only the full, unrestricted, active one
        self.assertEqual(3, seen["deviceButtons"].count("Revoke"))                        # not for the revoked token
        self.assertIn("stray-phone", seen["unattached"])
        self.assertEqual(["Attach to an account"], seen["unattachedButtons"])
        self.assertIn("team-reviewer review", seen["sharing"])
        self.assertIn("Not shared with anyone", seen["sharing"])
        self.assertEqual(["Block"], seen["signinButtons"])                                # a refusal has nothing to block
        self.assertIn("not set up", seen["emergency"])
        self.assertIn("An admin session is active for Alex", seen["session"])
        self.assertFalse(seen["sections"])

    def test_the_folders_for_receiving_work_are_a_read_only_list_with_the_rule_about_administrators(self) -> None:
        seen = self.scenario("""
          const listed=Object.assign({},OVERVIEW,{writable_folders:{readable:true,folders:[
            {path:'/srv/example/alex',account_id:'ac-1111111111111111',account:'Alex'},{path:'/srv/example/desk',account_id:null,account:null},{path:'/srv/example/gone',account_id:'ac-9999999999999999',account:null}]}});
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':listed});
          await sleep(120);
          out.listed=said_('sharing');out.listedButtons=buttons(ids['sharing']).map(b=>b.textContent);
          const none=Object.assign({},OVERVIEW,{writable_folders:{readable:true,folders:[]}});
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':none});
          await sleep(120);
          out.none=said_('sharing');
          const broken=Object.assign({},OVERVIEW,{writable_folders:{readable:false,folders:[]}});
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':broken});
          await sleep(120);
          out.broken=said_('sharing');
        """)
        self.assertIn("Folders for receiving work", seen["listed"])
        self.assertIn("/srv/example/alex · for Alex", seen["listed"])
        self.assertIn("/srv/example/desk · for the workstation only", seen["listed"])
        self.assertIn("/srv/example/gone · for an account that is not listed (ac-9999999999999999)", seen["listed"])
        self.assertIn("An administrator can read the copy of a person's work but cannot write to that person's folder", seen["listed"])
        self.assertIn("The list is changed in the Settings card.", seen["listed"])            # NF3c: the Settings card owns changes
        self.assertNotIn("Remove /srv", " ".join(seen["listedButtons"]))                       # this list itself has no change buttons
        self.assertIn("No folder is allowed for receiving work", seen["none"])
        self.assertIn("adds one in the Settings card", seen["none"])
        self.assertNotIn("controller.json", seen["none"])                                      # users never edit configuration files
        self.assertNotIn("No folder is allowed", seen["listed"])
        self.assertIn("could not be read, so it is not known which are allowed", seen["broken"])
        self.assertNotIn("No folder is allowed", seen["broken"])

    def test_issuing_a_token_shows_it_once_as_text_a_link_and_a_qr_picture_and_removes_it_when_closed(self) -> None:
        seen = self.scenario("""
          const TOKEN2='fct1.fedcba9876543210.'+'cd'.repeat(32);
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':OVERVIEW,
            '/api/v1/admin/preview':(url)=>{out.previewUrl=decodeURIComponent(url);return PREVIEW('Issue a read-only token for team-tablet',['Device: team-tablet (new) → belongs to team-reviewer']);},
            '/api/v1/intents':(url,method,body)=>{out.sent=body;return response(200,{outcome:'SUCCEEDED',result:{device:'team-tablet',account:'team-reviewer',access:'read-only',expires_at:'2027-01-01T00:00:00+00:00',secret_shown_once:true},
              once:{token:TOKEN2,sign_in_link:'https://forge.example.test/#token='+TOKEN2,qr_svg:'<svg xmlns="http://www.w3.org/2000/svg"><path d="M0,0h1v1h-1z"/></svg>',qr_encodes:'the sign-in link'}});}});
          await sleep(120);
          E('devices-issue').click();await sleep(30);
          out.fields=all(E('admin-fields'),n=>n.tag==='input'||n.tag==='select').map(n=>n.id);
          out.labelled=all(E('admin-fields'),n=>n.tag==='label').map(n=>n.htmlFor);
          out.defaultPreset=field('admin-field-preset').value;out.defaultDays=field('admin-field-days').value;
          field('admin-field-device').value='team-tablet';field('admin-field-account').value='team-reviewer';
          out.confirmBeforeReview=E('admin-confirm').disabled;
          E('admin-review').click();await sleep(60);
          out.confirmAfterReview=E('admin-confirm').disabled;
          E('admin-confirm').click();await sleep(120);
          const panel=E('issued-panel');
          out.issued={hidden:panel.hidden,body:said_('issued-body'),title:said_('issued-title'),images:all(E('issued-body'),n=>n.tag==='img').map(n=>n.src.indexOf('data:image/svg+xml;charset=utf-8,%3Csvg%20xmlns')===0),alt:all(E('issued-body'),n=>n.tag==='img').map(n=>n.alt)};
          E('issued-done').click();
          out.closed={hidden:panel.hidden,body:said_('issued-body'),everywhere:JSON.stringify(Object.values(ids).map(n=>n.textContent)).includes('cdcdcdcd'),message:said_('admin-message')};
        """)
        self.assertEqual(["admin-field-device", "admin-field-account", "admin-field-preset", "admin-field-days"], seen["fields"])
        self.assertEqual(seen["fields"], seen["labelled"])
        self.assertEqual(("read-only", "90"), (seen["defaultPreset"], seen["defaultDays"]))   # the safe default
        self.assertTrue(seen["confirmBeforeReview"])                                          # nothing can be confirmed before it was reviewed
        self.assertFalse(seen["confirmAfterReview"])
        self.assertIn('"origin":"https://forge.example.test"', seen["previewUrl"])
        self.assertIn('"preset":"read-only"', seen["previewUrl"])
        self.assertEqual(("admin.token.issue", "team-tablet", "f" * 64), (seen["sent"]["intent_type"], seen["sent"]["target"], seen["sent"]["precondition_digest"]))
        self.assertFalse(seen["issued"]["hidden"])
        self.assertIn("fct1.fedcba9876543210." + "cd" * 32, seen["issued"]["body"])
        self.assertIn("https://forge.example.test/#token=fct1.", seen["issued"]["body"])
        self.assertEqual("New access token for team-tablet", seen["issued"]["title"])
        self.assertEqual([True], seen["issued"]["images"])           # a picture from a data address, never inserted as markup
        self.assertIn("QR code holding the sign-in link", seen["issued"]["alt"][0])
        self.assertTrue(seen["closed"]["hidden"])
        self.assertEqual("", seen["closed"]["body"])
        self.assertFalse(seen["closed"]["everywhere"])                                         # gone from the page
        self.assertIn("cannot be shown again", seen["closed"]["message"])

    def test_an_automation_token_can_be_revoked_but_the_page_offers_nothing_else_for_it(self) -> None:
        seen = self.scenario("""
          const O=JSON.parse(JSON.stringify(OVERVIEW));
          O.devices.push({token_id:'e'.repeat(16),device:'team-robot',label:'the robot',kind:'automation',account:null,account_id:null,access:'full',restricted:false,can_make_full:false,can_reissue:false,
            reissue_note:'team-robot is an automation token. Automation tokens are not re-issued on the admin page.',issued_at:'t',expires_at:'t',last_sign_in:null,status:'ACTIVE',you:false,your_device:false});
          O.devices.push({token_id:'f'.repeat(16),device:'team-ops',label:'the ops',kind:'human',account:'Alex',account_id:'ac-1111111111111111',access:'full',restricted:false,can_make_full:false,can_reissue:false,
            reissue_note:'This token holds permissions the admin page does not hand out (publication:approve).',issued_at:'t',expires_at:'t',last_sign_in:null,status:'ACTIVE',you:false,your_device:false});
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':O});
          await sleep(120);
          const card=name=>all(E('devices'),n=>n.className==='item'&&n.textContent.startsWith(name))[0];
          out.robot={buttons:buttons(card('team-robot')).map(b=>b.textContent),text:card('team-robot').textContent};
          out.ops={buttons:buttons(card('team-ops')).map(b=>b.textContent),text:card('team-ops').textContent};
          out.phone=buttons(card('alex-phone')).map(b=>b.textContent);
        """)
        self.assertEqual(["Revoke"], seen["robot"]["buttons"])
        self.assertIn("automation token", seen["robot"]["text"])
        self.assertNotIn("Re-issue", seen["ops"]["buttons"])
        self.assertIn("publication:approve", seen["ops"]["text"])
        self.assertIn("Re-issue", seen["phone"])

    def test_the_page_names_its_own_address_for_the_qr_link_only_when_the_controller_allows_it(self) -> None:
        for allowed, expect_origin in (("['https://forge.example.test']", True), ("[]", False), ("['https://other.example.test']", False)):
            with self.subTest(allowed):
                seen = self.scenario("""
                  const O=JSON.parse(JSON.stringify(OVERVIEW));O.allowed_origins=%s;
                  boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':O,
                    '/api/v1/admin/preview':(url)=>{out.previewUrl=decodeURIComponent(url);return PREVIEW('Issue a read-only token',['x']);}});
                  await sleep(120);
                  E('devices-issue').click();await sleep(30);
                  field('admin-field-device').value='team-tablet';field('admin-field-account').value='Alex';
                  E('admin-review').click();await sleep(60);
                """ % allowed)
                self.assertEqual(expect_origin, '"origin"' in seen["previewUrl"])

    def test_the_emergency_session_is_not_offered_the_button_to_acknowledge_its_own_use(self) -> None:
        seen = self.scenario("""
          const O=JSON.parse(JSON.stringify(OVERVIEW));O.mode='emergency';O.emergency={set_up:true,state:'spent',spent:true,waiting_for_acknowledgement:true,last_used_at:'2026-10-10T10:00:00+00:00'};
          boot({'/api/v1/admin/emergency/state':{schema_version:'1.0',emergency:{set_up:true,spent:true}},
            '/api/v1/admin/emergency/sign-in':response(200,{session:'S'.repeat(43),idle_limit_seconds:900}),'/api/v1/admin/overview':O});
          await sleep(60);
          E('emergency-input').value='ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ23-4567';
          trigger(E('emergency-form'),'submit');await sleep(120);
          out.buttons=buttons(E('emergency-status')).map(b=>b.textContent);out.text=said_('emergency-status');
          const lists=said_('devices');out.devicesHaveEmergencyName=lists.includes('emergency');
        """)
        self.assertEqual([], seen["buttons"])
        self.assertIn("cannot acknowledge its own use", seen["text"])
        self.assertIn("forgecommand admin emergency rotate", seen["text"])

    def test_a_change_that_moved_since_the_preview_is_reviewed_again_and_a_blocked_one_cannot_be_confirmed(self) -> None:
        seen = self.scenario("""
          let calls=0;
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':OVERVIEW,
            '/api/v1/admin/preview':(url)=>decodeURIComponent(url).includes('admin.account.disable')?PREVIEW('Disable Alex',['State: active → disabled'],{blocked:'Alex is the last active administrator.'}):PREVIEW('Share the project',['none → read']),
            '/api/v1/intents':()=>{calls+=1;return response(412,{error:'precondition_failed',message:'changed since this request was prepared'});}});
          await sleep(120);
          buttons(E('people')).find(b=>b.textContent==='Disable').click();await sleep(60);
          out.blocked={body:said_('admin-sheet-body'),disabled:E('admin-confirm').disabled};
          E('admin-cancel').click();
          E('sharing-grant').click();await sleep(30);
          field('admin-field-account').value='team-reviewer';
          all(E('admin-fields'),n=>n.tag==='input').forEach(n=>{n.checked=true;});
          E('admin-review').click();await sleep(80);
          out.confirm=said_('admin-confirm');
          E('admin-confirm').click();await sleep(150);
          out.error=said_('admin-sheet-error');out.calls=calls;out.open=!E('admin-sheet').hidden;
        """)
        self.assertIn("This cannot be done: Alex is the last active administrator.", seen["blocked"]["body"])
        self.assertTrue(seen["blocked"]["disabled"])
        self.assertEqual("Confirm all 2", seen["confirm"])                                      # one confirmation for several projects
        self.assertEqual(1, seen["calls"])                                                      # stopped at the first refusal
        self.assertIn("This changed since you looked; review it again.", seen["error"])
        self.assertTrue(seen["open"])

    def test_the_emergency_sign_in_keeps_the_session_in_memory_only_and_sends_it_in_a_header(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':{schema_version:'1.0',emergency:{set_up:true,spent:false}},
            '/api/v1/admin/emergency/sign-in':(url,method,body)=>{out.signIn=body;return response(200,{session:'S'.repeat(43),idle_limit_seconds:900,message:'Signed in as the emergency administrator.'});},
            '/api/v1/admin/overview':(url)=>{out.atOverview=said_('state');return Object.assign({},OVERVIEW,{mode:'emergency'});}});
          await sleep(80);
          out.before={panel:E('emergency-panel').hidden,token:E('token-panel').hidden,sections:E('admin-sections').hidden,boundary:said_('boundary')};
          E('emergency-input').value='ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ23-4567';
          trigger(E('emergency-form'),'submit');await sleep(120);
          out.afterState=said_('state');out.after={panel:E('emergency-panel').hidden,sections:E('admin-sections').hidden,input:E('emergency-input').value,session:said_('session-text'),end:E('session-end').hidden,start:E('session-start').hidden};
          out.sharing={grant:E('sharing-grant').hidden,buttons:buttons(E('sharing')).map(b=>b.textContent)};
          out.stored=Object.keys(stores);
          out.overviewHeaders=log.filter(c=>c.url.includes('/overview')).map(c=>c.headers);
          out.sessionCalls=log.filter(c=>c.url.includes('/api/v1/session')).length;
        """)
        self.assertFalse(seen["before"]["panel"])
        self.assertTrue(seen["before"]["token"])
        self.assertTrue(seen["before"]["sections"])
        self.assertIn("on the workstation itself", seen["before"]["boundary"])
        self.assertEqual({"passphrase": "ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ23-4567"}, seen["signIn"])
        self.assertEqual("", seen["afterState"])
        self.assertEqual("", seen["atOverview"])                                                  # (nor between the sign-in and the overview answering)                                                  # (FC-31.6e2b: the status line does not repeat who is signed in; the session panel says it)
        self.assertTrue(seen["after"]["panel"])
        self.assertFalse(seen["after"]["sections"])
        self.assertEqual("", seen["after"]["input"])                                              # the passphrase is not kept in the field
        self.assertIn("signed in as the emergency administrator", seen["after"]["session"])
        self.assertIn("forgecommand admin emergency rotate", seen["after"]["session"])
        self.assertEqual((False, True), (seen["after"]["end"], seen["after"]["start"]))
        self.assertEqual((True, []), (seen["sharing"]["grant"], seen["sharing"]["buttons"]))        # the emergency administrator makes admin changes only: no sharing buttons
        self.assertEqual(["forgecommand.token"], seen["stored"])                                  # nothing was added to storage
        self.assertEqual({"X-ForgeCommand-Emergency-Session": "S" * 43}, {k: v for k, v in seen["overviewHeaders"][0].items() if k.startswith("X-")})
        self.assertNotIn("Authorization", seen["overviewHeaders"][0])                             # a token is never sent in emergency mode
        self.assertEqual(0, seen["sessionCalls"])

    def test_a_refused_emergency_passphrase_is_shown_in_the_controllers_words_and_is_not_kept(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':{schema_version:'1.0',emergency:{set_up:true,spent:false}},
            '/api/v1/admin/emergency/sign-in':response(429,{message:'Too many emergency sign-in attempts failed in a row, so it has to wait 10 seconds before trying again.'})});
          await sleep(60);
          E('emergency-input').value='WRONG';
          trigger(E('emergency-form'),'submit');await sleep(80);
          out.error={text:said_('emergency-error'),hidden:E('emergency-error').hidden,input:E('emergency-input').value};
        """)
        self.assertFalse(seen["error"]["hidden"])
        self.assertIn("has to wait 10 seconds", seen["error"]["text"])
        self.assertEqual("", seen["error"]["input"])

    def test_the_dashboard_address_card_names_the_start_line_addresses_once_and_no_other_card_does(self) -> None:
        """Issues row 151: the settings card itself (not only the cut-out helper) lists the start-line addresses that stay allowed."""
        seen = self.scenario("""
          const rows=(start,extra)=>[
            Object.assign({key:'api_allow_origins',title:'Dashboard addresses behind a proxy',kind:'list',current:['https://ops.example.test'],does:'Addresses allowed to open the dashboard.',takes_effect:'at once'},extra||{},start===undefined?{}:{start_line:start}),
            {key:'writable_folders',title:'Writable folders',kind:'list',current:['/work/example'],does:'Folders that can be written.',takes_effect:'at once',start_line:['https://start.example.test']}];
          const draw=async(list)=>{
            Object.keys(ids).forEach(k=>delete ids[k]);
            boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':Object.assign({},OVERVIEW,{settings:{readable:true,settings:list}})});
            await sleep(80);
            const text=title=>{const found=all(E('settings'),n=>n.className==='item'&&n.textContent.startsWith(title))[0];return found?found.textContent:null;};
            return {proxy:text('Dashboard addresses behind a proxy'),folders:text('Writable folders'),quiet:all(E('settings'),n=>n.className==='quiet'&&n.textContent.includes('start-line')).length};     /* the card's one sentence says "start-line addresses" */
          };
          out.listed=await draw(rows(['https://start.example.test']));
          out.empty=await draw(rows([]));
          out.absent=await draw(rows(undefined));
        """)
        sentence = "To withdraw the start-line addresses"           # the one sentence on how to change them (was: "Those stay allowed whatever this list says.")
        listed = seen["listed"]
        self.assertIn("https://start.example.test (from the start line, not removable here)", listed["proxy"])
        self.assertEqual(1, listed["proxy"].count(sentence))
        self.assertEqual(1, listed["proxy"].count("https://start.example.test"))
        self.assertNotIn("start.example.test", listed["folders"])
        self.assertNotIn(sentence, listed["folders"])
        self.assertEqual(1, listed["quiet"])
        for name in ("empty", "absent"):
            self.assertIsNotNone(seen[name]["proxy"], name)
            self.assertNotIn("start line", seen[name]["proxy"], name)
            self.assertNotIn("start-line", seen[name]["proxy"], name)
            self.assertNotIn(sentence, seen[name]["proxy"], name)
            self.assertEqual(0, seen[name]["quiet"], name)
            self.assertNotIn("start.example.test", seen[name]["folders"], name)

    def test_the_dashboard_address_card_lists_a_start_line_address_as_its_own_entry_without_a_remove_button(self) -> None:
        """R44-ADMIN-STARTLINE-LIST: a start-line address is an entry of its own, marked as from the start line, with no Remove button, and one sentence names the command."""
        seen = self.scenario("""
          const row={key:'api_allow_origins',title:'Dashboard addresses behind a proxy',kind:'list',current:['https://saved.example.test'],does:'Addresses allowed to open the dashboard.',takes_effect:'at once',start_line:['https://line.example.test']};
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':Object.assign({},OVERVIEW,{settings:{readable:true,settings:[row]}})});
          await sleep(80);
          const card=all(E('settings'),n=>n.className==='item'&&n.textContent.startsWith('Dashboard addresses behind a proxy'))[0];
          out.entries=all(card,n=>n.tag==='p'&&n.textContent.includes('https://line.example.test')).map(n=>n.textContent);
          out.buttons=buttons(card).map(b=>b.textContent);
          out.card=card.textContent;
        """)
        self.assertEqual(["https://line.example.test (from the start line, not removable here)"], seen["entries"])
        self.assertIn("Remove https://saved.example.test", seen["buttons"])
        self.assertNotIn("Remove https://line.example.test", seen["buttons"])
        self.assertEqual(1, seen["card"].count("forgecommand setup api-listener --no-origins --plan"))
        self.assertIn("Saved in the settings: https://saved.example.test", seen["card"])

    def test_the_effect_line_on_a_card_with_start_line_addresses_is_about_the_saved_list(self) -> None:
        """R45: under a start-line address, the effect line speaks of the saved list; a card without one keeps its words."""
        seen = self.scenario("""
          const row={key:'api_allow_origins',title:'Dashboard addresses behind a proxy',kind:'list',current:['https://saved.example.test'],does:'Addresses allowed to open the dashboard.',takes_effect:'at once',start_line:['https://line.example.test']};
          const plain={key:'trusted_proxies',title:'Gateway addresses',kind:'list',current:['https://gate.example.test'],does:'Gateways the controller trusts.',takes_effect:'at once'};
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':Object.assign({},OVERVIEW,{settings:{readable:true,settings:[row,plain]}})});
          await sleep(80);
          const lined=all(E('settings'),n=>n.className==='item'&&n.textContent.startsWith('Dashboard addresses behind a proxy'))[0];
          const bare=all(E('settings'),n=>n.className==='item'&&n.textContent.startsWith('Gateway addresses'))[0];
          out.lined=all(lined,n=>n.tag==='p'&&n.textContent.includes('takes effect')).map(n=>n.textContent);
          out.bare=all(bare,n=>n.tag==='p'&&n.textContent.includes('takes effect')).map(n=>n.textContent);
        """)
        self.assertEqual(["A change to the saved list takes effect at once."], seen["lined"])
        self.assertEqual(["A change takes effect at once."], seen["bare"])


if __name__ == "__main__":
    unittest.main()
