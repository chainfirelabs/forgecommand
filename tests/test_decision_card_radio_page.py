"""FC-31.7b (C2 as changed by r1): the decision card is a radio group with a direct Send answer.

The real ``dashboard.js`` runs under node against the fake page and the fake controller of ``tests/work_page_world.py``; nothing here reaches a network.

* Shapes: plan or cloud (Recommended and Alternative, and Other where allowed), one option (Alternative only), typed-only (Other only).  Nothing is preselected and Send answer is off until a choice.
* The answer is ``decision.answer`` sent directly (no confirmation sheet) with the digest the controller gave; the Other words are required, in the page, with the controller's length limit.
* One idempotency key per submission, kept until a definitive answer: a lost response is retried with the same key, a changed answer gets a new one; replay, 412, 401, 422 and other failures are each said plainly.
* A reader without authority sees the reason; option words from the record are text, never markup.
"""
from __future__ import annotations

import unittest

from tests import fast_fixtures
from tests.test_work_project_controls_page import CARDS, scenario


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


HELPERS = CARDS + r"""
const radios=()=>all(card(),x=>x.tag==='input');
const radio=value=>radios().find(r=>r.value===value);
const pick=value=>{const r=radio(value);r.checked=true;fire(r,'change');};
const area=()=>all(card(),x=>x.tag==='textarea')[0];
const write=value=>{const a=area();a.value=value;fire(a,'input');};
const sendButton=()=>all(card(),x=>x.tag==='button')[0];
const problem=()=>all(card(),x=>x.className==='card-error')[0];
const look=()=>({radios:radios().map(r=>r.value),checked:radios().filter(r=>r.checked).map(r=>r.value),disabledRadios:radios().filter(r=>r.disabled).map(r=>r.value),
  send:sendButton()?{text:sendButton().textContent,disabled:sendButton().disabled}:null,error:problem()?{text:problem().textContent,hidden:problem().hidden}:null,
  pills:all(card(),x=>x.className.split(' ')[0]==='pill'&&x.parent.className==='opt-head').map(x=>[x.textContent,x.className]),descs:all(card(),x=>x.className==='opt-desc').map(x=>x.textContent),
  labels:all(card(),x=>x.className==='opt-label').map(x=>x.textContent),textShown:area()?!area().parent.hidden:false});
const open=(over,after)=>{as('collaborator');seed(()=>{D.decisions=[dec(5,over||{})];});world.facts={state:'PENDING'};start(process.argv[1],'/work/__PROJECT__');return sleep(200);};
"""

PLAN = "{description:'Starts the work as planned.'}"


class CardShapeTests(unittest.TestCase):
    def test_a_plan_card_is_a_radio_group_with_nothing_chosen_and_send_answer_off(self) -> None:
        seen = scenario(self, HELPERS + r"""
(async()=>{
 const out={};await open({blocks:['T-1'],recommended:{label:'Confirm the plan',action:'work.confirm',description:'Starts the work as planned.'},alternative:{label:'Discard the plan',action:'work.discard'}});
 const c=card();out.look=look();out.head=c.children[0].children.map(x=>[x.tag,x.className,x.textContent]);
 const group=c.children.find(x=>x.tag==='fieldset');out.legend=group.children[0].tag+':'+group.children[0].textContent;out.blocks=group.children.filter(x=>x.className.includes('card-blocks')).map(x=>x.textContent);
 out.note=all(c,x=>x.className.includes('card-note')).map(x=>x.textContent);out.names=[...new Set(radios().map(r=>r.name))].length;out.types=[...new Set(radios().map(r=>r.type))];
 out.textHidden=area()?area().parent.hidden:null;out.max=area().maxLength;out.required=area().getAttribute('aria-required');out.captionFor=all(c,x=>x.tag==='label'&&x.attrs['for']).map(x=>[x.attrs['for'],x.textContent]);out.areaId=area().id;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        look = seen["look"]
        self.assertEqual(["recommended", "alternative", "other"], look["radios"])
        self.assertEqual([], look["checked"], "no option is preselected")
        self.assertEqual({"text": "Send answer", "disabled": True}, look["send"])
        self.assertEqual([["strong", "card-title", "Decision needed"], ["span", "pill", "Waiting for an answer"]], seen["head"])
        self.assertEqual("legend:The plan for this request is ready. Confirm it to start the work, or discard it.", seen["legend"])
        self.assertEqual(["A step waits for this answer."], seen["blocks"])
        self.assertEqual(["The agents continue as soon as you answer."], seen["note"])
        self.assertEqual((1, ["radio"]), (seen["names"], seen["types"]))
        self.assertEqual([["Recommended", "pill ok"], ["Alternative", "pill"]], look["pills"])
        self.assertEqual(["Confirm the plan", "Discard the plan", "Other"], look["labels"])
        self.assertEqual(["Starts the work as planned.", "This discards the plan. Nothing is started.", "Write your own answer."], look["descs"], "record description, else the action words, else (Other) its own line")
        self.assertEqual((True, 8000, "true"), (seen["textHidden"], seen["max"], seen["required"]))
        self.assertEqual([[seen["areaId"], "Your answer (required, at most 8,000 characters)"]], seen["captionFor"])

    def test_no_blocks_means_no_waiting_line_and_an_option_without_any_words_has_no_description(self) -> None:
        seen = scenario(self, HELPERS + r"""
(async()=>{
 const out={};await open({allows_text:false,blocks:[],recommended:null,alternative:{label:'Go on without it',action:'something.new'}});
 out.look=look();out.blocks=all(card(),x=>x.className.includes('card-blocks')).length;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual((["alternative"], [], [], 0), (seen["look"]["radios"], seen["look"]["checked"], seen["look"]["descs"], seen["blocks"]))
        self.assertEqual([["Alternative", "pill"]], seen["look"]["pills"])

    def test_a_card_with_one_option_offers_only_that_option_and_still_waits_for_a_choice(self) -> None:
        seen = scenario(self, HELPERS + r"""
(async()=>{
 const out={};await open({source:'cloud_analysis',allows_text:false,typed_answer:false,recommended:null,alternative:{label:'Continue without analysis',action:'request.continue_without_analysis',description:'Planning goes on with the text that could be read here.'}});
 out.before=look();pick('alternative');out.after=look();sendButton().click();await sleep(120);out.sent=posts();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual((["alternative"], [], True), (seen["before"]["radios"], seen["before"]["checked"], seen["before"]["send"]["disabled"]))
        self.assertEqual((["alternative"], False), (seen["after"]["checked"], seen["after"]["send"]["disabled"]))
        self.assertEqual(["Planning goes on with the text that could be read here."], seen["before"]["descs"])
        (sent,) = seen["sent"]
        self.assertEqual(("decision.answer", {"choice": "alternative"}), (sent["intent"], sent["params"]))

    def test_a_typed_only_card_offers_only_other_and_its_text_is_required(self) -> None:
        seen = scenario(self, HELPERS + r"""
(async()=>{
 const out={};await open({source:'clarification',recommended:null,alternative:null,prompt:'Which folder should this use?'});
 out.before=look();pick('other');out.shown=look().textShown;sendButton().click();await sleep(80);out.empty={look:look(),sent:posts().length,focused:area().focused};
 write('   ');sendButton().click();await sleep(80);out.blank={error:problem().textContent,sent:posts().length};
 write('The docs folder.');out.typed=look().error;sendButton().click();await sleep(120);out.sent=posts();
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual((["other"], [], True, [], ["Write your own answer."]), (seen["before"]["radios"], seen["before"]["checked"], seen["before"]["send"]["disabled"], seen["before"]["pills"], seen["before"]["descs"]))
        self.assertTrue(seen["shown"])
        self.assertEqual("Please write your answer. Nothing is sent without it.", seen["empty"]["look"]["error"]["text"])
        self.assertEqual((0, True), (seen["empty"]["sent"], seen["empty"]["focused"] > 0))
        self.assertEqual(("Please write your answer. Nothing is sent without it.", 0), (seen["blank"]["error"], seen["blank"]["sent"]))
        self.assertTrue(seen["typed"]["hidden"], "typing clears the message")
        (sent,) = seen["sent"]
        self.assertEqual(("decision.answer", "dc-0000000000000005", {"choice": "other", "text": "The docs folder."}, "d" * 64), (sent["intent"], sent["target"], sent["params"], sent["digest"]))

    def test_other_is_refused_with_the_controllers_reason_when_this_reader_may_not_type_an_answer(self) -> None:
        seen = scenario(self, HELPERS + r"""
(async()=>{
 const out={};await open({text_answer:{allowed:false,why:'Only the owner may answer this in words.'}});
 out.look=look();out.area=!!area();out.other=all(card(),x=>x.tag==='label'&&x.dataset.choice==='other').map(x=>[x.attrs['aria-disabled'],x.textContent]);
 const r=radio('other');r.checked=true;fire(r,'change');out.after=look().checked;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(["other"], seen["look"]["disabledRadios"])
        self.assertIn("You cannot answer this question in your own words: Only the owner may answer this in words.", seen["look"]["descs"])
        self.assertFalse(seen["area"])
        self.assertEqual([["true", "OtherYou cannot answer this question in your own words: Only the owner may answer this in words."]], seen["other"])

    def test_a_viewer_or_a_sign_in_that_cannot_act_reads_the_reason_instead_of_the_controls(self) -> None:
        seen = scenario(self, HELPERS + r"""
(async()=>{
 const out={};as('viewer');seed();start(process.argv[1],'/work/__PROJECT__');await sleep(200);
 out.viewer={radios:radios().length,text:card().children.map(c=>c.textContent),form:card().dataset.form||null};
 as('owner');world.session.actions=['task.cancel'];fire(ids.refresh,'click');await sleep(200);out.noSend={radios:radios().length,text:card().children.map(c=>c.textContent)};
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual((0, None), (seen["viewer"]["radios"], seen["viewer"]["form"]))
        self.assertEqual(["Waiting for an answer.", "You are a viewer in this project, so you can read this question but not answer it. Ask the owner for the collaborator role."], seen["viewer"]["text"])
        self.assertEqual(0, seen["noSend"]["radios"])
        self.assertIn("This sign-in can read this question but not answer it.", " ".join(seen["noSend"]["text"]))

    def test_option_words_from_the_record_are_text_never_markup(self) -> None:
        seen = scenario(self, HELPERS + r"""
(async()=>{
 const out={};const nasty='<img src=x onerror=alert(1)><script>boom()</script>\u0007‮&amp;';
 await open({recommended:{label:'<b>Confirm</b>',action:'work.confirm',description:nasty},alternative:{label:'Discard',action:'work.discard',description:'a\u0000b\u001b[31mc'},prompt:'<i>Which?</i>'});
 const c=card();const desc=all(c,x=>x.className==='opt-desc')[0];
 out.desc={text:desc.textContent,kids:desc.kids.length,tags:all(c,x=>['img','script','b','i'].includes(x.tag)).length};
 out.second=all(c,x=>x.className==='opt-desc')[1].textContent;out.label=all(c,x=>x.className==='opt-label')[0].textContent;out.legend=all(c,x=>x.tag==='legend')[0].textContent;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual({"text": "<img src=x onerror=alert(1)><script>boom()</script>\u0007‮&amp;", "kids": 0, "tags": 0}, seen["desc"])
        self.assertEqual("a\u0000b\u001b[31mc", seen["second"])
        self.assertEqual(("<b>Confirm</b>", "<i>Which?</i>"), (seen["label"], seen["legend"]))


class CardAnswerTests(unittest.TestCase):
    def test_send_answer_sends_the_chosen_option_straight_away_with_the_digest_and_no_confirmation(self) -> None:
        seen = scenario(self, HELPERS + r"""
(async()=>{
 const out={};await open();pick('recommended');out.chosen=look();sendButton().click();await sleep(120);
 out.sent=posts();out.status=ids['project-status'].textContent;out.sheet=ids['sheet-title'].textContent;out.after=look().send;
 D.decisions=[dec(5,{state:'APPLIED'})];fire(ids.refresh,'click');await sleep(200);out.settled=card().children.map(c=>c.textContent);
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual((["recommended"], False), (seen["chosen"]["checked"], seen["chosen"]["send"]["disabled"]))
        (sent,) = seen["sent"]
        self.assertEqual(("decision.answer", "dc-0000000000000005", {"choice": "recommended"}, "d" * 64), (sent["intent"], sent["target"], sent["params"], sent["digest"]))
        self.assertEqual("", seen["sheet"], "no confirmation sheet was opened")
        self.assertTrue(seen["status"].startswith("Answered. The controller applied your answer"))
        self.assertEqual({"text": "Answered", "disabled": True}, seen["after"])
        self.assertEqual(["Answered. The answer is in the conversation."], seen["settled"])

    def test_the_selection_and_the_typed_words_survive_a_refresh_and_a_changed_question_clears_a_choice_that_is_gone(self) -> None:
        seen = scenario(self, HELPERS + r"""
(async()=>{
 const out={};await open();pick('other');write('My own words.');fire(ids.refresh,'click');await sleep(200);
 out.kept={checked:look().checked,value:area().value};
 D.decisions=[dec(5,{allows_text:false,typed_answer:false})];fire(ids.refresh,'click');await sleep(200);out.gone={radios:radios().map(r=>r.value),checked:look().checked,send:look().send.disabled};
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual({"checked": ["other"], "value": "My own words."}, seen["kept"])
        self.assertEqual({"radios": ["recommended", "alternative"], "checked": [], "send": True}, seen["gone"])

    def test_send_answer_is_off_while_sending_and_a_second_press_sends_nothing_more(self) -> None:
        seen = scenario(self, HELPERS + r"""
(async()=>{
 const out={};await open();pick('alternative');let release;world.hold=new Promise(r=>{release=r;});
 sendButton().click();await sleep(60);sendButton().click();await sleep(40);out.during={send:look().send,posts:world.intents.length};
 release();await sleep(120);out.after={posts:world.intents.length,send:look().send};
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual(({"text": "Sending…", "disabled": True}, 1), (seen["during"]["send"], seen["during"]["posts"]))
        self.assertEqual(1, seen["after"]["posts"])


class CardFailureTests(unittest.TestCase):
    def test_a_lost_response_is_retried_with_the_same_key_and_a_changed_answer_gets_a_new_one(self) -> None:
        seen = scenario(self, HELPERS + r"""
(async()=>{
 const out={};await open();pick('recommended');world.intentThrow=true;sendButton().click();await sleep(120);
 out.lost={error:look().error,send:look().send};
 world.intentThrow=true;sendButton().click();await sleep(120);        // the same answer, sent again and lost again
 out.keys1=posts().map(p=>p.key);out.digests=posts().map(p=>p.digest);
 pick('other');write('Something else.');world.intentThrow=true;sendButton().click();await sleep(120);   // a changed answer, lost
 write('Something else.');sendButton().click();await sleep(120);                                         // sent again unchanged, and it arrives
 out.keys2=posts().map(p=>p.key);out.params=posts().map(p=>p.params);out.send=look().send;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertIn("it is not known whether your answer was recorded", seen["lost"]["error"]["text"])
        self.assertEqual({"text": "Send answer", "disabled": False}, seen["lost"]["send"])
        self.assertEqual(2, len(seen["keys1"]))
        self.assertEqual(seen["keys1"][0], seen["keys1"][1], "an identical retry is the same request")
        self.assertEqual(seen["digests"][0], seen["digests"][1])
        k = seen["keys2"]
        self.assertEqual(4, len(k))
        self.assertNotEqual(k[1], k[2], "a changed answer is a new request")
        self.assertEqual(k[2], k[3])
        self.assertEqual([{"choice": "recommended"}, {"choice": "recommended"}, {"choice": "other", "text": "Something else."}, {"choice": "other", "text": "Something else."}], seen["params"])
        self.assertEqual({"text": "Answered", "disabled": True}, seen["send"])

    def test_changing_the_words_after_a_lost_response_is_a_new_request_too(self) -> None:
        seen = scenario(self, HELPERS + r"""
(async()=>{
 const out={};await open({recommended:null,alternative:null,source:'clarification'});pick('other');write('First words.');world.intentThrow=true;sendButton().click();await sleep(120);
 write('Edited words.');sendButton().click();await sleep(120);out.keys=posts().map(p=>p.key);out.texts=posts().map(p=>p.params.text);
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertNotEqual(seen["keys"][0], seen["keys"][1])
        self.assertEqual(["First words.", "Edited words."], seen["texts"])

    def test_an_answer_the_controller_already_had_on_record_is_said_as_that(self) -> None:
        seen = scenario(self, HELPERS + r"""
(async()=>{
 const out={};await open();pick('recommended');world.intentExtra={idempotent_replay:true};sendButton().click();await sleep(150);
 out.status=ids['project-status'].textContent;out.sent=posts().length;out.send=look().send;out.checked=look().checked;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertIn("already had this exact request on record", seen["status"])
        self.assertNotIn("Answered. The controller applied", seen["status"])
        self.assertEqual((1, {"text": "Send answer", "disabled": False}), (seen["sent"], seen["send"]))

    def test_a_changed_question_412_says_so_refreshes_and_the_next_send_is_a_new_request(self) -> None:
        seen = scenario(self, HELPERS + r"""
(async()=>{
 const out={};await open();pick('recommended');world.intentStatus=412;world.intentBody={message:'stale'};sendButton().click();await sleep(150);
 out.error=look().error;out.status=ids['project-status'].textContent;out.reads=D.reads.length;out.checked=look().checked;
 world.intentStatus=200;sendButton().click();await sleep(120);out.keys=posts().map(p=>p.key);
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertIn("This changed while you were looking, so nothing was sent.", seen["error"]["text"])
        self.assertIn("This changed while you were looking", seen["status"])
        self.assertGreaterEqual(seen["reads"], 2)
        self.assertEqual(["recommended"], seen["checked"], "the person's choice is not thrown away")
        self.assertNotEqual(seen["keys"][0], seen["keys"][1], "a definitive answer ends that submission")

    def test_a_refused_token_401_asks_for_a_new_token_and_keeps_the_choice(self) -> None:
        seen = scenario(self, HELPERS + r"""
(async()=>{
 const out={};await open();pick('recommended');world.intentStatus=401;world.intentBody={message:'no'};sendButton().click();await sleep(120);
 out.error=look().error;out.token=!ids['token-panel'].hidden;out.help=ids['token-help'].textContent;out.checked=look().checked;out.send=look().send;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertIn("no longer accepts the saved access token, so nothing was sent", seen["error"]["text"])
        self.assertTrue(seen["token"])
        self.assertEqual((["recommended"], False), (seen["checked"], seen["send"]["disabled"]))

    def test_a_refusal_422_is_said_in_the_controllers_words(self) -> None:
        seen = scenario(self, HELPERS + r"""
(async()=>{
 const out={};await open();pick('recommended');world.intentStatus=422;world.intentBody={error:{message:'This question was already answered or closed another way, so nothing was applied.'}};
 sendButton().click();await sleep(150);out.error=look().error.text;out.send=look().send;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual("The controller refused: This question was already answered or closed another way, so nothing was applied. Nothing was done.", seen["error"])
        self.assertEqual({"text": "Send answer", "disabled": False}, seen["send"])

    def test_other_failures_are_plain_and_only_a_server_error_keeps_the_key(self) -> None:
        seen = scenario(self, HELPERS + r"""
(async()=>{
 const out={};await open();pick('recommended');
 world.intentStatus=500;world.intentBody={message:'The controller had a problem.'};sendButton().click();await sleep(120);out.e500=look().error.text;sendButton().click();await sleep(120);
 world.intentStatus=400;world.intentBody={};sendButton().click();await sleep(120);out.e400=look().error.text;sendButton().click();await sleep(120);
 out.keys=posts().map(p=>p.key);
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertEqual("The controller had a problem.", seen["e500"])
        self.assertEqual("The request was not accepted (status 400). Nothing was done.", seen["e400"])
        k = seen["keys"]
        self.assertEqual(4, len(k))
        self.assertEqual(k[0], k[1], "a server error may have been applied: the retry is the same request")
        self.assertEqual(k[1], k[2])
        self.assertNotEqual(k[2], k[3], "a refusal ended that submission")

    def test_a_question_answered_elsewhere_is_refused_before_anything_is_sent(self) -> None:
        seen = scenario(self, HELPERS + r"""
(async()=>{
 const out={};await open();pick('recommended');world.facts={state:'APPLIED'};sendButton().click();await sleep(150);
 out.error=look().error.text;out.sent=posts().length;
 world.preconditionStatus=500;world.facts={state:'PENDING'};sendButton().click();await sleep(120);out.unread=look().error.text;out.sent2=posts().length;
 console.log(JSON.stringify(out));process.exit(0);})();
""")
        self.assertIn("already answered or closed another way, so nothing was changed", seen["error"])
        self.assertEqual((0, 0), (seen["sent"], seen["sent2"]))
        self.assertIn("could not read the current state of this question, so nothing was sent", seen["unread"])


if __name__ == "__main__":
    unittest.main()
