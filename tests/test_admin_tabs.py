"""FC-31.9b (FC-31.9 D2, D3, D10): the Admin page's six tabs, run under node against the page's own script, the real card controller cut from theme.js and a tiny fake DOM.

Checked here: each tab's address, a card address in a tab that is not first, which tab opens (the address, else the first tab with something that needs you, else Accounts),
the count each tab shows and its text equivalent, the keys that move between tabs, the address that follows a choice, and where the session panel sits.  The pixel
position of an anchor under the sticky bar is not testable under node; it was measured in a real browser (see the slice's result record).
"""
from __future__ import annotations

import json
import re
import unittest

from tests import fast_fixtures
from tests.modal_world import TEMPLATES
from tests.test_admin_page_scenarios import ADMIN_NODE
from tests.test_admin_pages import run_node


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


# the REAL card controller (theme.js), so the count follows what the page's own code does to a card
TABS_NODE = ADMIN_NODE + r"""
const themeSource=fs.readFileSync(__THEME__,'utf8');
const found=/\(function\(\)\{\nconst opened=new Set\(\)[\s\S]*?\n\}\)\(\);/.exec(themeSource);
if(!found)throw new Error('the card controller was not found in theme.js');
Node_.prototype.after=function(n){n.remove();const p=this.parent;p.kids.splice(p.kids.indexOf(this)+1,0,n);n.parent=p;};
Node_.prototype.before=function(n){n.remove();const p=this.parent;p.kids.splice(p.kids.indexOf(this),0,n);n.parent=p;};
const scrolls=[],focused=[],replaced=[],handlers={};
Node_.prototype.scrollIntoView=function(){scrolls.push(this.id);};
Node_.prototype.focus=function(){focused.push(this.id);};
function bootTabs(routes,hash){
  Object.keys(ids).forEach(k=>delete ids[k]);scrolls.length=0;focused.length=0;replaced.length=0;Object.keys(handlers).forEach(k=>delete handlers[k]);
  const w=win('/admin');
  w.location={pathname:'/admin',search:'',hash:hash||'',origin:'https://forge.example.test'};
  w.history={replaceState:(state,title,url)=>{replaced.push(url);}};
  w.addEventListener=(type,f)=>{(handlers[type]=handlers[type]||[]).push(f);};
  w.sessionStorage={getItem:k=>stores[k]??null,setItem:(k,v)=>{stores[k]=v;}};
  w.ForgeShell={act:{buildEnvelope:(intent,target,params,digest,key)=>({intent_type:intent,target:target,params:params,precondition_digest:digest,idempotency_key:key}),randomKey:()=>'k'},pill:realPill,techDetails:realTech,onTick:cb=>{tickers.push(cb);},markUpdated(){},refreshNow(){}};
  new Function('document','window',found[0])(doc,w);
  const fetchImpl=async(url,options)=>{
    const key=Object.keys(routes).find(k=>url===k||url.startsWith(k));
    if(!key)return response(404,{message:'no route '+url});
    const value=routes[key];const result=typeof value==='function'?value(url):value;
    return result&&result.status&&result.json?result:response(200,result);};
  new Function('document','window','fetch','setTimeout','clearTimeout',fs.readFileSync(process.argv[1],'utf8'))(doc,w,fetchImpl,setTimeout,clearTimeout);
  return w;
}
const TAB_IDS=['accounts','projects','models','sign-in','maintenance','session'];
const ROUTES=(overview)=>({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':overview||OVERVIEW});
const WAITING=Object.assign({},OVERVIEW,{emergency:{set_up:true,state:'USED',spent:true,waiting_for_acknowledgement:true,last_used_at:'2026-10-09T08:00:00+00:00'}});
const tabState=()=>({selected:TAB_IDS.filter(t=>E('atab-'+t).attrs['aria-selected']==='true'),
  shownPanels:TAB_IDS.filter(t=>E('apanel-'+t).hidden===false),
  tabindex:TAB_IDS.map(t=>E('atab-'+t).attrs.tabindex),
  badges:TAB_IDS.map(t=>E('atab-'+t+'-badge').hidden?'':E('atab-'+t+'-badge').textContent),
  words:TAB_IDS.map(t=>E('atab-'+t+'-need').textContent)});
const opened=key=>E('card-'+key+'-toggle').attrs['aria-expanded']==='true';
const press=(id,key)=>{let stopped=false;(E(id).listeners.keydown||[]).forEach(f=>f({key:key,preventDefault(){stopped=true;}}));return stopped;};
""".replace("__THEME__", json.dumps(str(TEMPLATES / "theme.js")))


class AdminTabsUnderNodeTests(unittest.TestCase):
    def scenario(self, body: str) -> dict:
        return run_node(self, TABS_NODE + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def test_the_page_carries_six_tabs_in_order_and_every_card_sits_in_exactly_one_panel(self) -> None:
        html = (TEMPLATES / "admin.html").read_text(encoding="utf-8")
        labels = re.findall(r'role="tab"[^>]*>.*?<span class="admin-tab-label">([^<]+)</span>', html)
        self.assertEqual(["Accounts", "Projects and cloud", "Models and tools", "Sign-in", "Maintenance", "Your session"], labels)
        self.assertIn('role="tablist"', html)
        tabs = {name: re.search(r'<div id="apanel-%s".*?(?=<div id="apanel-|\n      </div>\n    </main>)' % name, html, re.S).group(0)
                for name in ("accounts", "projects", "models", "sign-in", "maintenance", "session")}
        expected = {"accounts": ["people", "devices"], "projects": ["sharing", "groups", "cloud", "policies", "settings", "network", "agent-setup"],
                    "models": ["fleet", "models", "keys", "capabilities", "assessments", "plan-templates", "adapters", "limits", "machines"],
                    "sign-in": ["provider", "signins", "emergency-status", "certificates"], "maintenance": ["maint-runners", "maint-links", "maint-adds"], "session": []}
        for name, keys in expected.items():
            self.assertEqual(keys, re.findall(r'<section id="card-([a-z-]+)" class="panel card"', tabs[name]), name)
        for name in ("accounts", "projects", "models", "sign-in", "maintenance", "session"):                      # (each tab names its panel and the panel its tab)
            self.assertIn('aria-controls="apanel-%s"' % name, html)
            self.assertIn('aria-labelledby="atab-%s"' % name, html)
        # the token and emergency sign-in panels are above the tabs, never inside them
        self.assertLess(html.index('id="token-panel"'), html.index('id="admin-tabs"'))
        self.assertLess(html.index('id="emergency-panel"'), html.index('id="admin-tabs"'))
        self.assertIn('id="session-home"', html)

    def test_each_of_the_six_tab_addresses_selects_its_tab_and_scrolls_to_the_tabs(self) -> None:
        seen = self.scenario("""
          out.each={};
          for(const id of TAB_IDS){
            bootTabs(ROUTES(),'#'+id);await sleep(90);
            out.each[id]={state:tabState(),scrolls:scrolls.slice(),replaced:replaced.slice()};
          }
        """)
        for tab, found in seen["each"].items():
            self.assertEqual([tab], found["state"]["selected"], tab)
            self.assertEqual([tab], found["state"]["shownPanels"], tab)                            # (inactive panels are hidden)
            self.assertEqual(["0" if name == tab else "-1" for name in ("accounts", "projects", "models", "sign-in", "maintenance", "session")], found["state"]["tabindex"], tab)
            self.assertEqual(["admin-tabs"], found["scrolls"], tab)
            self.assertEqual([], found["replaced"], tab)                                           # (arriving at an address does not rewrite it)

    def test_a_card_address_in_a_tab_that_is_not_first_selects_that_tab_opens_the_card_and_scrolls_to_it(self) -> None:
        seen = self.scenario("""
          bootTabs(ROUTES(),'#card-keys');await sleep(90);
          out.keys={state:tabState(),open:opened('keys'),others:opened('models'),scrolls:scrolls.slice()};
          bootTabs(ROUTES(),'#card-certificates');await sleep(90);
          out.certificates={selected:tabState().selected,open:opened('certificates'),scrolls:scrolls.slice()};
          bootTabs(ROUTES(),'#card-nosuch');await sleep(90);
          out.unknown={selected:tabState().selected,scrolls:scrolls.slice()};
        """)
        self.assertEqual(["models"], seen["keys"]["state"]["selected"])
        self.assertEqual(["models"], seen["keys"]["state"]["shownPanels"])
        self.assertTrue(seen["keys"]["open"])
        self.assertFalse(seen["keys"]["others"])                                                   # (only the named card is opened)
        self.assertEqual(["card-keys"], seen["keys"]["scrolls"])
        self.assertEqual(["sign-in"], seen["certificates"]["selected"])
        self.assertTrue(seen["certificates"]["open"])
        self.assertEqual(["card-certificates"], seen["certificates"]["scrolls"])
        self.assertEqual(["accounts"], seen["unknown"]["selected"])                                # (an address that names nothing is ignored)
        self.assertEqual([], seen["unknown"]["scrolls"])

    def test_attention_in_one_tab_selects_it_on_open_and_shows_its_count_in_words_too(self) -> None:
        seen = self.scenario("""
          bootTabs(ROUTES(WAITING));await sleep(90);
          out.opened=tabState();out.scrolls=scrolls.slice();
          bootTabs(ROUTES(WAITING),'#accounts');await sleep(90);
          out.addressWins=tabState();
        """)
        self.assertEqual(["sign-in"], seen["opened"]["selected"])
        self.assertEqual(["sign-in"], seen["opened"]["shownPanels"])
        self.assertEqual(["", "", "", "1", "", ""], seen["opened"]["badges"])
        self.assertEqual(["", "", "", " 1 needs you", "", ""], seen["opened"]["words"])               # (the text equivalent of the badge)
        self.assertEqual([], seen["scrolls"])                                                      # (choosing a tab on open does not move the page)
        self.assertEqual(["accounts"], seen["addressWins"]["selected"])                            # (the address is asked first)
        self.assertEqual(["", "", "", "1", "", ""], seen["addressWins"]["badges"])                    # (and what needs you is still counted in the other tab)

    def test_with_nothing_needing_you_the_page_opens_on_accounts_and_no_tab_shows_a_count(self) -> None:
        seen = self.scenario("""
          bootTabs(ROUTES());await sleep(90);
          out.state=tabState();out.scrolls=scrolls.slice();out.replaced=replaced.slice();
          out.sectionsHidden=E('admin-sections').hidden;
        """)
        self.assertEqual(["accounts"], seen["state"]["selected"])
        self.assertEqual(["accounts"], seen["state"]["shownPanels"])
        self.assertEqual(["", "", "", "", "", ""], seen["state"]["badges"])
        self.assertEqual(["", "", "", "", "", ""], seen["state"]["words"])
        self.assertEqual([], seen["scrolls"])
        self.assertEqual([], seen["replaced"])
        self.assertFalse(seen["sectionsHidden"])

    def test_the_arrow_keys_home_and_end_move_and_activate_a_tab_and_focus_stays_on_the_tab(self) -> None:
        seen = self.scenario("""
          bootTabs(ROUTES());await sleep(90);
          out.right=press('atab-accounts','ArrowRight');out.afterRight=tabState();out.focusRight=focused.slice();
          press('atab-projects','ArrowRight');press('atab-models','ArrowRight');press('atab-sign-in','ArrowRight');press('atab-maintenance','ArrowRight');
          out.atEnd=tabState().selected;
          press('atab-session','ArrowRight');out.wrapped=tabState().selected;
          press('atab-accounts','ArrowLeft');out.wrappedBack=tabState().selected;
          press('atab-session','Home');out.home=tabState().selected;
          press('atab-accounts','End');out.end=tabState().selected;
          out.recorded=replaced.slice();
          focused.length=0;out.other=press('atab-session','a');out.afterOther=tabState().selected;out.focusOther=focused.slice();
        """)
        self.assertTrue(seen["right"])                                                             # (the key is taken: the page does not scroll)
        self.assertEqual(["projects"], seen["afterRight"]["selected"])
        self.assertEqual(["projects"], seen["afterRight"]["shownPanels"])
        self.assertEqual(["atab-projects"], seen["focusRight"])
        self.assertEqual(["session"], seen["atEnd"])
        self.assertEqual(["accounts"], seen["wrapped"])
        self.assertEqual(["session"], seen["wrappedBack"])
        self.assertEqual(["accounts"], seen["home"])
        self.assertEqual(["session"], seen["end"])
        self.assertEqual(["#projects", "#models", "#sign-in", "#maintenance", "#session", "#accounts", "#session", "#accounts", "#session"], seen["recorded"])
        self.assertFalse(seen["other"])                                                            # (other keys are left alone)
        self.assertEqual(["session"], seen["afterOther"])
        self.assertEqual([], seen["focusOther"])

    def test_choosing_a_tab_by_click_records_it_in_the_address_without_scrolling(self) -> None:
        seen = self.scenario("""
          bootTabs(ROUTES());await sleep(90);
          E('atab-models').click();
          out.state=tabState();out.replaced=replaced.slice();out.scrolls=scrolls.slice();out.focused=focused.slice();
        """)
        self.assertEqual(["models"], seen["state"]["selected"])
        self.assertEqual(["models"], seen["state"]["shownPanels"])
        self.assertEqual(["#models"], seen["replaced"])
        self.assertEqual([], seen["scrolls"])
        self.assertEqual([], seen["focused"])

    def test_the_count_follows_attention_that_appears_or_goes_away_later(self) -> None:
        seen = self.scenario("""
          const w=bootTabs(ROUTES());await sleep(90);
          out.before=tabState();
          E('atab-sign-in').click();                                                          // (the person chose a tab: the page no longer follows what needs them)
          const note=doc.createElement('div');E('fleet').append(note);
          w.ForgeCards.get('fleet').attention(note);await sleep(10);
          out.fleet=tabState();
          const second=doc.createElement('div');E('models').append(second);
          w.ForgeCards.get('models').attention(second);                                       // (a second card of the same tab)
          const other=doc.createElement('div');E('provider').append(other);
          w.ForgeCards.get('provider').attention(other);
          const same=doc.createElement('div');E('provider').append(same);
          w.ForgeCards.get('provider').attention(same);                                       // (two items in one card count once)
          await sleep(10);
          out.more=tabState();
          w.ForgeCards.get('fleet').release(note);w.ForgeCards.get('models').release(second);await sleep(10);
          out.fewer=tabState();
          w.ForgeCards.get('fleet').set(true);await sleep(10);                                // (opening a card puts its items back in its body: still counted)
          const again=doc.createElement('div');E('fleet').append(again);w.ForgeCards.get('fleet').attention(again);await sleep(10);
          out.open=tabState().badges;
        """)
        self.assertEqual(["", "", "", "", "", ""], seen["before"]["badges"])
        self.assertEqual(["", "", "1", "", "", ""], seen["fleet"]["badges"])
        self.assertEqual(" 1 needs you", seen["fleet"]["words"][2])
        self.assertEqual(["sign-in"], seen["fleet"]["selected"])                                   # (a later arrival is counted but does not move a person who chose)
        self.assertEqual(["", "", "2", "1", "", ""], seen["more"]["badges"])
        self.assertEqual(" 2 need you", seen["more"]["words"][2])
        self.assertEqual(["", "", "", "1", "", ""], seen["fewer"]["badges"])
        self.assertEqual("", seen["fewer"]["words"][2])
        self.assertEqual(["", "", "1", "1", "", ""], seen["open"])

    def test_what_needs_you_that_arrives_just_after_the_page_opens_is_followed_until_you_choose_or_the_moment_passes(self) -> None:
        seen = self.scenario("""
          let w=bootTabs(ROUTES());await sleep(90);
          out.opened=tabState().selected;
          const note=doc.createElement('div');E('fleet').append(note);
          w.ForgeCards.get('fleet').attention(note);await sleep(10);
          out.followed=tabState().selected;out.recorded=replaced.slice();                     // (moved to the tab that needs you, without rewriting the address)
          w=bootTabs(ROUTES(),'#projects');await sleep(90);
          const other=doc.createElement('div');E('fleet').append(other);
          w.ForgeCards.get('fleet').attention(other);await sleep(10);
          out.addressed=tabState().selected;                                                  // (an address asked for is kept)
          w=bootTabs(ROUTES());await sleep(90);
          const realNow=Date.now;Date.now=()=>realNow()+60000;
          const late=doc.createElement('div');E('fleet').append(late);
          w.ForgeCards.get('fleet').attention(late);await sleep(10);
          out.late=tabState().selected;out.lateBadge=tabState().badges[2];Date.now=realNow;
          w=bootTabs(ROUTES());await sleep(90);
          E('card-people-toggle').attrs.x=1;(E('admin-sections').listeners.click||[]).forEach(f=>f({}));   // (a click anywhere in the cards)
          const third=doc.createElement('div');E('fleet').append(third);
          w.ForgeCards.get('fleet').attention(third);await sleep(10);
          out.touched=tabState().selected;
        """)
        self.assertEqual(["accounts"], seen["opened"])
        self.assertEqual(["models"], seen["followed"])
        self.assertEqual([], seen["recorded"])
        self.assertEqual(["projects"], seen["addressed"])
        self.assertEqual(["accounts"], seen["late"])
        self.assertEqual("1", seen["lateBadge"])
        self.assertEqual(["accounts"], seen["touched"])

    def test_the_address_changing_later_selects_that_tab_or_card_and_the_session_panel_sits_in_its_tab_only_while_the_tabs_show(self) -> None:
        seen = self.scenario("""
          const w=bootTabs(ROUTES());await sleep(90);
          out.inTab=E('session-panel').parent.id;
          w.location.hash='#card-limits';(handlers.hashchange||[]).forEach(f=>f());
          out.limits={selected:tabState().selected,open:opened('limits'),scrolls:scrolls.slice()};
          w.location.hash='#session';(handlers.hashchange||[]).forEach(f=>f());
          out.session=tabState().selected;
          w.location.hash='#nothing';(handlers.hashchange||[]).forEach(f=>f());
          out.stays=tabState().selected;
          // no admin session yet: the tabs are not shown and the session panel (Start) stays where it was, above them
          bootTabs({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION({available:true,reason:null,needs_session:true,session:null})});await sleep(90);
          out.beforeStart={sections:E('admin-sections').hidden,home:E('session-panel').parent?E('session-panel').parent.id:null,start:E('session-start').hidden};
        """)
        self.assertEqual("apanel-session", seen["inTab"])
        self.assertEqual(["models"], seen["limits"]["selected"])
        self.assertTrue(seen["limits"]["open"])
        self.assertEqual(["card-limits"], seen["limits"]["scrolls"][-1:])
        self.assertEqual(["session"], seen["session"])
        self.assertEqual(["session"], seen["stays"])
        self.assertTrue(seen["beforeStart"]["sections"])
        self.assertFalse(seen["beforeStart"]["start"])
        self.assertNotEqual("apanel-session", seen["beforeStart"]["home"])


if __name__ == "__main__":
    unittest.main()
