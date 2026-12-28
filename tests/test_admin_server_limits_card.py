"""RC-SERVER-LIMITS: the Model servers card on the Admin page, cut from ``admin.js`` and run under node with a small stand-in for the page's helpers."""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from pathlib import Path

SCRIPT = r"""
const fs=require('fs');
const source=fs.readFileSync(process.argv[1],'utf8');
const part=source.slice(source.indexOf('function serverLimitsCard('),source.indexOf('/* ---- model server network'));
const input=JSON.parse(process.argv[2]);
const made=[],focused=[],opened=[];
const node=(tag,cls,text)=>({tag:tag,cls:cls||'',text:text||'',kids:[],attrs:{},listeners:{},style:{},parent:null,
  append(...items){items.forEach(item=>{item.parent=this;});this.kids.push(...items);},
  setAttribute(name,value){this.attrs[name]=String(value);},
  addEventListener(type,fn){this.listeners[type]=fn;},
  focus(){focused.push(this.text);},
  remove(){if(this.parent){this.parent.kids=this.parent.kids.filter(kid=>kid!==this);this.parent=null;}}});
const stubs={
  card:(title,sub)=>{const item=node('section','',title+'|'+sub);made.push(item);return item;},
  el:(tag,cls,text)=>node(tag,cls,text),
  action:(label,callback,tone)=>{const button=node('button',tone==='danger'?'danger':tone===false?'':'secondary',label);button.addEventListener('click',()=>callback(button));return button;},
  plural:(count,one,many)=>count+' '+(count===1?one:many),
  mount:(target,item)=>target.push(item),
  changeServerLimit:(row,name)=>{opened.push(row.key+':'+name);},
  A:{mode:input.mode}
};
const run=new Function(...Object.keys(stubs),part+'\nreturn {serverLimitsCard,LIMIT_MENU};')(...Object.values(stubs));
const target=[];
run.serverLimitsCard(target,input.rows);
const flat=item=>[item.text].concat(...item.kids.map(flat));
const buttons=item=>(item.tag==='button'?[item.text]:[]).concat(...item.kids.map(buttons));
const find=(item,test)=>(test(item)?[item]:[]).concat(...item.kids.map(kid=>find(kid,test)));
const classes=item=>(item.tag==='button'?[item.cls]:[]).concat(...item.kids.map(classes));
const out={classes:classes(target[0]),mounted:target.length,lines:flat(target[0]).filter(Boolean),buttons:buttons(target[0])};
if(input.drive){
  const first=find(target[0],item=>item.tag==='button'&&item.text==='Change')[0];
  first.listeners.click();
  const menu=find(target[0],item=>item.attrs.role==='menu')[0];
  out.menu={label:menu.attrs['aria-label'],items:menu.kids.map(kid=>kid.text),roles:menu.kids.map(kid=>kid.attrs.role),expanded:first.attrs['aria-expanded'],haspopup:first.attrs['aria-haspopup'],focusedFirst:focused[focused.length-1]};
  menu.kids[0].listeners.keydown({key:'ArrowDown',preventDefault(){}});
  out.afterDown=focused[focused.length-1];
  menu.kids[1].listeners.keydown({key:'ArrowDown',preventDefault(){}});
  out.wrapped=focused[focused.length-1];
  menu.kids[0].listeners.keydown({key:'End',preventDefault(){}});
  out.end=focused[focused.length-1];
  menu.kids[0].listeners.keydown({key:'Escape',preventDefault(){}});
  out.afterEscape={open:run.LIMIT_MENU.open,expanded:first.attrs['aria-expanded'],focus:focused[focused.length-1],menusLeft:find(target[0],item=>item.attrs.role==='menu').length};
  first.listeners.click();
  const again=find(target[0],item=>item.attrs.role==='menu')[0];
  again.kids[1].listeners.click();
  out.chosen=opened;out.closedAfterChoice=run.LIMIT_MENU.open===null;
}
console.log(JSON.stringify(out));
"""

TIERS = {"key": "capability_tier", "takes_effect": "for new work", "current": {"local-server-1": "basic", "local-server-2": "standard"}}
RISKS = {"key": "max_risk", "takes_effect": "for new work", "current": {"local-server-1": "LOW", "local-server-2": "HIGH"}}
SLOTS = {"key": "slots", "takes_effect": "at once", "current": {"local-server-1": 1, "local-server-2": 3}}


class ServerLimitsCard(unittest.TestCase):
    def show(self, rows: list[dict], mode: str = "administrator", drive: bool = False) -> dict:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        script = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates" / "admin.js"
        done = subprocess.run([node, "-e", SCRIPT, str(script), json.dumps({"rows": rows, "mode": mode, "drive": drive})], capture_output=True, text=True, timeout=90)
        self.assertEqual(0, done.returncode, done.stderr[-2500:])
        return json.loads(done.stdout.strip().splitlines()[-1])

    def test_each_server_shows_tier_max_risk_and_slots_with_one_change_button(self) -> None:
        seen = self.show([TIERS, RISKS, SLOTS])
        self.assertEqual(1, seen["mounted"])
        self.assertIn("Model servers|2 servers", seen["lines"])
        self.assertIn("local-server-1: tier basic, max risk LOW, 1 slot", seen["lines"])
        self.assertIn("local-server-2: tier standard, max risk HIGH, 3 slots", seen["lines"])
        self.assertEqual(["Change", "Change"], seen["buttons"])
        # RC-ADMIN-CHANGE-BUTTON: made by the Admin page's own action() builder, so the class (and the fill) is that of Add an address.
        self.assertEqual(["secondary", "secondary"], seen["classes"])
        self.assertTrue(any(line.startswith("A change takes effect for new work.") for line in seen["lines"]))

    def test_the_menu_opens_moves_closes_and_opens_the_same_sheet(self) -> None:
        seen = self.show([TIERS, RISKS, SLOTS], drive=True)
        self.assertEqual({"label": "Limits of local-server-1", "items": ["Tier", "Max risk", "Slots"], "roles": ["menuitem"] * 3, "expanded": "true", "haspopup": "menu", "focusedFirst": "Tier"}, seen["menu"])
        self.assertEqual("Max risk", seen["afterDown"])
        self.assertEqual("Slots", seen["wrapped"])
        self.assertEqual("Slots", seen["end"])
        self.assertEqual({"open": None, "expanded": "false", "focus": "Change", "menusLeft": 0}, seen["afterEscape"])
        self.assertEqual(["max_risk:local-server-1"], seen["chosen"])
        self.assertTrue(seen["closedAfterChoice"])

    def test_eight_servers_make_eight_rows_and_eight_buttons(self) -> None:
        names = [f"local-server-{number}" for number in range(1, 9)]
        rows = [{**TIERS, "current": {name: "basic" for name in names}}, {**RISKS, "current": {name: "LOW" for name in names}}, {**SLOTS, "current": {name: 1 for name in names}}]
        seen = self.show(rows)
        self.assertEqual(["Change"] * 8, seen["buttons"])
        self.assertIn("Model servers|8 servers", seen["lines"])

    def test_the_emergency_administrator_sees_the_values_and_a_note_and_no_button(self) -> None:
        seen = self.show([TIERS, RISKS, SLOTS], mode="emergency")
        self.assertIn("local-server-1: tier basic, max risk LOW, 1 slot", seen["lines"])
        self.assertEqual([], seen["buttons"])
        self.assertTrue(any("The emergency administrator cannot change these." in line for line in seen["lines"]))

    def test_a_missing_max_risk_or_slots_row_says_unknown_and_offers_only_the_tier(self) -> None:
        seen = self.show([TIERS])
        self.assertIn("local-server-1: tier basic, max risk unknown, unknown slots", seen["lines"])
        self.assertEqual(["Change", "Change"], seen["buttons"])

    def test_no_server_says_so_and_offers_nothing(self) -> None:
        seen = self.show([{"key": "capability_tier", "takes_effect": "for new work", "current": {}}])
        self.assertIn("Model servers|none set up", seen["lines"])
        self.assertIn("No model server is set up yet.", seen["lines"])
        self.assertEqual([], seen["buttons"])

    def test_an_open_menu_button_keeps_the_card_fill_under_the_pointer(self) -> None:
        css = (Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates" / "dashboard.css").read_text(encoding="utf-8")
        rule = "button.secondary[aria-expanded=true],button.secondary[aria-expanded=true]:hover{background:var(--raised);border-color:var(--line)}"
        self.assertIn(rule, css)
        self.assertLess(css.index("button.secondary:hover{"), css.index(rule))


if __name__ == "__main__":
    unittest.main()
