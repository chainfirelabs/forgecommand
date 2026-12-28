"""Row 150: the Admin Models card says "Qualification needs attention" once, not twice, when a requalification is needed.

The page redraws the notice on every read.  Each redraw marked the new notice as needing the person (the strip under the collapsed card header) and left
the previous one marked, so the strip showed the heading again for every earlier read.  Run under node with the REAL card controller (theme.js).
"""
from __future__ import annotations

import json
import unittest

from tests.test_admin_pages import run_node
from tests.test_admin_tabs import TABS_NODE
from tests.test_fleet_admin_card import FLEET
from tests.test_request_pages import TEMPLATES

PHRASE = "Qualification needs attention"

NODE = TABS_NODE.replace("const ROUTES=(overview)", "const TABROUTES=(overview)").replace(
    "onTick:cb=>{tickers.push(cb);}", "allowed:intent=>ALLOWED.includes(intent),onTick:cb=>{tickers.push(cb);}",
).replace(
    "new Function('document','window','fetch','setTimeout','clearTimeout',fs.readFileSync(process.argv[1],'utf8'))(doc,w,fetchImpl,setTimeout,clearTimeout);\n  return w;",
    "new Function('document','window','fetch','setTimeout','clearTimeout',fs.readFileSync(" + json.dumps(str(TEMPLATES / "fleet.js")) + ",'utf8'))(doc,w,fetchImpl,setTimeout,clearTimeout);\n"
    "  new Function('document','window','fetch','setTimeout','clearTimeout',fs.readFileSync(process.argv[1],'utf8'))(doc,w,fetchImpl,setTimeout,clearTimeout);\n  return w;",
)
assert "TABROUTES" in NODE and "fleet.js" in NODE and "allowed:" in NODE


class QualificationTitleOnceTests(unittest.TestCase):
    def test_the_models_card_names_the_notice_once_however_often_it_is_read(self) -> None:
        body = """
          ALLOWED=['fleet.requalify'];
          bootTabs(Object.assign({},TABROUTES(),ROUTES(RQ(ELIG('RETRY_FAILED',true,'The last qualification check of local-primary failed, so new work to it is refused.')),FLEETBODY)));await sleep(150);
          for(let i=0;i<3;i++){await tickers[0]();await sleep(60);}
          /* (the fake DOM does not detach a node it moves, so each heading is counted once, however many places list it) */
          const heads=root=>all(root,n=>n.tag==='h3'&&n.textContent===%s);
          const shown=()=>{const found=new Set([...heads(E('card-fleet-attention')),...heads(E('fleet-notice'))]);return {strip:found.size,body:0,text:[...found].map(n=>n.textContent).join('|')};};
          out.collapsed=shown();
          E('card-fleet-toggle').click();await sleep(30);
          out.open=shown();
        """ % json.dumps(PHRASE)
        seen = run_node(self, NODE + FLEET + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")
        for state in ("collapsed", "open"):
            self.assertEqual(1, seen[state]["strip"] + seen[state]["body"], seen)
            self.assertEqual(1, seen[state]["text"].count(PHRASE), seen)


if __name__ == "__main__":
    unittest.main()
