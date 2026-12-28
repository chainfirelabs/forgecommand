"""RC-THREAD-SCROLL: the conversation pane ends at its real end, even when its height grows after the first jump.

The browser lays messages out late (content-visibility guesses a height until a message comes near the screen), so the pane's scrollHeight can grow right
after the page scrolls to the end. The page checks the gap on the next frames and scrolls again. Behaviour runs in node with the fake page the other Work page
tests use; the pane here is a box whose height grows a little each time the page scrolls it, and the frames are run by hand.
"""
from __future__ import annotations

import unittest

from tests import fast_fixtures
from tests.work_page_world import run_scenario


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


SETUP = r"""
const VIEW=200;
const frames=[];
global.requestAnimationFrame=callback=>{frames.push(callback);return frames.length;};
const step=()=>{const queued=frames.splice(0);queued.forEach(callback=>callback());};
// A pane that guesses its height (start) and learns the real one (end) in steps of `grow` each time it is scrolled.
function makePane(start,end,grow){
  const box=new Node_('div');box.id='thread';let top=0,height=start;
  Object.defineProperty(box,'clientHeight',{get:()=>VIEW});
  Object.defineProperty(box,'scrollHeight',{get:()=>height});
  Object.defineProperty(box,'scrollTop',{get:()=>top,set:v=>{top=Math.max(0,Math.min(Number(v),height-VIEW));height=Math.min(end,height+grow);}});
  box.gap=()=>box.scrollHeight-box.scrollTop-VIEW;
  return box;
}
"""
STOPS = {"wheel": "fire(box,'wheel',{})", "touch": "fire(box,'touchstart',{})", "pointer": "fire(box,'pointerdown',{})", "key": "fire(box,'keydown',{key:'ArrowUp'})"}


class FollowTests(unittest.TestCase):
    def test_a_pane_that_grows_after_the_first_jump_is_followed_to_its_real_end(self) -> None:
        seen = run_scenario(self, SETUP + r"""
(async()=>{
 const box=makePane(1000,1400,100);made.thread=box;
 setMessages(3);start(process.argv[1],'/work/__PROJECT__');await sleep(150);
 const first=box.gap();let steps=0;
 while(frames.length&&steps<100){step();steps+=1;}
 console.log(JSON.stringify({first,last:box.gap(),top:box.scrollTop,height:box.scrollHeight,steps,left:frames.length}));process.exit(0);})();
""")
        self.assertGreater(seen["first"], 1)
        self.assertLessEqual(seen["last"], 1)
        self.assertEqual((1400, 1200), (seen["height"], seen["top"]))
        self.assertEqual(0, seen["left"])

    def test_a_pane_that_never_stops_growing_is_followed_only_for_a_short_time(self) -> None:
        seen = run_scenario(self, SETUP + r"""
(async()=>{
 const box=makePane(1000,1000000,100);made.thread=box;
 setMessages(3);start(process.argv[1],'/work/__PROJECT__');await sleep(150);
 let steps=0;while(frames.length&&steps<500){step();steps+=1;}
 console.log(JSON.stringify({steps,left:frames.length}));process.exit(0);})();
""")
        self.assertEqual(0, seen["left"])
        self.assertLessEqual(seen["steps"], 60)
        self.assertGreater(seen["steps"], 1)

    def test_a_wheel_turn_a_touch_a_click_or_a_key_in_the_pane_ends_the_follow_up(self) -> None:
        for name, send in STOPS.items():
            with self.subTest(name):
                seen = run_scenario(self, SETUP + r"""
(async()=>{
 const box=makePane(1000,1400,100);made.thread=box;
 setMessages(3);start(process.argv[1],'/work/__PROJECT__');await sleep(150);
 step();const gapBefore=box.gap();
 __SEND__;box.scrollTop=300;      // the person reads an older part; the frames after this must not pull the pane back down
 const mine=box.scrollTop;
 let steps=0;while(frames.length&&steps<100){step();steps+=1;}
 console.log(JSON.stringify({gapBefore,mine,after:box.scrollTop}));process.exit(0);})();
""".replace("__SEND__", send))
                self.assertGreater(seen["gapBefore"], 1)
                self.assertEqual(seen["mine"], seen["after"])
