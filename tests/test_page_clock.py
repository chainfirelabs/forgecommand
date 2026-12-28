"""FC-31.6g1/g2 (D-129): one display clock on every page, under node, with the REAL helper cut from shell.js and the REAL callers cut from each page script.

TZ is set on every node process (env=), so the zone is the test's own.  No assertion is conditional.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import unittest
from datetime import datetime, timedelta, timezone

from forgecommand import agent_map
from tests.test_request_pages import TEMPLATES

NODE = shutil.which("node")
SHELL = (TEMPLATES / "shell.js").read_text(encoding="utf-8")
CUT = re.search(r"/\* FC-31\.6g1 \(D-129\).*?/\* end FC-31\.6g1 \*/", SHELL, re.S)

PRELUDE = r"""
const fs=require('fs');
const cut=process.env.CLOCK_CUT;
const real=new Function('let serverOffset=0;'+cut+';return {when,sentenceTime,setOffset:v=>{serverOffset=v;}};')();
const realDate=Date;
function at(iso){const fixed=realDate.parse(iso);Date.now=()=>fixed;}
const status=fs.readFileSync(process.argv[2],'utf8'),map=fs.readFileSync(process.argv[3],'utf8');
function fn(text,name){const m=new RegExp('function '+name+'\\([^\\n]*').exec(text);if(!m)throw new Error(name+' not found');return m[0].replace(/\s*\/\*.*$/,'');}
const door={when:real.when};
const utcOf=new Function('window',fn(status,'clock')+';return clock;')({ForgeShell:door});
const mapFns=new Function('window',fn(map,'dayText')+';'+fn(map,'dayStart')+';'+fn(map,'clock')+';return {dayText,dayStart,clock};')({ForgeShell:door});
const out={};
"""


SHOWN = re.compile(r"\b(\d{1,2}):(\d\d) (AM|PM) (EST|EDT|GMT\+9|UTC)")


def compact(value):
    """Row 79: each shown "6:30 PM EST" rewritten as "18:30", so the tests below read the instant; the format itself is pinned by ``test_the_format_is_12_hour_with_the_zone``."""
    if isinstance(value, str):
        return SHOWN.sub(lambda m: f"{int(m[1]) % 12 + (12 if m[3] == 'PM' else 0):02d}:{m[2]}", value)
    if isinstance(value, list):
        return [compact(item) for item in value]
    return {key: compact(item) for key, item in value.items()} if isinstance(value, dict) else value


def run(zone: str, body: str, *, raw: bool = False) -> dict:
    assert NODE and CUT
    script = PRELUDE + body + "\nconsole.log(JSON.stringify(out));"
    # the cut is passed as a file argument so no quoting can change it
    done = subprocess.run([NODE, "-e", script, "-", str(TEMPLATES / "status.js"), str(TEMPLATES / "agent-map.js")],
                          capture_output=True, text=True, timeout=60, env={"TZ": zone, "PATH": "/usr/bin:/bin", "CLOCK_CUT": CUT.group(0)})
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout) if raw else compact(json.loads(done.stdout))


@unittest.skipUnless(NODE, "node is required")
class PageClockTests(unittest.TestCase):
    def test_the_format_is_12_hour_with_the_zone(self) -> None:
        body = """at('2026-11-04T23:45:00Z');out.v=['2026-11-04T23:30:00Z','2026-11-04T05:00:00Z','2026-11-03T17:00:00Z','2026-10-08T00:04:00Z'].map(v=>real.when(v));
          out.e=real.when('2026-11-04T23:30:00Z',{exact:true});"""
        seen = run("America/New_York", body, raw=True)
        self.assertEqual(["Today 6:30 PM EST", "Today 12:00 AM EST", "Yesterday 12:00 PM EST", "2026-10-07 8:04 PM EDT"], seen["v"])
        self.assertEqual("2026-11-04 6:30 PM EST", seen["e"])

    def test_same_instant_reads_in_each_zone_and_never_says_utc(self) -> None:
        body = "at('2026-11-04T12:00:00Z');out.v=real.when('2026-11-04T00:30:00Z');out.e=real.when('2026-11-04T00:30:00Z',{exact:true});"
        tokyo = run("Asia/Tokyo", body)
        new_york = run("America/New_York", body)
        self.assertEqual("Today 09:30", tokyo["v"])
        self.assertEqual("Yesterday 19:30", new_york["v"])
        self.assertEqual("2026-11-03 19:30", new_york["e"])
        for seen in (tokyo, new_york):
            self.assertNotIn("UTC", seen["v"])
            self.assertNotIn("UTC", seen["e"])

    def test_today_yesterday_tomorrow_and_an_older_date(self) -> None:
        out = run("Asia/Tokyo", """at('2026-11-04T03:00:00Z');
          out.r=['2026-11-04T05:00:00Z','2026-11-03T08:48:00Z','2026-11-05T01:00:00Z','2026-11-02T08:48:00Z','2026-11-06T08:48:00Z'].map(v=>real.when(v));
          out.x=['2026-11-04T05:00:00Z','2026-11-03T08:48:00Z','2026-11-05T01:00:00Z'].map(v=>real.when(v,{exact:true}));""")
        self.assertEqual(["Today 14:00", "Yesterday 17:48", "Tomorrow 10:00", "2026-11-02 17:48", "2026-11-06 17:48"], out["r"])
        self.assertEqual(["2026-11-04 14:00", "2026-11-03 17:48", "2026-11-05 10:00"], out["x"])

    def test_a_fixed_now_either_side_of_local_midnight(self) -> None:
        out = run("Asia/Tokyo", """const t='2026-11-04T14:30:00Z';
          at('2026-11-04T14:59:00Z');out.before=real.when(t);
          at('2026-11-04T15:01:00Z');out.after=real.when(t);""")
        self.assertEqual("Today 23:30", out["before"])
        self.assertEqual("Yesterday 23:30", out["after"])

    def test_the_days_around_a_new_york_clock_change(self) -> None:
        # the clocks went back on 2026-11-01 (that local day has 25 hours), forward on 2026-03-08 (23 hours)
        out = run("America/New_York", """at('2026-11-02T16:00:00Z');out.back=real.when('2026-11-01T17:00:00Z');out.back0=real.when('2026-11-02T14:00:00Z');
          at('2026-03-09T16:00:00Z');out.fwd=real.when('2026-03-08T23:30:00Z');
          at('2026-11-01T05:30:00Z');out.edge=real.when('2026-10-31T23:30:00Z');""")
        self.assertEqual("Yesterday 12:00", out["back"])
        self.assertEqual("Today 09:00", out["back0"])
        self.assertEqual("Yesterday 19:30", out["fwd"])
        self.assertEqual("Yesterday 19:30", out["edge"])
        # 2026-11-01 00:30 local is 04:30Z (still EDT): a 24-hour subtraction from 2026-11-02 00:10 local would call it Today
        out2 = run("America/New_York", "at('2026-11-02T05:10:00Z');out.v=real.when('2026-11-01T04:30:00Z');")
        self.assertEqual("Yesterday 00:30", out2["v"])

    def test_exact_never_says_today(self) -> None:
        out = run("Asia/Tokyo", "at('2026-11-04T03:00:00Z');out.v=real.when('2026-11-04T03:00:00Z',{exact:true});out.s=utcOf('2026-11-04T03:00:00Z',true);")
        self.assertEqual("2026-11-04 12:00", out["v"])
        self.assertEqual("2026-11-04 12:00", out["s"])

    def test_no_zone_is_utc_missing_and_unreadable_are_null(self) -> None:
        out = run("Asia/Tokyo", """at('2026-11-04T03:00:00Z');
          out.a=real.when('2026-11-04T01:00:00',{exact:true});out.b=real.when('2026-11-04 01:00',{exact:true});out.c=real.when('2026-11-04',{exact:true});
          out.n=[null,undefined,'','  ','not a time',12].map(v=>real.when(v));""")
        self.assertEqual("2026-11-04 10:00", out["a"])
        self.assertEqual("2026-11-04 10:00", out["b"])
        self.assertEqual("2026-11-04 09:00", out["c"])  # a date alone keeps Date.parse's reading (UTC midnight)
        self.assertEqual([None] * 6, out["n"])

    def test_a_server_offset_moves_today(self) -> None:
        out = run("Asia/Tokyo", """at('2026-11-04T14:00:00Z');const t='2026-11-04T14:30:00Z';out.plain=real.when(t);
          real.setOffset(2*3600*1000);out.shifted=real.when(t);""")
        self.assertEqual("Today 23:30", out["plain"])
        self.assertEqual("Yesterday 23:30", out["shifted"])

    def test_status_utc_is_a_thin_caller_and_keeps_its_unknown_words(self) -> None:
        out = run("Asia/Tokyo", """at('2026-11-04T03:00:00Z');
          out.cell=utcOf('2026-11-04T02:12:00Z');out.sentence=utcOf('2026-11-04T02:12:00Z',true);out.bad=[utcOf(null),utcOf('garbage')];
          out.map=mapFns.clock('2026-11-04T02:12:00Z');out.mapBad=mapFns.clock('garbage');""")
        self.assertEqual("Today 11:12", out["cell"])
        self.assertEqual("2026-11-04 11:12", out["sentence"])
        self.assertEqual(["unknown time", "unknown time"], out["bad"])
        self.assertEqual("Today 11:12", out["map"])
        self.assertEqual("an unknown time", out["mapBad"])

    def test_the_map_since_day_is_a_local_day_sent_as_an_instant_the_parser_reads(self) -> None:
        late = run("Asia/Tokyo", "at('2026-11-04T16:00:00Z');out.day=mapFns.dayText(new Date(Date.now()));")
        self.assertEqual("2026-11-05", late["day"])  # 01:00 the next day in Tokyo, still the 4th in UTC
        out = run("Asia/Tokyo", """at('2026-11-04T03:00:00Z');
          out.day=mapFns.dayText(new Date(Date.now()));out.start=mapFns.dayStart('2026-11-04');
          out.oldest=mapFns.dayStart(mapFns.dayText(new Date(Date.now()-89*86400000)));""")
        self.assertEqual("2026-11-04", out["day"])
        self.assertEqual("2026-11-03T15:00:00.000Z", out["start"])  # Tokyo midnight is the previous UTC evening
        now = datetime(2026, 11, 4, 3, 0, tzinfo=timezone.utc)
        for value in (out["start"], out["oldest"]):
            _filter, since, _project = agent_map.parse_query({"filter": "completed", "since": value}, now)
            self.assertEqual(timezone.utc, since.tzinfo)
        self.assertEqual(datetime(2026, 11, 3, 15, 0, tzinfo=timezone.utc), agent_map.parse_query({"filter": "completed", "since": out["start"]}, now)[1])
        self.assertLessEqual(now - agent_map.parse_query({"filter": "completed", "since": out["oldest"]}, now)[1], timedelta(days=90))

    def test_neither_page_formats_its_own_utc_time(self) -> None:
        for script in ("status.js", "agent-map.js"):
            self.assertNotIn("utcSentences", (TEMPLATES / script).read_text(encoding="utf-8"), script)
        for script in ("status.js", "agent-map.js"):
            self.assertNotIn("toISOString().replace('T',' ')", (TEMPLATES / script).read_text(encoding="utf-8"))


# ---- FC-31.6g2: Admin, Account, the sidebar, Work and Review ----
PRELUDE2 = r"""
const fs=require('fs');
const cut=process.env.CLOCK_CUT;
const real=new Function('let serverOffset=0;'+cut+';return {when,sentenceTime};')();
const realDate=Date;
function at(iso){const fixed=realDate.parse(iso);Date.now=()=>fixed;}
const src=n=>fs.readFileSync(process.env.TPL+'/'+n,'utf8');
function fn(text,name){const m=new RegExp('function '+name+'\\([^\\n]*').exec(text);if(!m)throw new Error(name+' not found');return m[0].replace(/\s*\/\*.*$/,'');}
const door={when:real.when,sentenceTime:real.sentenceTime},none={};
const adminWhen=w=>new Function('window',fn(src('admin.js'),'when')+';return when;')(w);
const accountWhen=w=>new Function('window',fn(src('account.js'),'when')+';return when;')(w);
const sidebarWhen=w=>new Function('window',fn(src('sidebar.js'),'when')+';return when;')(w);
const dash=src('dashboard.js');
const stampWords=w=>new Function('window',/function stampWords\(value,exact\)\{[\s\S]*?\n\}\n/.exec(dash)[0]+';return stampWords;')(w);
const rev=src('review.js');
const clockWords=w=>new Function('window',fn(rev,'text')+';'+fn(rev,'clockWords')+';return clockWords;')(w);
const stat=src('status.js');
const sentenceWordsOf=(text,w)=>new Function('window',fn(text,'sentenceWords')+';return sentenceWords;')(w);
const hcWordsOf=w=>new Function('window',fn(stat,'sentenceWords')+';'+fn(stat,'hcWords')+';return hcWords;')(w);
const out={};
"""


def run2(zone: str, body: str) -> dict:
    assert NODE and CUT
    script = PRELUDE2 + body + "\nconsole.log(JSON.stringify(out));"
    done = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=60,
                          env={"TZ": zone, "PATH": "/usr/bin:/bin", "CLOCK_CUT": CUT.group(0), "TPL": str(TEMPLATES)})
    assert done.returncode == 0, done.stderr
    return compact(json.loads(done.stdout))


SAME_INSTANT = "at('2026-11-04T12:00:00Z');const t='2026-11-04T00:30:00Z';"


@unittest.skipUnless(NODE, "node is required")
class OtherPagesClockTests(unittest.TestCase):
    def test_admin_and_account_read_the_same_instant_differently_in_two_zones(self) -> None:
        body = SAME_INSTANT + """for(const [n,make] of [['admin',adminWhen],['account',accountWhen]]){const when=make({ForgeShell:door});
          out[n]={cell:when(t),sentence:when(t,true),never:[when(''),when(null),when(undefined)],bad:when('garbage'),dateOnly:when('2026-11-04',true)};}"""
        tokyo = run2("Asia/Tokyo", body)
        new_york = run2("America/New_York", body)
        for page in ("admin", "account"):
            self.assertEqual("Today 09:30", tokyo[page]["cell"], page)
            self.assertEqual("2026-11-04 09:30", tokyo[page]["sentence"], page)
            self.assertEqual("Yesterday 19:30", new_york[page]["cell"], page)
            self.assertEqual("2026-11-03 19:30", new_york[page]["sentence"], page)
            self.assertEqual(["never"] * 3, tokyo[page]["never"], page)
            self.assertEqual("garbage", tokyo[page]["bad"], page)       # unreadable keeps today's String(value)
            self.assertEqual("2026-11-04 09:00", tokyo[page]["dateOnly"], page)

    def test_a_missing_shell_keeps_the_fallback_words_on_every_page(self) -> None:
        out = run2("Asia/Tokyo", """const raw='2026-11-04T00:30:00Z';
          out.admin=[adminWhen(none)(raw),adminWhen(none)(''),adminWhen({ForgeShell:{}})(raw)];
          out.account=[accountWhen(none)(raw),accountWhen(none)(null)];
          out.sidebar=[sidebarWhen(none)(raw),sidebarWhen(none)(null),sidebarWhen(none)(undefined)];
          out.work=[stampWords(none)(raw),stampWords(none)(null)];
          out.review=[clockWords(none)(raw),clockWords(none)(null),clockWords(none)('')];""")
        raw = "2026-11-04T00:30:00Z"
        self.assertEqual([raw, "never", raw], out["admin"])
        self.assertEqual([raw, "never"], out["account"])
        self.assertEqual([raw, "", ""], out["sidebar"])
        self.assertEqual([raw, ""], out["work"])
        self.assertEqual([raw, "unknown", "unknown"], out["review"])

    def test_sidebar_work_and_review_read_the_same_instant_differently_in_two_zones(self) -> None:
        body = SAME_INSTANT + """const w={ForgeShell:door};
          out.sidebar=[sidebarWhen(w)(t),sidebarWhen(w)(t,true),sidebarWhen(w)('garbage'),sidebarWhen(w)(null)];
          out.work=[stampWords(w)(t),stampWords(w)(t,true),stampWords(w)('garbage'),stampWords(w)('')];
          out.review=[clockWords(w)(t),clockWords(w)('garbage')];"""
        tokyo = run2("Asia/Tokyo", body)
        new_york = run2("America/New_York", body)
        self.assertEqual(["Today 09:30", "2026-11-04 09:30", "garbage", ""], tokyo["sidebar"])
        self.assertEqual(["Yesterday 19:30", "2026-11-03 19:30", "garbage", ""], new_york["sidebar"])
        self.assertEqual(["Today 09:30", "2026-11-04 09:30", "garbage", ""], tokyo["work"])
        self.assertEqual(["Yesterday 19:30", "2026-11-03 19:30", "garbage", ""], new_york["work"])
        self.assertEqual(["2026-11-04 09:30", "garbage"], tokyo["review"])        # Review's time is a sentence: always the exact form
        self.assertEqual(["2026-11-03 19:30", "garbage"], new_york["review"])

    def test_the_sidebar_deleted_row_names_the_local_day(self) -> None:
        sidebar = (TEMPLATES / "sidebar.js").read_text(encoding="utf-8")
        found = re.search(r"const date=(.*?);\s*/\*", sidebar)
        self.assertIsNotNone(found)
        expression = json.dumps(found.group(1))
        body = ("at('2026-11-04T12:00:00Z');const day=new Function('when','item','return '+%s);const when=sidebarWhen({ForgeShell:door});"
                "out.v=[day(when,{purge_on:'2026-11-07T20:00:00Z'}),day(when,{purge_on:null}),day(when,{purge_on:'garbage'}),day(when,{purge_on:'2026-11-05T01:00:00Z'}),"
                "day(when,{purge_on:'2026-11-07Tgarbage'})];"
                "const bare=sidebarWhen({});out.none=[day(bare,{purge_on:'2026-11-07T20:00:00Z'}),day(bare,{purge_on:'garbage'})];") % expression
        tokyo = run2("Asia/Tokyo", body)
        new_york = run2("America/New_York", body)
        self.assertEqual(["2026-11-08", "", "", "2026-11-05", ""], tokyo["v"])        # 05:00 on the 8th in Tokyo; the last but one is a day the default form would call Tomorrow/Today
        self.assertEqual(["2026-11-07", "", "", "2026-11-04", ""], new_york["v"])
        self.assertEqual(["", ""], tokyo["none"])        # FC-31.6g4: no shell clock, no raw characters: the row says 'its purge date'
        self.assertNotIn("toLocale", sidebar)
        self.assertIn("'Recover until '+(date||'its purge date')", sidebar)
        self.assertIn("'. It can be recovered until '+(date||'its purge date')+'.'", sidebar)
        self.assertNotIn(".slice(0,10)", sidebar)

    def test_review_decision_line_uses_the_exact_form(self) -> None:
        review = (TEMPLATES / "review.js").read_text(encoding="utf-8")
        found = re.search(r"const decided=.*?;\n", review)
        self.assertIsNotNone(found)
        body = ("const set={decisions:[{round:2,decision:'ok',actor:'Ana',occurred_at:'2026-11-04T00:30:00Z'},{round:3,decision:'no',actor:'Bo',occurred_at:null}]};"
                "out.v=new Function('window','words','set',fn(rev,'text')+';'+fn(rev,'clockWords')+';'+%s+';return decided;')({ForgeShell:door},x=>x,set);") % json.dumps(found.group(0))
        tokyo = run2("Asia/Tokyo", body)
        self.assertEqual(["Round 2: ok by Ana at 2026-11-04 09:30", "Round 3: no by Bo at unknown"], tokyo["v"])
        self.assertIn("clockWords(item.occurred_at)", found.group(0))

    def test_no_page_formats_a_date_by_locale(self) -> None:
        for name in ("admin.js", "account.js", "sidebar.js", "dashboard.js", "review.js", "status.js", "agent-map.js"):
            source = (TEMPLATES / name).read_text(encoding="utf-8")
            self.assertNotIn("toLocaleDateString", source, name)
            self.assertNotIn("toLocaleTimeString", source, name)
            self.assertNotIn("dateStyle", source, name)
            for use in re.findall(r".{30}toLocaleString\(.{20}", source):
                self.assertRegex(use, r"ANSWER_MAX|CARD_TEXT_MAX|\.length\.toLocaleString|worker_claim_length\.toLocaleString|\.length;count\.textContent=n\.toLocaleString", (name, use))      # what is left formats a character limit or a length, not a date (FC-31.7b: CARD_TEXT_MAX; P12-08b: the agent-setup field counter)

    def test_no_page_passes_a_utc_option(self) -> None:
        for script in ("admin.js", "account.js", "dashboard.js", "review.js"):
            self.assertNotIn("utcSentences", (TEMPLATES / script).read_text(encoding="utf-8"), script)

    def test_a_time_with_words_after_it_is_exact_and_a_cell_is_not(self) -> None:
        admin = (TEMPLATES / "admin.js").read_text(encoding="utf-8")
        account = (TEMPLATES / "account.js").read_text(encoding="utf-8")
        for snippet in ("valid until '+when(result.expires_at,true)", "was valid until ')+when(code.expires_at,true)", "'Applied '+when(entry.at,true)+' by '", "' · ends '+when(entry.expires_at,true)+' at the latest'"):
            self.assertIn(snippet, admin)
        self.assertIn("Your password was set '+when(view.password.set_at,true)", account)
        self.assertIn("it ends '+when(how.expires_at,true)+' at the latest", account)
        self.assertIn("'Created '+when(device.issued_at)+' · expires '+when(device.expires_at)", admin)
        self.assertIn("when(row.at)+' · '+row.what", admin)
        self.assertIn("used.textContent=when(entry.last_seen_at)", account)


SENTENCE = "New work is paused since 2026-10-12 14:18 UTC (12 min ago), so nothing new starts."
FIELD = "{at:'2026-10-12T14:18:00+00:00',text:'2026-10-12 14:18 UTC'}"


@unittest.skipUnless(NODE, "node is required")
class SentenceTimeTests(unittest.TestCase):
    """FC-31.6g3 (D-129): the UTC time inside a controller sentence shows in the viewer's zone, through the real helper and the real page callers."""

    def test_the_same_sentence_reads_in_each_zone_and_says_no_utc(self) -> None:
        body = f"const words={json.dumps(SENTENCE)},field={FIELD};out.v=real.sentenceTime(words,field);"
        tokyo, new_york = run2("Asia/Tokyo", body), run2("America/New_York", body)
        self.assertEqual("New work is paused since 2026-10-12 23:18 (12 min ago), so nothing new starts.", tokyo["v"])
        self.assertEqual("New work is paused since 2026-10-12 10:18 (12 min ago), so nothing new starts.", new_york["v"])
        for seen in (tokyo["v"], new_york["v"]):
            self.assertNotIn("UTC", seen)

    def test_the_emergency_row_time_has_seconds_and_no_zone_and_is_read_as_utc(self) -> None:
        words = "The emergency administrator signed in at the workstation (2026-10-12 14:18:03 UTC). It exists for when no administrator can sign in."
        body = (f"const words={json.dumps(words)};out.a=real.sentenceTime(words,{{at:'2026-10-12T14:18:03',text:'2026-10-12 14:18:03 UTC'}});"
                f"out.b=hcWordsOf({{ForgeShell:door}})({{sentence:words,action:'Acknowledge it.',facts:{{sentence_time:{{at:'2026-10-12T14:18:03',text:'2026-10-12 14:18:03 UTC'}}}}}});")
        tokyo, new_york = run2("Asia/Tokyo", body), run2("America/New_York", body)
        self.assertEqual("The emergency administrator signed in at the workstation (2026-10-12 23:18). It exists for when no administrator can sign in.", tokyo["a"])
        self.assertEqual("The emergency administrator signed in at the workstation (2026-10-12 10:18). It exists for when no administrator can sign in. Acknowledge it.", new_york["b"])
        self.assertNotIn("UTC", tokyo["b"])

    def test_a_missing_or_unusable_field_keeps_the_words_unchanged(self) -> None:
        body = f"""const words={json.dumps(SENTENCE)};
          out.v=[undefined,null,{{}},[],'x',5,{{at:'2026-10-12T14:18:00Z'}},{{text:'2026-10-12 14:18 UTC'}},{{at:5,text:'2026-10-12 14:18 UTC'}},{{at:'garbage',text:'2026-10-12 14:18 UTC'}},
            {{at:'2026-10-12T14:18:00Z',text:''}},{{at:'2026-10-12T14:18:00Z',text:'2026-10-12 15:18 UTC'}},{{at:'',text:'2026-10-12 14:18 UTC'}}].map(field=>real.sentenceTime(words,field));
          out.w=[undefined,null,5].map(value=>real.sentenceTime(value,{FIELD}));"""
        out = run2("Asia/Tokyo", body)
        self.assertEqual([SENTENCE] * 13, out["v"])
        self.assertEqual([None, None, 5], out["w"])

    def test_the_match_is_literal_and_only_the_first_one_is_replaced(self) -> None:
        # a person's reason holding the same-looking time stays; characters that mean something in a pattern or a replacement string mean nothing here
        held = "Waiting - held by a person since 2026-10-12 14:18 UTC (12 min ago). Reason given: redo it after 2026-10-12 14:18 UTC, $& $1 $$ (.*)."
        body = f"""out.a=real.sentenceTime({json.dumps(held)},{FIELD});
          out.b=real.sentenceTime('since 2026-10-12 14x18 UTC here',{{at:'2026-10-12T14:18:00Z',text:'2026-10-12 14.18 UTC'}});
          out.c=real.sentenceTime('at (a|b) now',{{at:'2026-10-12T14:18:00Z',text:'(a|b)'}});
          out.d=real.sentenceTime('at 2026-10-12 14:18 UTC.',{{at:'2026-10-12T14:18:00Z',text:'2026-10-12 14:18 UTC'}});"""
        out = run2("Asia/Tokyo", body)
        self.assertEqual("Waiting - held by a person since 2026-10-12 23:18 (12 min ago). Reason given: redo it after 2026-10-12 14:18 UTC, $& $1 $$ (.*).", out["a"])
        self.assertEqual("since 2026-10-12 14x18 UTC here", out["b"])      # a pattern would have matched the dot
        self.assertEqual("at 2026-10-12 23:18 now", out["c"])      # the value the server gave is replaced even if it is not a time, but only when the at is readable
        self.assertEqual("at 2026-10-12 23:18.", out["d"])

    def test_the_replacement_is_never_read_as_a_pattern_even_when_the_text_holds_dollar_signs(self) -> None:
        out = run2("Asia/Tokyo", "out.v=real.sentenceTime('a $& b $` c',{at:'2026-10-12T14:18:00Z',text:'$&'});")
        self.assertEqual("a 2026-10-12 23:18 b $` c", out["v"])

    def test_every_page_caller_keeps_the_words_when_the_shell_is_missing_and_uses_the_shell_when_present(self) -> None:
        body = f"""const words={json.dumps(SENTENCE)},field={FIELD};
          for(const [n,text] of [['status',stat],['dashboard',dash],['review',rev]]){{
            out[n]=[sentenceWordsOf(text,none)(words,field),sentenceWordsOf(text,{{ForgeShell:{{}}}})(words,field),sentenceWordsOf(text,{{ForgeShell:door}})(words,field),sentenceWordsOf(text,{{ForgeShell:door}})(words,null)];}}"""
        out = run2("Asia/Tokyo", body)
        shown = "New work is paused since 2026-10-12 23:18 (12 min ago), so nothing new starts."
        for page in ("status", "dashboard", "review"):
            self.assertEqual([SENTENCE, SENTENCE, shown, SENTENCE], out[page], page)

    def test_the_pages_draw_the_sentences_through_the_caller(self) -> None:
        for page, wanted in (("dashboard.js", "sentenceWords(task.waiting.words,task.waiting.sentence_time)"), ("review.js", "sentenceWords(task.waiting.words,task.waiting.sentence_time)"),
                             ("status.js", "sentenceWords(row.why,row.why_time)"), ("status.js", "sentenceWords(row.sentence,facts.sentence_time)"),
                             ("status.js", "sentenceWords(row.sentence,(row.facts||{}).sentence_time)")):
            source = (TEMPLATES / page).read_text(encoding="utf-8")
            self.assertEqual(1, source.count(wanted), (page, wanted))
        self.assertIn("sentenceTime:sentenceTime", SHELL)

    def test_the_request_card_detail_reads_in_the_zone_with_no_utc_and_keeps_the_sentence_without_the_field(self) -> None:
        detail = "New work is paused since 2026-10-12 14:18 UTC (12 min ago), so nothing new starts. This task starts by itself when new work is resumed."
        body = f"""const view={{state_detail:{json.dumps(detail)},state_detail_time:{FIELD}}},bare={{state_detail:{json.dumps(detail)}}};
          const draw=sentenceWordsOf(dash,{{ForgeShell:door}});out.v=draw(view.state_detail,view.state_detail_time);out.bare=draw(bare.state_detail,bare.state_detail_time);"""
        tokyo, new_york = run2("Asia/Tokyo", body), run2("America/New_York", body)
        self.assertEqual("New work is paused since 2026-10-12 23:18 (12 min ago), so nothing new starts. This task starts by itself when new work is resumed.", tokyo["v"])
        self.assertEqual("New work is paused since 2026-10-12 10:18 (12 min ago), so nothing new starts. This task starts by itself when new work is resumed.", new_york["v"])
        for seen in (tokyo["v"], new_york["v"]):
            self.assertNotIn("UTC", seen)
        self.assertEqual(detail, tokyo["bare"])
        source = (TEMPLATES / "dashboard.js").read_text(encoding="utf-8")
        self.assertEqual(1, source.count("markedWords('p','quiet',sentenceWords(view.state_detail,view.state_detail_time))"))      # (R24-CANNOT-START-SHORT: commands drawn as code)
        self.assertNotIn("state_detail", (TEMPLATES / "review.js").read_text(encoding="utf-8"))

    def test_the_helper_does_not_use_a_pattern_to_replace(self) -> None:
        found = re.search(r"function sentenceTime\(words,field\)\{.*?\n\}\n", SHELL, re.S)
        self.assertIsNotNone(found)
        for banned in (".replace(", "RegExp", "new Function", "eval("):
            self.assertNotIn(banned, found.group(0))


if __name__ == "__main__":
    unittest.main()
