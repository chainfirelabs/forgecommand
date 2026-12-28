"""Same-session replies, immutable identity, timeout, and worker-ledger upgrade."""
import json
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path

from forgecommand.errors import ConductorError
from forgecommand.runtime.acp import ACPCallbackDispatcher, ACPSessionMediator, ACPCallbackRejected, RuntimeRunStore
from forgecommand.runtime_questions import RuntimeQuestions, QUESTION_PATH, REPLY_PATH
from forgecommand.worker.ledger import LEDGER_VERSION, QUESTION_SCHEMA, WorkerLedger, _SCHEMA, _statements


class RuntimeQuestionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir='/tmp')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'src').mkdir()
        self.db = WorkerLedger(self.root / 'ledger.sqlite3')
        self.db.migrate()
        self.store = RuntimeRunStore(self.db)
        self.store.prepare(runner_id='runner', task_id='task', attempt_id='attempt', dispatch_id='dispatch', configuration_digest='c'*64, token_digest='t'*64)
        self.store.transition('runner', 'PREPARED', 'STARTING')
        self.store.transition('runner', 'STARTING', 'READY', session_id='session')
        self.store.transition('runner', 'READY', 'RUNNING')
        self.questions = RuntimeQuestions(self.db)
        self.packet = {'task_id':'task','attempt_id':'attempt','dispatch_id':'dispatch','allowed_write_scope':['src/**'], 'read_scope':['src/**'],
                       'required_checks':[], 'policy_version':'p1','result_path':str(self.root/'result.json')}
        self.mediator = ACPSessionMediator(database=self.db, task_packet=self.packet, worktree=self.root, runner_id='runner', session_id='session', worker_identity='worker', model_identity='model')
        self.dispatcher = ACPCallbackDispatcher(mediator=self.mediator, executor=None, runner_id='runner')

    def ask(self, callback='ask', text='Which color?'):
        return self.questions.create(runner_id='runner', task_id='task', attempt_id='attempt', dispatch_id='dispatch', session_id='session', callback_id=callback, question=text)

    def test_acp_write_then_blocking_read_returns_reply_without_new_attempt_or_authority(self):
        result = self.dispatcher.dispatch({'method':'fs/write_text_file','id':'write-question','params':{'sessionId':'session','path':QUESTION_PATH,'content':json.dumps({'question':'Which color?'})}})
        self.assertEqual({}, result)
        q = self.questions.pending(['task'])[0]
        replies=[]
        def read():
            replies.append(self.dispatcher.dispatch({'method':'fs/read_text_file','id':'read-reply','params':{'sessionId':'session','path':REPLY_PATH}}))
        thread = threading.Thread(target=read)
        thread.start()
        time.sleep(.25)
        self.assertTrue(thread.is_alive())
        # New store instance models a restarted dashboard/controller process.
        RuntimeQuestions(WorkerLedger(self.db.path)).reply(q['question_id'], 'Blue', actor='operator', task_id='task')
        thread.join(3)
        self.assertFalse(thread.is_alive())
        self.assertEqual('Blue', json.loads(replies[0]['content'])['answer'])
        run = self.db.query('SELECT * FROM runtime_runs')[0]
        self.assertEqual(('runner','attempt','dispatch','session','RUNNING'), tuple(run[k] for k in ('runner_id','attempt_id','dispatch_id','session_id','state')))
        self.assertFalse((self.root/'.forgecommand-question.json').exists())
        self.assertEqual([], self.db.query('SELECT * FROM operation_approvals'))
        self.assertEqual('DELIVERED', self.db.query('SELECT state FROM runtime_questions')[0][0])
        audit = str([dict(row) for row in self.db.query('SELECT * FROM audit_events')])
        self.assertNotIn('Blue', audit)
        self.assertNotIn('Which color?', audit)
        again=json.loads(self.mediator.read_text(path=REPLY_PATH, callback_id='read-again'))
        self.assertEqual('Blue',again['answer'])
        self.assertEqual(1,len(self.db.query("SELECT 1 FROM audit_events WHERE event_type='AGENT_QUESTION_DELIVERED'")))

    def test_identity_replays_duplicates_and_wrong_task_are_refused(self):
        q=self.ask()
        self.assertEqual(q['question_id'], self.ask()['question_id'])
        with self.assertRaises(ConductorError): self.ask(text='Changed question')
        with self.assertRaises(ConductorError): self.ask(callback='another')
        with self.assertRaises(ConductorError): self.questions.reply(q['question_id'],'blue',actor='operator',task_id='other')
        with self.assertRaises(ConductorError): self.questions.wait(runner_id='runner',session_id='different',heartbeat=lambda:None)
        self.questions.reply(q['question_id'],'blue',actor='operator')
        self.questions.reply(q['question_id'],'blue',actor='operator')
        with self.assertRaises(ConductorError): self.questions.reply(q['question_id'],'red',actor='operator')
        self.assertNotIn('answer',self.questions.pending(['task'])[0])

    def test_pending_snapshot_reuses_an_intent_transaction(self):
        question = self.ask()
        with self.db.transaction() as connection:
            snapshot = self.questions.pending_snapshot(connection, ['task'])
        self.assertEqual(question['question_id'], snapshot[0]['question_id'])
        self.assertEqual('PENDING', snapshot[0]['state'])

    def test_timeout_and_cancel_never_restart_the_attempt(self):
        self.ask()
        answer=json.loads(self.questions.wait(runner_id='runner',session_id='session',heartbeat=lambda:None,timeout_seconds=0))
        self.assertEqual('expired',answer['status'])
        q=self.ask(callback='next')
        self.store.transition('runner','RUNNING','CANCEL_REQUESTED')
        with self.assertRaises(ConductorError): self.questions.reply(q['question_id'],'continue',actor='operator')
        self.assertEqual([],self.questions.pending(['task']))
        self.assertEqual(1,len(self.db.query('SELECT * FROM runtime_runs')))

    def test_untrusted_and_oversized_question_payloads_are_refused(self):
        for text in ('[]','{"question":""}','{"question":"x","authority":"allow"}',json.dumps({'question':'x'*4001})):
            with self.subTest(text=text[:40]), self.assertRaises(ACPCallbackRejected):
                self.mediator.write_text(path=QUESTION_PATH,content=text,callback_id='bad')
        self.assertEqual([],self.db.query('SELECT * FROM runtime_questions'))
        with self.assertRaises(ACPCallbackRejected): self.mediator.write_text(path=REPLY_PATH,content='x',callback_id='bad')
        with self.assertRaises(ACPCallbackRejected): self.mediator.read_text(path=QUESTION_PATH,callback_id='bad')

    def test_agent_cannot_continue_normal_tools_while_waiting_and_cancellation_ends_wait(self):
        self.ask()
        with self.assertRaises(ACPCallbackRejected):
            self.dispatcher.dispatch({'method':'fs/write_text_file','id':'normal-write','params':{'sessionId':'session','path':'/workspace/src/other.txt','content':'unauthorized while waiting'}})
        self.assertFalse((self.root/'src'/'other.txt').exists())
        errors=[]
        def wait():
            try: self.questions.wait(runner_id='runner',session_id='session',heartbeat=lambda:None)
            except ConductorError as exc: errors.append(str(exc))
        thread=threading.Thread(target=wait)
        thread.start()
        time.sleep(.2)
        self.store.transition('runner','RUNNING','CANCEL_REQUESTED')
        thread.join(2)
        self.assertFalse(thread.is_alive())
        self.assertEqual(1,len(errors))

    def test_concurrent_answers_have_one_immutable_winner(self):
        q=self.ask()
        barrier=threading.Barrier(3)
        outcomes=[]
        def answer(text):
            barrier.wait()
            try: self.questions.reply(q['question_id'],text,actor='operator');outcomes.append('saved')
            except ConductorError: outcomes.append('refused')
        workers=[threading.Thread(target=answer,args=(text,)) for text in ('Blue','Red')]
        for worker in workers: worker.start()
        barrier.wait()
        for worker in workers: worker.join(2)
        self.assertCountEqual(['saved','refused'],outcomes)
        self.assertEqual(1,len(self.db.query("SELECT 1 FROM audit_events WHERE event_type='AGENT_QUESTION_ANSWERED'")))

    def claim(self, question, state):
        return {"question_id": question["question_id"], "session_id": question["session_id"], "callback_id": question["callback_id"], "question": question["question"], "state": state}

    @staticmethod
    def span(row):
        from datetime import datetime
        return int((datetime.fromisoformat(row['expires_at']) - datetime.fromisoformat(row['created_at'])).total_seconds())

    def test_the_agents_own_question_keeps_the_full_deadline(self):
        self.assertEqual(900, self.span(self.ask()))

    def test_the_controller_deadline_for_a_workers_question_is_one_heartbeat_before_the_workers_own(self):
        """FC-29 B-3: the controller learns of a worker's question up to one heartbeat late, so its deadline is that much earlier and a late answer is refused, not saved and lost."""
        import hashlib
        from forgecommand.worker_protocol import HEARTBEAT_SECONDS
        callback = json.dumps('claimed', ensure_ascii=True)
        claim = {'question_id': 'question-' + hashlib.sha256(json.dumps(['runner', 'session', callback], separators=(',', ':')).encode()).hexdigest()[:40],
                 'session_id': 'session', 'callback_id': callback, 'question': 'Which color?', 'state': 'PENDING'}
        self.questions.relay({'runner_id': 'runner', 'task_id': 'task', 'attempt_id': 'attempt', 'dispatch_id': 'dispatch'}, claim)
        self.assertEqual(900 - HEARTBEAT_SECONDS, self.span(dict(self.db.query('SELECT * FROM runtime_questions')[0])))

    def test_a_worker_reported_expiry_stays_an_expiry_and_only_a_delivery_has_a_delivery_time(self):
        job = {'runner_id': 'runner', 'task_id': 'task', 'attempt_id': 'attempt', 'dispatch_id': 'dispatch', 'machine_id': 'build-bot'}
        expired = self.ask(callback='e')
        self.questions.relay(job, self.claim(expired, 'EXPIRED'))
        delivered = self.ask(callback='d')
        self.questions.reply(delivered['question_id'], 'Blue', actor='operator')
        self.questions.relay(job, self.claim(delivered, 'DELIVERED'))
        late = self.ask(callback='l')
        self.questions.reply(late['question_id'], 'Red', actor='operator')                    # saved while the worker had already stopped waiting
        self.questions.relay(job, self.claim(late, 'EXPIRED'))
        abandoned = self.ask(callback='a')
        self.questions.relay(job, self.claim(abandoned, 'ABANDONED'))
        rows = {row['question_id']: tuple(row[k] for k in ('state', 'answer')) + (row['delivered_at'] is not None,) for row in self.db.query('SELECT * FROM runtime_questions')}
        self.assertEqual(('EXPIRED', None, False), rows[expired['question_id']])
        self.assertEqual(('DELIVERED', 'Blue', True), rows[delivered['question_id']])
        self.assertEqual(('EXPIRED', 'Red', False), rows[late['question_id']])                # an expiry, with no delivery time
        self.assertEqual(('ABANDONED', None, False), rows[abandoned['question_id']])
        relayed = {row['actor'] for row in self.db.query("SELECT actor FROM audit_events WHERE event_type IN ('AGENT_QUESTION_DELIVERED','AGENT_QUESTION_EXPIRED','AGENT_QUESTION_ABANDONED')")}
        self.assertEqual({'machine:build-bot'}, relayed)                                    # what the worker reported is recorded as its machine
        self.assertEqual([late['question_id']], [item['question_id'] for item in self.questions.undelivered(['task'])])      # the person is told only about the answer that never arrived

    def test_polling_reads_without_a_write_lock_until_a_question_has_to_change(self):
        """FC-29 B-4: waiting for a reply, listing pending questions and exporting one open no write transaction while nothing changes."""
        class Spy:
            def __init__(self, db):
                self.db, self.modes = db, []

            def transaction(self, *, immediate=True):
                self.modes.append(immediate)
                return self.db.transaction(immediate=immediate)

            def __getattr__(self, name):
                return getattr(self.db, name)
        q = self.ask()
        spy = Spy(self.db)
        store = RuntimeQuestions(spy)
        self.assertEqual([q['question_id']], [item['question_id'] for item in store.pending(['task'])])
        self.assertEqual(q['question_id'], store.export('runner')['question_id'])
        waiting = threading.Thread(target=lambda: store.wait(runner_id='runner', session_id='session', heartbeat=lambda: None, timeout_seconds=1.2))
        waiting.start()
        waiting.join(5)
        self.assertFalse(waiting.is_alive())
        self.assertEqual([False] * (len(spy.modes) - 1), spy.modes[:-1], spy.modes)       # every look before the deadline was a plain read ...
        self.assertTrue(spy.modes[-1])                                                     # ... and only the change to EXPIRED took the write lock
        self.assertEqual('EXPIRED', self.db.query('SELECT state FROM runtime_questions')[0][0])

    def test_the_seventeenth_question_of_one_run_is_refused(self):
        from forgecommand.runtime_questions import MAX_QUESTIONS_PER_RUN
        self.assertEqual(16, MAX_QUESTIONS_PER_RUN)
        for index in range(MAX_QUESTIONS_PER_RUN):
            q = self.ask(callback=f'cb-{index}', text=f'Question {index}?')
            self.questions.reply(q['question_id'], 'Blue', actor='operator')
            self.questions.wait(runner_id='runner', session_id='session', heartbeat=lambda: None, timeout_seconds=2)          # delivered, so the next may be asked
        with self.assertRaisesRegex(ConductorError, 'question limit'):
            self.ask(callback='cb-17', text='One more?')
        self.assertEqual(16, self.db.query('SELECT COUNT(*) FROM runtime_questions')[0][0])

    def test_the_seventeenth_question_a_worker_relays_is_refused(self):
        """F7: the same limit holds on the controller's side, where a worker's claims arrive."""
        import hashlib
        job = {'runner_id': 'runner', 'task_id': 'task', 'attempt_id': 'attempt', 'dispatch_id': 'dispatch', 'machine_id': 'build-bot'}

        def claim(index, state):
            callback = json.dumps(f'cb-{index}', ensure_ascii=True)
            return {'question_id': 'question-' + hashlib.sha256(json.dumps(['runner', 'session', callback], separators=(',', ':')).encode()).hexdigest()[:40],
                    'session_id': 'session', 'callback_id': callback, 'question': f'Question {index}?', 'state': state}
        for index in range(16):
            first = claim(index, 'PENDING')
            self.questions.relay(job, first)
            self.questions.reply(first['question_id'], 'Blue', actor='operator')
            self.questions.relay(job, claim(index, 'DELIVERED'))
        with self.assertRaisesRegex(ConductorError, 'question limit'):
            self.questions.relay(job, claim(16, 'PENDING'))
        self.assertEqual(16, self.db.query('SELECT COUNT(*) FROM runtime_questions')[0][0])

    def test_wait_stops_immediately_when_agent_dies_or_runtime_limit_expires(self):
        self.ask()
        with self.assertRaisesRegex(ConductorError,'runtime limit'):
            self.questions.wait(runner_id='runner',session_id='session',heartbeat=lambda:None,alive=lambda:False)
        self.assertEqual([],self.db.query("SELECT * FROM audit_events WHERE event_type='AGENT_QUESTION_DELIVERED'"))

    def _old_ledger(self, name, version):
        path=self.root/name
        conn=sqlite3.connect(path)
        # Production shape of an older ledger: the jobs table without the version-3 opt-in column.
        schema=_SCHEMA.replace('{runtime}','omp-acp').replace('{version_column}','omp_version').replace(',\n  process_group_optin_revision INTEGER','')
        self.assertNotIn('process_group_optin_revision',schema)
        for statement in _statements(schema): conn.execute(statement)
        if version>=2:
            for statement in _statements(QUESTION_SCHEMA): conn.execute(statement)
        conn.execute(f'PRAGMA user_version={version}'); conn.commit(); conn.close()
        return path

    def test_worker_ledger_v2_upgrades_to_the_optin_column(self):
        path=self._old_ledger('v2.sqlite3',2)
        old=WorkerLedger(path); old.migrate()
        self.assertEqual(LEDGER_VERSION,old.query('PRAGMA user_version')[0][0])
        self.assertIn('process_group_optin_revision',[r[1] for r in old.query('PRAGMA table_info(jobs)')])

    def test_worker_ledger_v1_upgrades_transactionally(self):
        path=self._old_ledger('old.sqlite3',1)
        old=WorkerLedger(path); old.migrate()
        self.assertEqual(LEDGER_VERSION,old.query('PRAGMA user_version')[0][0])
        self.assertIn('process_group_optin_revision',[r[1] for r in old.query('PRAGMA table_info(jobs)')])
        self.assertEqual([],old.query('SELECT * FROM runtime_questions'))
        self.assertEqual([], old.query('PRAGMA foreign_key_list(runtime_questions)'))
        # The worker has no controller tasks/attempts tables. Its own identity
        # checks bind requests, while SQL still enforces one pending question.
        with sqlite3.connect(path) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            self.assertEqual(1, connection.execute("PRAGMA foreign_keys").fetchone()[0])
            connection.execute("INSERT INTO runtime_questions(question_id,runner_id,task_id,attempt_id,dispatch_id,session_id,callback_id,question,state,created_at,expires_at) VALUES('q','r','t','a','d','s','cb','Which color?','PENDING','now','later')")
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("INSERT INTO runtime_questions(question_id,runner_id,task_id,attempt_id,dispatch_id,session_id,callback_id,question,state,created_at,expires_at) VALUES('q2','r','t','a','d','s','cb2','Another?','PENDING','now','later')")
