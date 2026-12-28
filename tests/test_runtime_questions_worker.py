"""Real workstation worker, mTLS listener, sandbox supervisor and live reply."""
import json
import unittest
from forgecommand.controller import Controller
from forgecommand.runtime_questions import RuntimeQuestions
from tests.worker_e2e import E2EWorld, setUpModule  # noqa: F401
from tests.test_worker_remote_step import NEEDS

@unittest.skipUnless(NEEDS, 'OpenSSL, git and bubblewrap are needed')
class WorkerQuestionTests(E2EWorld):
    def test_worker_question_reply_resumes_same_process_session_attempt_and_dispatch(self):
        self.make_ready_machine()
        task_id=self.plan_step('worker-question', 'QUESTION then create the file')
        questions=RuntimeQuestions(self.controller.db)
        self.pump(lambda: bool(questions.pending([task_id])),message='the workstation question to reach the controller')
        question=questions.pending([task_id])[0]
        job=dict(self.job(task_id))
        local_run=dict(self.runner.ledger.query('SELECT * FROM runtime_runs WHERE runner_id=?',(job['runner_id'],))[0])
        self.assertEqual('RUNNING',local_run['state'])
        # A reconstructed controller sees and replies to the durable question.
        restarted=Controller(self.controller.settings)
        RuntimeQuestions(restarted.db).reply(question['question_id'],'Blue',actor='operator',task_id=task_id)
        self.pump(lambda: bool(self.controller.db.query("SELECT 1 FROM result_transfers WHERE state='VERIFIED'")),message='the replied workstation attempt to finish')
        after=dict(self.runner.ledger.query('SELECT * FROM runtime_runs WHERE runner_id=?',(job['runner_id'],))[0])
        for key in ('runner_id','task_id','attempt_id','dispatch_id','session_id','pid','process_start_ticks'):
            self.assertEqual(local_run[key],after[key],key)
        self.assertEqual('EXITED',after['state'])
        self.assertEqual(1,len(self.controller.db.query('SELECT * FROM attempts WHERE task_id=?',(task_id,))))
        self.assertEqual('DELIVERED',self.runner.ledger.query('SELECT state FROM runtime_questions')[0][0])
        self.assertFalse(self.controller.db.query("SELECT * FROM worker_job_commands WHERE command IN ('interrupt','recover')"))

    def test_cancel_while_waiting_stops_same_session_and_rejects_late_reply(self):
        from forgecommand.errors import ConductorError
        self.make_ready_machine()
        task_id=self.plan_step('worker-question-cancel', 'QUESTION before creating a file')
        questions=RuntimeQuestions(self.controller.db)
        self.pump(lambda: bool(questions.pending([task_id])),message='the workstation question')
        question=questions.pending([task_id])[0]
        self.controller.cancel_task(task_id)
        self.pump(lambda: self.task_state(task_id)=='CANCELED',message='the waiting workstation session to stop')
        with self.assertRaises(ConductorError):
            questions.reply(question['question_id'],'Blue',actor='operator',task_id=task_id)
        self.assertEqual(1,len(self.controller.db.query('SELECT * FROM attempts WHERE task_id=?',(task_id,))))
        self.assertEqual([],questions.pending([task_id]))
