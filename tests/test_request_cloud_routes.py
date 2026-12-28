"""Request-only permission reaches real planning and immutable task provenance."""
import unittest
from unittest.mock import patch

from forgecommand.cloud_access import CloudAccess
from forgecommand.errors import ConductorError
from forgecommand.run import RunResult
from tests import fast_fixtures, test_run as run_world, test_approval_advice as advice_world
from tests.review_world import ReviewWorld
from tests.job_world import LegacyReviewRouter, entry
from forgecommand.structured_agents import StructuredReview
from tests.test_cloud_enforcement import CloudStates

RID = 'rq-0123456789abcdef'
REPO = 'example/forgecommand'


def setUpModule():
    fast_fixtures.use_scratch_databases()


class ScopedRunTests(unittest.TestCase):
    setUp = run_world.RunServiceTests.setUp
    tearDown = run_world.RunServiceTests.tearDown
    plan_for = run_world.RunServiceTests.plan_for
    service = run_world.RunServiceTests.service

    def choice(self, allow=True):
        CloudAccess(self.controller.db).set_request_choice(RID, REPO, allow=allow, actor='local:uid:1000', is_local=True, human=True)

    def prepare(self, *, request_id=RID):
        runner, cloud, local = self.service(self.plan_for)
        local.complete.side_effect = self.plan_for
        outcome = runner.prepare('change one file', cwd=self.repo, risk='HIGH', request_id=request_id)
        self.assertIsNotNone(outcome.prepared, outcome)
        return runner, outcome.prepared, cloud, local

    def test_no_consent_and_local_choice_override_repository_grant_in_real_planning(self):
        for chosen in (None, False):
            with self.subTest(chosen=chosen):
                if chosen is False:
                    self.choice(False)
                _runner, _prepared, cloud, local = self.prepare()
                cloud.complete.assert_not_called()
                local.complete.assert_called_once()

    def test_scoped_allow_routes_cloud_without_granting_the_repository(self):
        access = CloudAccess(self.controller.db)
        access.revoke([REPO], actor='admin')
        self.choice()
        _runner, _prepared, cloud, local = self.prepare()
        cloud.complete.assert_called_once()
        local.complete.assert_not_called()
        self.assertEqual(set(), access.granted_ids())

    def test_work_plan_provenance_and_link_are_durable_before_resume(self):
        self.choice()
        runner, prepared, _cloud, _local = self.prepare()
        seen = []
        def resume(plan_id, *, risk):
            row = self.controller.db.query('SELECT origin,request_id FROM plan_cloud_origins WHERE objective_plan_id=?', (plan_id,))[0]
            task = self.controller.db.query('SELECT task_id FROM plan_nodes WHERE plan_id=?', (plan_id,))[0][0]
            seen.append((row['origin'], row['request_id'], CloudAccess(self.controller.db).decision(REPO, task_id=task).allowed))
            return RunResult('PLANNED', {'plan_id': plan_id})
        with patch.object(runner, '_resume_plan', side_effect=resume):
            runner.commit(prepared, request_id=RID, actor='example-operator')
        self.assertEqual([('WORK', RID, True)], seen)

    def test_standalone_keeps_repository_permission_and_historical_unclassified_fails_closed(self):
        runner, prepared, _cloud, _local = self.prepare(request_id=None)
        outcome = runner.commit(prepared, actor='example-operator')
        plan_id = outcome.body['plan_id']
        task_id = self.controller.db.query('SELECT task_id FROM plan_nodes WHERE plan_id=?', (plan_id,))[0][0]
        access = CloudAccess(self.controller.db)
        self.assertTrue(access.decision(REPO, task_id=task_id).allowed)
        self.assertFalse(access.decision('another/repository', task_id=task_id).allowed)
        with self.controller.db.transaction() as connection:
            trigger = connection.execute("SELECT sql FROM sqlite_master WHERE name='plan_cloud_origins_no_delete'").fetchone()[0]
            connection.execute('DROP TRIGGER plan_cloud_origins_no_delete')
            connection.execute('DELETE FROM plan_cloud_origins WHERE objective_plan_id=?', (plan_id,))
            connection.execute(trigger)
        self.assertFalse(access.decision(REPO, task_id=task_id).allowed)

    def test_missing_or_mismatched_work_link_cannot_fall_back_to_repository_permission(self):
        self.choice()
        runner, prepared, _cloud, _local = self.prepare()
        outcome = runner.commit(prepared, request_id=RID, actor='example-operator')
        plan_id = outcome.body['plan_id']
        task_id = self.controller.db.query('SELECT task_id FROM plan_nodes WHERE plan_id=?', (plan_id,))[0][0]
        access = CloudAccess(self.controller.db)
        with self.controller.db.transaction() as connection:
            trigger = connection.execute("SELECT sql FROM sqlite_master WHERE name='request_plan_links_immutable_delete'").fetchone()[0]
            connection.execute('DROP TRIGGER request_plan_links_immutable_delete')
            connection.execute('DELETE FROM request_plan_links WHERE objective_plan_id=?', (plan_id,))
            connection.execute(trigger)
        self.assertFalse(access.decision(REPO, task_id=task_id).allowed)
        with self.controller.db.transaction() as connection:
            connection.execute("INSERT INTO request_plan_links VALUES(?, 'rq-fedcba9876543210', 'now')", (plan_id,))
        self.assertFalse(access.decision(REPO, task_id=task_id).allowed)


class ScopedReviewTests(ReviewWorld):
    def test_review_rechecks_scoped_permission_and_honors_local_despite_repository_grant(self):
        access = CloudAccess(self.db)
        CloudStates.put(self.db, 'granted')
        for index, allow in enumerate((False, True)):
            request_id = 'rq-' + str(index + 1) * 16
            access.set_request_choice(request_id, REPO, allow=allow, actor='local:uid:1000', is_local=True, human=True)
            router = LegacyReviewRouter()
            router.legacy.return_value = (StructuredReview('PASS', 'bounded review', (), ()), 'CODEX' if allow else 'LOCAL_ONLY', 'other-model')
            self.controller.review_router = router
            receipt = self.candidate_attempt('scoped-review-' + str(index), request_id=request_id)
            outcome = self.controller.run_automated_review(receipt['attempt_id'])
            self.assertEqual('PASS', outcome['outcome'], outcome)
            self.assertEqual(not allow, router.legacy.call_args.kwargs['local_only'])


class ScopedAdviceTests(advice_world.AdviceWorld):
    def test_approval_advice_uses_request_permission_and_never_a_global_grant_as_substitute(self):
        access = CloudAccess(self.db)
        for index, allow in enumerate((False, True)):
            request_id = 'rq-' + str(index + 3) * 16
            access.set_request_choice(request_id, REPO, allow=allow, actor='local:uid:1000', is_local=True, human=True)
            receipt = self.waiting('scoped-advice-' + str(index), request_id=request_id)
            cloud, local = self.adapter(advice_world.advice()), self.adapter(advice_world.advice())
            self.entries = [entry(0, cloud, cloud=True, identity='cloud-advisor'), entry(1, local, identity='local-advisor')]
            self.service.advise(receipt['task_id'])
            self.assertEqual(1 if allow else 0, cloud.advise.call_count)
            self.assertEqual(0 if allow else 1, local.advise.call_count)
