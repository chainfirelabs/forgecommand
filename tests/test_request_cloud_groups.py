"""One Work request's consent covers only its reviewed group snapshot and every included member."""
import json
from types import SimpleNamespace
from unittest.mock import Mock, patch

from forgecommand.accounts import Accounts
from forgecommand.cloud_access import CloudAccess, CloudAccessError
from forgecommand.groups import Groups
from forgecommand.run import RunService
from forgecommand.approval_advice import Advice
from forgecommand.approval_advice_service import ApprovalAdviceService
from forgecommand.structured_agents import ReviewRequest, StructuredAgentUnavailable
from forgecommand.settings_store import CONNECTIONS, LOCK
from tests import fast_fixtures, group_world, job_world
from tests.test_cloud_access import World

RID = 'rq-1111111111111111'
OTHER = 'rq-2222222222222222'
MEMBERS = ['acme/app', 'acme/site']


def setUpModule():
    fast_fixtures.use_scratch_databases()


class GroupConsentTests(World):
    def setUp(self):
        super().setUp()
        self.set({CONNECTIONS: 'on'})
        self.groups = Groups(self.db)
        self.groups.create('services', 'Services', actor='test')
        self.groups.set_members('services', MEMBERS, add=True, actor='test')
        self.snapshot = self.groups.snapshot('services')

    def choose(self, allow=True, request_id=RID, **kwargs):
        return self.access.set_group_choice(request_id, self.snapshot, allow=allow, actor='local:uid:1000', is_local=True, human=True, **kwargs)

    def test_one_audited_choice_covers_all_members_only_for_this_request_without_repository_grants(self):
        row = self.choose()
        stored = json.loads(row['group_json'])
        self.assertEqual(self.snapshot, {key: stored[key] for key in self.snapshot})
        self.assertEqual({name: 0 for name in MEMBERS}, stored['repository_events'])
        self.assertTrue(all(self.access.decision(name, request_id=RID).allowed for name in MEMBERS))
        self.assertFalse(self.access.decision('acme/docs', request_id=RID).allowed)
        self.assertFalse(self.access.decision(MEMBERS[0], request_id=OTHER).allowed)
        self.assertEqual(set(), self.access.granted_ids())
        audit = json.loads(self.audit('REQUEST_CLOUD_CHOICE')[0]['details_json'])
        self.assertEqual(stored, json.loads(audit['group_json']))
        self.assertEqual(1, len(self.audit('REQUEST_CLOUD_CHOICE')))
        self.assertTrue(all(CloudAccess(self.db).decision(name, request_id=RID).allowed for name in MEMBERS))

    def test_local_and_missing_choice_override_group_wide_legacy_grants(self):
        self.access.grant(MEMBERS, actor='admin')
        self.choose(False)
        self.assertTrue(all(self.access.decision(name).allowed for name in MEMBERS))
        self.assertTrue(all(not self.access.decision(name, request_id=RID).allowed for name in MEMBERS))
        self.assertTrue(all(not self.access.decision(name, request_id=OTHER).allowed for name in MEMBERS))

    def test_all_member_authority_is_required_atomically_and_rechecked_for_each_member(self):
        accounts = Accounts(self.db)
        accounts.create('Alex', 'operator', actor='test')
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO operator_principals VALUES('alex-phone','human','now','test')")
        accounts.attach('alex-phone', 'Alex', actor='test')
        accounts.grant(MEMBERS[0], 'Alex', 'approve', actor='test')
        accounts.grant(MEMBERS[1], 'Alex', 'edit', actor='test')
        with self.assertRaises(CloudAccessError):
            self.access.set_group_choice(RID, self.snapshot, allow=True, actor='alex-phone', is_local=False, human=True)
        self.assertEqual([], self.db.query('SELECT * FROM request_cloud_events'))
        self.assertEqual([], self.audit('REQUEST_CLOUD_CHOICE'))
        accounts.grant(MEMBERS[1], 'Alex', 'approve', actor='test')
        self.access.set_group_choice(RID, self.snapshot, allow=True, actor='alex-phone', is_local=False, human=True)
        accounts.revoke(MEMBERS[1], 'Alex', actor='test')
        self.assertTrue(self.access.decision(MEMBERS[0], request_id=RID).allowed)
        self.assertEqual('REQUEST_AUTHORITY_LOST', self.access.decision(MEMBERS[1], request_id=RID).code)
        gate = RunService._group_cloud_gate(SimpleNamespace(cloud=self.access), MEMBERS, request_id=RID)
        self.assertEqual('CLOUD_NOT_ALLOWED', gate(SimpleNamespace(cloud=True))[0])

    def test_non_anchor_repository_revoke_is_effective_without_any_global_grant_and_retry_does_not_renew(self):
        row = self.choose()
        result = self.access.revoke([MEMBERS[1]], actor='admin')
        self.assertEqual([MEMBERS[1]], result['changed'])
        self.assertTrue(self.access.decision(MEMBERS[0], request_id=RID).allowed)
        self.assertEqual('REQUEST_REVOKED', self.access.decision(MEMBERS[1], request_id=RID).code)
        self.assertEqual(row['event_id'], self.choose()['event_id'])
        self.assertFalse(self.access.decision(MEMBERS[1], request_id=RID).allowed)
        self.choose(renew=True)
        self.assertTrue(all(self.access.decision(name, request_id=RID).allowed for name in MEMBERS))

    def test_request_revoke_covers_every_member_and_requires_explicit_renewal(self):
        self.choose()
        self.access.revoke_request(RID, actor='local:uid:1000', is_local=True, human=True)
        self.choose()
        self.assertTrue(all(not self.access.decision(name, request_id=RID).allowed for name in MEMBERS))
        self.choose(renew=True)
        self.assertTrue(all(self.access.decision(name, request_id=RID).allowed for name in MEMBERS))

    def test_changed_membership_or_recreated_group_cannot_expand_or_retarget_the_recorded_permission(self):
        self.choose()
        self.groups.set_members('services', ['acme/docs'], add=True, actor='admin')
        for name in MEMBERS + ['acme/docs']:
            self.assertEqual('REQUEST_GROUP_CHANGED', self.access.decision(name, request_id=RID).code)
        with self.assertRaises(CloudAccessError):
            self.choose(renew=True)
        fresh = self.groups.snapshot('services')
        self.access.set_group_choice(OTHER, fresh, allow=True, actor='local:uid:1000', is_local=True, human=True)
        self.assertTrue(self.access.decision('acme/docs', request_id=OTHER).allowed)
        self.groups.delete('services', actor='admin')
        self.groups.create('services', 'Services recreated', actor='admin')
        self.groups.set_members('services', MEMBERS, add=True, actor='admin')
        self.assertEqual('REQUEST_GROUP_CHANGED', self.access.decision(MEMBERS[0], request_id=RID).code)

    def test_snapshot_validation_rejects_partial_duplicate_unknown_and_wrong_incarnation_without_writes(self):
        invalid = [dict(self.snapshot, members=[MEMBERS[0]]), dict(self.snapshot, members=MEMBERS + [MEMBERS[0]]),
                   dict(self.snapshot, members=['acme/missing']), dict(self.snapshot, created_event=self.snapshot['created_event'] + 1),
                   dict(self.snapshot, members=list(reversed(MEMBERS))), dict(self.snapshot, members=[])]
        for snapshot in invalid:
            with self.subTest(snapshot=snapshot), self.assertRaises(CloudAccessError):
                self.access.set_group_choice(RID, snapshot, allow=True, actor='local:uid:1000', is_local=True, human=True)
        self.assertEqual([], self.db.query('SELECT * FROM request_cloud_events'))

    def test_lock_and_off_are_read_fresh_for_all_members(self):
        self.choose()
        cached = self.access.settings.current()
        self.set({LOCK: True})
        for name in MEMBERS:
            self.assertEqual('LOCKED', self.access.decision(name, request_id=RID, record=cached).code)
        self.set({LOCK: False, CONNECTIONS: 'off'})
        self.assertTrue(all(not self.access.decision(name, request_id=RID).allowed for name in MEMBERS))


class GroupCloudRouteTests(group_world.GroupWorld):
    def prepare_scoped(self, allow=True, text='Rename the shared field in every service'):
        snapshot = self.groups.snapshot(group_world.GROUP)
        access = CloudAccess(self.db)
        access.set_group_choice(RID, snapshot, allow=allow, actor='dana-phone', is_local=False, human=True)
        outcome = self.run_service.prepare_group(text, group_id=snapshot['group_id'], created_event=snapshot['created_event'], members=snapshot['members'],
                                                risk='LOW', check_gate=True, request_id=RID)
        self.assertEqual('PREPARED_GROUP', outcome.status, outcome)
        return outcome, access

    def test_real_group_planning_obeys_one_scoped_choice_and_redacts_the_shared_request(self):
        secret = 'ghp_' + 'A1b2C3d4' * 5
        outcome, access = self.prepare_scoped(text='Rename shared field. The token is ' + secret)
        self.assertEqual(1, self.codex.complete.call_count)
        self.assertEqual(0, self.local_planner.complete.call_count)
        self.assertNotIn(secret, self.group_requests[0].prompt)
        self.assertTrue(all(access.decision(name, request_id=RID).allowed for name in group_world.MEMBERS))
        self.assertFalse(access.decision(group_world.FOURTH, request_id=RID).allowed)

    def test_real_group_local_selection_never_uses_global_group_grants(self):
        self.prepare_scoped(False)
        self.assertEqual(0, self.codex.complete.call_count)
        self.assertEqual(1, self.local_planner.complete.call_count)

    def test_no_task_member_revocation_blocks_shared_material_but_not_authorized_members_evidence(self):
        outcome, access = self.prepare_scoped()
        with patch('forgecommand.controller.endpoint_healthy', return_value=False):
            committed = self.run_service.commit_group(outcome.prepared, request_id=RID, created_by='dana-phone', actor='dana-phone')
        tasks = self.tasks_of(committed['set_id'])
        self.assertEqual(2, len(tasks))
        self.assertNotIn(group_world.THIRD, {task['repository_id'] for task in tasks})
        task = tasks[0]
        self.assertTrue(access.decision(task['repository_id'], task_id=task['task_id']).allowed)
        self.assertTrue(self.controller.request_material_cloud_ok(task['task_id']))
        access.revoke([group_world.THIRD], actor='admin')
        self.assertTrue(access.decision(task['repository_id'], task_id=task['task_id']).allowed)
        self.assertFalse(self.controller.request_material_cloud_ok(task['task_id']))
        gate = self.run_service._group_cloud_gate(sorted(group_world.MEMBERS), request_id=RID)
        self.assertEqual('CLOUD_NOT_ALLOWED', gate(SimpleNamespace(cloud=True))[0])


    def test_cloud_review_serialization_drops_shared_context_after_a_peer_is_revoked(self):
        outcome, access = self.prepare_scoped()
        with patch('forgecommand.controller.endpoint_healthy', return_value=False):
            committed = self.run_service.commit_group(outcome.prepared, request_id=RID, created_by='dana-phone', actor='dana-phone')
        task = self.tasks_of(committed['set_id'])[0]
        row = {'task_id': task['task_id']}
        request = ReviewRequest('plan', task['task_id'], 'attempt', 'a' * 40, 'b' * 40, 'executor',
                                {'request_context': {'directions': ['shared request material']}})
        with patch.object(self.controller, '_review_evidence', return_value=('executor', {'candidate_diff': {'preview': 'own evidence'}})):
            first = self.controller._redacted_request(row, request)
            self.assertIn('request_context', first.evidence)
            access.revoke([group_world.THIRD], actor='admin')
            second = self.controller._redacted_request(row, request)
            self.assertNotIn('request_context', second.evidence)
            self.assertEqual('own evidence', second.evidence['candidate_diff']['preview'])

    def test_adviser_fallback_rebuilds_shared_context_after_an_unavailable_entry_revokes_a_peer(self):
        outcome, access = self.prepare_scoped()
        with patch('forgecommand.controller.endpoint_healthy', return_value=False):
            committed = self.run_service.commit_group(outcome.prepared, request_id=RID, created_by='dana-phone', actor='dana-phone')
        task = self.tasks_of(committed['set_id'])[0]
        self.waiting_for_decision(task['task_id'])
        routes = self.controller.job_routes()
        first, second = Mock(), Mock()
        seen = []
        def unavailable(request):
            seen.append(request)
            access.revoke([group_world.THIRD], actor='admin')
            raise StructuredAgentUnavailable('first adviser unavailable')
        first.advise.side_effect = unavailable
        second.advise.return_value = Advice('approve', ('own evidence is sound',), ())
        entries = [job_world.entry(0, first, cloud=True, identity='cloud-adviser-one'), job_world.entry(1, second, cloud=True, identity='cloud-adviser-two')]
        service = ApprovalAdviceService(lambda: self.controller, jobs=routes)
        def evidence(row, *, redact):
            shared = self.controller.request_material_cloud_ok(task['task_id']) if redact else True
            return ({'documents': ['shared document'] if shared else [], 'evidence': 'own evidence'}, 'executor', 'LOW')
        with patch.object(routes, 'entries', return_value=entries), patch.object(service, '_request', side_effect=evidence):
            result = service.advise(task['task_id'])
        self.assertEqual('ADVICE', result['status'])
        self.assertEqual(['shared document'], seen[0]['documents'])
        self.assertEqual([], second.advise.call_args.args[0]['documents'])
        self.assertTrue(access.decision(task['repository_id'], task_id=task['task_id']).allowed)
