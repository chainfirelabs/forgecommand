"""Request choices never borrow repository grants and stay effective only within their verified request."""
from __future__ import annotations

import sqlite3
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand.accounts import Accounts
from forgecommand.cloud_access import CloudAccess, CloudAccessError
from forgecommand.settings_store import CONNECTIONS, LOCK
from forgecommand.request_flow import RequestFlow
from tests.test_cloud_access import World

RID = 'rq-0123456789abcdef'
OTHER = 'rq-fedcba9876543210'
REPO = 'acme/app'


class RequestCloudConsentTests(World):
    def setUp(self):
        super().setUp()
        self.set({CONNECTIONS: 'on'})

    def choose(self, *, allow=True, request_id=RID, repository=REPO, **kwargs):
        return self.access.set_request_choice(request_id, repository, allow=allow, actor='local:uid:1000', is_local=True, human=True, **kwargs)

    def test_consent_applies_only_to_its_request_and_never_creates_a_repository_grant(self):
        self.choose()
        self.assertTrue(self.access.decision(REPO, request_id=RID).allowed)
        self.assertFalse(self.access.decision(REPO, request_id=OTHER).allowed)
        self.assertFalse(self.access.decision(REPO).allowed)
        self.assertFalse(self.access.decision('acme/site', request_id=RID).allowed)
        self.assertEqual(set(), self.access.granted_ids())
        self.assertEqual(1, len(self.audit('REQUEST_CLOUD_CHOICE')))

    def test_local_and_missing_choice_override_even_a_legacy_repository_grant(self):
        self.access.grant([REPO], actor='admin')
        self.choose(allow=False)
        self.assertTrue(self.access.decision(REPO).allowed)
        self.assertEqual('REQUEST_LOCAL', self.access.decision(REPO, request_id=RID).code)
        self.assertEqual('REQUEST_NOT_CHOSEN', self.access.decision(REPO, request_id=OTHER).code)
        self.assertEqual('REQUEST_UNPROVEN', self.access.decision(REPO, task_id='missing-task').code)

    def test_every_use_reads_lock_and_settings_again_and_reloads_after_restart(self):
        self.choose()
        restarted = CloudAccess(self.db)
        self.assertTrue(restarted.decision(REPO, request_id=RID).allowed)
        self.set({LOCK: True})
        self.assertEqual('LOCKED', restarted.decision(REPO, request_id=RID).code)
        self.set({LOCK: False, CONNECTIONS: 'off'})
        self.assertEqual('OFF', restarted.decision(REPO, request_id=RID).code)

    def test_revocation_without_global_grant_stops_request_and_retries_cannot_renew_it(self):
        first = self.choose()
        self.access.revoke([REPO], actor='admin')
        self.assertEqual('REQUEST_REVOKED', self.access.decision(REPO, request_id=RID).code)
        repeated = self.choose()
        self.assertEqual(first['event_id'], repeated['event_id'])
        self.assertFalse(self.access.decision(REPO, request_id=RID).allowed)
        self.choose(renew=True)
        self.assertTrue(self.access.decision(REPO, request_id=RID).allowed)
        self.access.revoke_request(RID, actor='local:uid:1000', is_local=True, human=True)
        self.assertFalse(self.access.decision(REPO, request_id=RID).allowed)
        self.choose()
        self.assertFalse(self.access.decision(REPO, request_id=RID).allowed)

    def test_receipts_are_immutable_and_missing_or_mismatched_provenance_fails_closed(self):
        row = self.choose()
        with self.assertRaises(sqlite3.IntegrityError), self.db.transaction() as connection:
            connection.execute('UPDATE request_cloud_events SET choice=\'LOCAL\' WHERE event_id=?', (row['event_id'],))
        with self.assertRaises(sqlite3.IntegrityError), self.db.transaction() as connection:
            connection.execute('DELETE FROM request_cloud_events')
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO request_cloud_events(request_id,repository_id,choice,actor,is_local,is_human,prospective,repository_event,occurred_at) VALUES(?,?,'ALLOW','local:uid:1000',1,1,0,0,'now')", (OTHER, REPO))
        self.assertEqual('REQUEST_INVALID', self.access.decision(REPO, request_id=OTHER).code)
        self.assertFalse(self.access.decision(REPO, task_id='missing-task', request_id=OTHER).allowed)

    def test_fresh_repository_authority_is_required_for_each_call(self):
        accounts = Accounts(self.db)
        accounts.create('Alex', 'operator', actor='test')
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO operator_principals(principal_id,principal_kind,created_at,created_by) VALUES('alex-phone','human','now','test')")
        accounts.attach('alex-phone', 'Alex', actor='test')
        accounts.grant(REPO, 'Alex', 'edit', actor='test')
        with self.assertRaises(CloudAccessError):
            self.access.set_request_choice(RID, REPO, allow=True, actor='alex-phone', is_local=False, human=True)
        accounts.grant(REPO, 'Alex', 'approve', actor='test')
        self.access.set_request_choice(RID, REPO, allow=True, actor='alex-phone', is_local=False, human=True)
        self.assertTrue(self.access.decision(REPO, request_id=RID).allowed)
        accounts.revoke(REPO, 'Alex', actor='test')
        self.assertEqual('REQUEST_AUTHORITY_LOST', self.access.decision(REPO, request_id=RID).code)

    def test_new_project_permission_is_scoped_and_does_not_authorize_other_names(self):
        self.choose(repository='local/new-project', new_project=True)
        self.assertTrue(self.access.decision('local/new-project', request_id=RID).allowed)
        self.assertFalse(self.access.decision('local/other-project', request_id=RID).allowed)
        with self.assertRaises(CloudAccessError):
            self.choose(repository='local/other-project', new_project=True)

    def test_reassigning_a_device_does_not_transfer_the_previous_persons_consent(self):
        accounts = Accounts(self.db)
        accounts.create('Alex', 'admin', actor='test')
        accounts.create('Blair', 'admin', actor='test')
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO operator_principals VALUES('shared-phone','human','now','test')")
        accounts.attach('shared-phone', 'Alex', actor='test')
        self.access.set_request_choice(RID, REPO, allow=True, actor='shared-phone', is_local=False, human=True)
        accounts.detach('shared-phone', actor='test')
        accounts.attach('shared-phone', 'Blair', actor='test')
        self.assertFalse(self.access.decision(REPO, request_id=RID).allowed)
        self.access.set_request_choice(RID, REPO, allow=True, actor='shared-phone', is_local=False, human=True)
        self.assertFalse(self.access.decision(REPO, request_id=RID).allowed)
        self.access.set_request_choice(RID, REPO, allow=True, actor='shared-phone', is_local=False, human=True, renew=True)
        self.assertTrue(self.access.decision(REPO, request_id=RID).allowed)

    def test_request_flow_consumes_explicit_renewal_before_a_later_replan(self):
        flow = object.__new__(RequestFlow)
        flow._controller_provider = lambda: SimpleNamespace(db=self.db)
        flow._save = lambda record: None
        record = {"request_id": RID, "principal_id": "local:uid:1000",
                  "allow_cloud": {"by": "local:uid:1000", "local": True, "human": True, "renew": True}}
        flow._apply_cloud_choice(record, REPO, None, True)
        self.assertNotIn("renew", record["allow_cloud"])
        self.access.revoke_request(RID, actor="local:uid:1000", is_local=True, human=True)
        flow._apply_cloud_choice(record, REPO, None, True)
        self.assertIn("revoked", record["cloud_note"])
        self.assertEqual("REQUEST_REVOKED", self.access.decision(REPO, request_id=RID).code)
