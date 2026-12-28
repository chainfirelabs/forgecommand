"""Stage 18b (D-045): the job token of a Kubernetes pod and the job certificate it buys, over the real worker listener with real TLS and OpenSSL.

A token is redeemed at most once; a second redeem, a pod that is not the Job's pod and an expired token are all refused, and the first two fail the step with the plain words "this step's
one-time pod credential was used by someone else".  The job certificate authorizes only its job and dies with the lease; a pod reports that it is cut off and isolated before it is given
any input.  Nothing is a Kubernetes Secret and no token is stored."""
from __future__ import annotations

import hashlib
import json
import shutil
import unittest
from datetime import timedelta

from forgecommand.pod_tokens import PodIdentity, USED_BY_SOMEONE_ELSE
from forgecommand.worker.identity import WorkerIdentity
from tests.pod_world import CLUSTER, IMAGE_DIGEST, IMAGE_ID, PodListenerWorld, cluster_body
from tests.test_kube_config import make_certificate
from tests.worker_world import OPENSSL, good_report

JOB = "mt-pod-1"


class RedeemTests(PodListenerWorld):
    def setUp(self) -> None:
        super().setUp()
        self.add_cluster()

    def client(self, identity: WorkerIdentity):
        return super().client(identity)

    def test_a_token_is_redeemed_once_for_a_certificate_bound_to_that_one_job(self) -> None:
        token = self.offer_pod_job(JOB)
        answer, identity = self.redeem(token)
        self.assertEqual(200, answer.status, answer.body)
        data = answer.json()
        identity.store_certificate(data["certificate_pem"])
        self.assertEqual(JOB, data["grant"]["job_id"])
        self.assertEqual("sandbox", data["required_isolation"])
        self.assertEqual("sandbox", data["grant"]["isolation"])
        self.assertEqual("local-model", data["grant"]["endpoint"])
        self.assertEqual("http://10.0.0.20:8000", data["endpoints"][0]["url"])
        self.assertEqual([["10.0.0.99", 443]], data["tripwire"]["canaries"])
        self.assertEqual(["10.0.0.20"], data["inference_network_policy"]["private_targets"])
        job, row = self.job_row(), self.token_row()
        self.assertEqual("GRANTED", job["state"])
        self.assertEqual(("REDEEMED", self.pod_names[JOB][0], self.pod_names[JOB][1]), (row["state"], row["pod_name"], row["pod_uid"]))
        certificate = self.db.query("SELECT * FROM machine_certificates WHERE job_id=?", (JOB,))
        self.assertEqual(1, len(certificate))
        self.assertEqual((CLUSTER, "CURRENT", "pod-redeem", row["cert_serial"]), (certificate[0]["machine_id"], certificate[0]["state"], certificate[0]["issued_by"], certificate[0]["serial"]))
        beat = self.client(identity).post_json(f"/worker/v1/jobs/{JOB}/heartbeat", {"state": "running"})
        self.assertEqual((200, "active"), (beat.status, beat.json()["lease"]))

    def test_only_the_digest_of_a_token_is_kept_and_no_secret_exists(self) -> None:
        token = self.offer_pod_job(JOB)
        self.redeem(token)
        row = self.token_row()
        self.assertEqual(hashlib.sha256(token.encode()).hexdigest(), row["token_sha256"])
        with self.db.transaction(immediate=False) as connection:
            dump = "\n".join(connection.iterdump())
        self.assertNotIn(token, dump)
        # the one table with "secret" in its name is the sealed store of the job-callback signing secrets (FC-28, schema 70): it is known, exact, and empty here; any other such table still fails
        self.assertEqual({"job_callback_secrets"}, {row["name"] for row in self.db.query("SELECT name FROM sqlite_master WHERE name LIKE '%secret%' AND type='table'")})
        self.assertEqual([], self.db.query("SELECT * FROM job_callback_secrets"))
        self.assertNotIn(token, dump)

    @unittest.skipUnless(OPENSSL, "OpenSSL is needed")
    def test_the_certificate_is_the_controllers_own_for_one_job_whatever_the_request_asks(self) -> None:
        token = self.offer_pod_job(JOB)
        answer, identity = self.redeem(token)
        text = self.certificate_text(answer.json()["certificate_pem"])
        self.assertRegex(text, rf"CN ?= ?{CLUSTER}")  # OpenSSL 3.0 "CN = x", 3.5 "CN=x"
        self.assertIn(f"forgecommand://machine/{CLUSTER}/job/{JOB}", text)
        self.assertIn("TLS Web Client Authentication", text)
        self.assertNotIn("CA:TRUE", text)
        row = self.db.query("SELECT not_after,issued_at FROM machine_certificates WHERE job_id=?", (JOB,))[0]
        limit = (self.now + timedelta(seconds=3600 + 600)).isoformat(timespec="seconds")
        self.assertLessEqual(row["not_after"], limit, "the controller's own limit: the step's longest run plus a little")

    def test_a_second_redeem_is_refused_fails_the_step_and_revokes_the_first_certificate(self) -> None:
        token = self.offer_pod_job(JOB)
        answer, identity = self.redeem(token, identity=self.pod_identity("first"))
        identity.store_certificate(answer.json()["certificate_pem"])
        second, _ = self.redeem(token, identity=self.pod_identity("second"))
        self.assertEqual((409, "token_used"), (second.status, second.error()[0]))
        job, row = self.job_row(), self.token_row()
        self.assertEqual("STOPPED", job["state"])
        self.assertIn(USED_BY_SOMEONE_ELSE, job["stop_proof"])
        self.assertEqual("failed", job["stop_kind"])
        self.assertEqual("VOID", row["state"])
        beat = self.client(identity).post_json(f"/worker/v1/jobs/{JOB}/heartbeat", {"state": "running"})
        self.assertIn(beat.status, (401, 403), "the first pod's certificate stops working")
        self.assertEqual("REVOKED", self.db.query("SELECT state FROM machine_certificates WHERE job_id=?", (JOB,))[0]["state"])
        self.assertTrue(self.db.query("SELECT 1 FROM audit_events WHERE event_type='POD_CREDENTIAL_REFUSED' AND json_extract(details_json,'$.job_id')=?", (JOB,)))

    def test_a_pod_that_is_not_the_jobs_pod_is_refused_and_the_step_fails(self) -> None:
        token = self.offer_pod_job(JOB)
        answer, _ = self.redeem(token, uid="uid-of-some-other-pod")
        self.assertEqual((409, "wrong_pod"), (answer.status, answer.error()[0]))
        self.assertEqual("STOPPED", self.job_row()["state"])
        self.assertIn("one-time pod credential was used by someone else", self.job_row()["stop_proof"])
        self.assertEqual("VOID", self.token_row()["state"])
        self.assertEqual([], self.db.query("SELECT 1 FROM machine_certificates WHERE job_id=?", (JOB,)), "no certificate was ever made")

    def test_a_pod_the_cluster_does_not_show_yet_is_asked_again_and_nothing_is_decided(self) -> None:
        token = self.offer_pod_job(JOB)
        self.observed[JOB] = None
        answer, _ = self.redeem(token)
        self.assertEqual((503, "pod_unverified"), (answer.status, answer.error()[0]))
        self.assertEqual(("OFFERED", "ISSUED"), (self.job_row()["state"], self.token_row()["state"]))
        self.observed[JOB] = PodIdentity(*self.pod_names[JOB], "job-uid", IMAGE_ID)
        self.assertEqual(200, self.redeem(token)[0].status)

    def test_a_pod_that_has_only_been_made_is_given_no_credential_even_to_a_reader_of_its_specification(self) -> None:
        """B-P1: anyone who can read the Job knows the pod's name and uid.  The cluster shows the pod before its container runs (no image named yet); a redeem then is refused and nothing is
        given, nothing decided, and the real pod, which asks again when it runs, is the one that gets the credential."""
        token = self.offer_pod_job(JOB)
        self.observed[JOB] = PodIdentity(*self.pod_names[JOB], "job-uid", None)          # the pod exists (Pending): the right name, the right uid, no container running
        thief = self.pod_identity("thief")
        answer, _ = self.redeem(token, identity=thief)
        self.assertEqual((503, "pod_unverified"), (answer.status, answer.error()[0]))
        self.assertEqual(("OFFERED", "ISSUED"), (self.job_row()["state"], self.token_row()["state"]))
        self.assertEqual([], self.db.query("SELECT 1 FROM machine_certificates WHERE job_id=?", (JOB,)), "no certificate was made")
        self.observed[JOB] = PodIdentity(*self.pod_names[JOB], "job-uid", IMAGE_ID)      # the container runs
        real, _ = self.redeem(token, identity=self.pod_identity("real"))
        self.assertEqual(200, real.status, real.body)
        self.assertEqual("GRANTED", self.job_row()["state"])

    def test_a_pod_the_cluster_says_is_not_the_one_the_controller_made_stops_the_step_with_the_reason(self) -> None:
        token = self.offer_pod_job(JOB)
        self.observed[JOB] = PodIdentity(*self.pod_names[JOB], "job-uid", IMAGE_ID, "127.0.0.1", "the pod has an extra container (an init or injected container) the controller did not ask for")
        answer, _ = self.redeem(token)
        self.assertEqual((409, "wrong_pod"), (answer.status, answer.error()[0]))
        self.assertEqual("STOPPED", self.job_row()["state"])
        self.assertIn("an extra container", self.job_row()["stop_proof"])
        self.assertEqual([], self.db.query("SELECT 1 FROM machine_certificates WHERE job_id=?", (JOB,)))

    def test_a_credential_presented_from_another_address_than_the_pods_is_refused_when_the_cluster_keeps_pod_addresses(self) -> None:
        self.add_cluster("other-cluster", pods_reach_listener_unchanged=True)
        token = self.offer_pod_job("mt-pod-9", cluster="other-cluster")
        self.observed["mt-pod-9"] = PodIdentity(*self.pod_names["mt-pod-9"], "job-uid", IMAGE_ID, "10.1.2.3")           # the cluster says the pod's address is not the address the request came from
        answer, _ = self.redeem(token, "mt-pod-9")
        self.assertEqual((409, "wrong_address"), (answer.status, answer.error()[0]))
        self.assertEqual("STOPPED", self.job_row("mt-pod-9")["state"])
        self.assertIn("not from the address the cluster gave the pod", self.job_row("mt-pod-9")["stop_proof"])

    def test_the_address_is_not_compared_unless_the_clusters_configuration_says_its_network_keeps_it(self) -> None:
        token = self.offer_pod_job(JOB)
        self.observed[JOB] = PodIdentity(*self.pod_names[JOB], "job-uid", IMAGE_ID, "10.1.2.3")         # (a network that translates addresses: this is not a difference)
        self.assertEqual(200, self.redeem(token)[0].status)

    def test_a_race_lost_to_a_withdrawal_says_so_and_does_not_blame_a_stranger(self) -> None:
        """The token and the step were changed at the same moment: if the step had been given up for its own reason, that reason stands (and the credential is void either way)."""
        self.offer_pod_job(JOB)
        with self.db.transaction() as connection:
            connection.execute("UPDATE worker_jobs SET state='WITHDRAWN',stopped_at='t',stop_proof='The step did not start: no node could run the pod',stop_kind='never-accepted' WHERE job_id=?", (JOB,))
        self.tokens._lost_race(JOB)
        row = self.token_row()
        self.assertEqual("VOID", row["state"])
        self.assertIn("given up before the pod redeemed", row["void_reason"])
        self.assertNotIn(USED_BY_SOMEONE_ELSE, self.job_row()["stop_proof"])
        self.assertEqual("WITHDRAWN", self.job_row()["state"])
        # a token that really was used by someone else still fails the step in those words
        token = self.offer_pod_job("mt-pod-2")
        answer, identity = self.redeem(token, "mt-pod-2")
        identity.store_certificate(answer.json()["certificate_pem"])
        self.tokens._lost_race("mt-pod-2")
        self.assertIn(USED_BY_SOMEONE_ELSE, self.job_row("mt-pod-2")["stop_proof"])

    def test_a_pod_whose_name_does_not_match_either_is_refused(self) -> None:
        token = self.offer_pod_job(JOB)
        answer, _ = self.redeem(token, name="fc-job-someone-else")
        self.assertEqual((409, "wrong_pod"), (answer.status, answer.error()[0]))

    def test_an_expired_token_is_refused_and_voided(self) -> None:
        token = self.offer_pod_job(JOB, window=60)
        self.advance(seconds=61)
        answer, _ = self.redeem(token)
        self.assertEqual((410, "token_expired"), (answer.status, answer.error()[0]))
        self.assertEqual("VOID", self.token_row()["state"])
        self.assertEqual("OFFERED", self.job_row()["state"], "the adapter withdraws the offer and removes the Job; the token itself decides nothing else")
        again, _ = self.redeem(token)
        self.assertEqual((410, "token_void"), (again.status, again.error()[0]))

    def test_an_unknown_token_is_refused_in_the_same_words_and_a_flood_of_them_waits(self) -> None:
        for _ in range(60):
            answer, _ = self.redeem("x" * 43)
            self.assertEqual((401, "token_unknown"), (answer.status, answer.error()[0]))
        answer, _ = self.redeem("x" * 43)
        self.assertEqual((429, "too_many_attempts"), (answer.status, answer.error()[0]))
        self.assertIn("Wait", answer.error()[1])

    def try_to_enroll(self):
        identity = self.pod_identity("enroller")
        client = self.ControllerClient("127.0.0.1", self.port, authority_path=identity.authority_path, server_name="127.0.0.1")
        return client.post_json("/worker/v1/enroll", {"code": "x" * 40, "certificate_request": identity.make_request(), "report": good_report()})

    def test_junk_credentials_do_not_lock_a_real_pod_or_an_enrollment_out(self) -> None:
        """S-P1: one address is often a whole cluster (its network translates addresses).  A few junk credentials from it, or failed enrollments, must not stop a real pod from redeeming."""
        for _ in range(12):
            self.assertEqual(401, self.redeem("x" * 43)[0].status)
        token = self.offer_pod_job(JOB)
        self.assertEqual(200, self.redeem(token)[0].status, "twelve junk credentials did not lock the source out")

    def test_enrollment_failures_and_redeem_failures_are_counted_apart(self) -> None:
        statuses = [self.try_to_enroll().status for _ in range(12)]
        self.assertIn(429, statuses, "enrollment is limited, as it always was (its own counter)")
        token = self.offer_pod_job(JOB)
        self.assertEqual(200, self.redeem(token)[0].status, "a source that failed to enroll is not locked out of redeeming")

    def test_a_flood_of_junk_credentials_does_not_lock_enrollment_out(self) -> None:
        for _ in range(60):
            self.redeem("x" * 43)
        self.assertEqual(429, self.redeem("x" * 43)[0].status, "the flood itself is limited")
        self.assertNotEqual(429, self.try_to_enroll().status, "but enrollment, which has its own counter, is not")

    def test_refusals_that_are_the_clusters_slowness_or_the_steps_own_state_never_count_against_a_source(self) -> None:
        token = self.offer_pod_job(JOB)
        self.observed[JOB] = None                              # the cluster does not answer yet
        for _ in range(80):
            self.assertEqual(503, self.redeem(token)[0].status)
        self.observed[JOB] = PodIdentity(*self.pod_names[JOB], "job-uid", IMAGE_ID)
        self.assertEqual(200, self.redeem(token)[0].status, "eighty retryable refusals later the real pod still redeems")
        for _ in range(70):          # (a token that was already used is a 409 and fails the step: the first of them does, the rest find it void; none is a flood of unknown credentials)
            self.assertNotEqual(429, self.redeem(token)[0].status)

    def test_a_token_for_a_cluster_that_is_not_approved_is_refused(self) -> None:
        token = self.offer_pod_job(JOB)
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET state='REVOKED' WHERE machine_id=?", (CLUSTER,))
        answer, _ = self.redeem(token)
        self.assertEqual((403, "cluster_not_approved"), (answer.status, answer.error()[0]))

    def test_without_a_way_to_ask_the_cluster_a_token_cannot_be_redeemed(self) -> None:
        token = self.offer_pod_job(JOB)
        self.service.pod_verifier = None
        answer, _ = self.redeem(token)
        self.assertEqual((503, "pods_unavailable"), (answer.status, answer.error()[0]))
        self.assertEqual("ISSUED", self.token_row()["state"])

    def test_the_wrong_image_at_the_door_stops_the_step(self) -> None:
        token = self.offer_pod_job(JOB)
        self.observed[JOB] = PodIdentity(*self.pod_names[JOB], "job-uid", "registry.example.test/forgecommand-worker@sha256:" + "c" * 64)
        answer, _ = self.redeem(token)
        self.assertEqual((409, "image_mismatch"), (answer.status, answer.error()[0]))
        self.assertIn("not the configured sha256:" + IMAGE_DIGEST, self.job_row()["stop_proof"])


class RedeemTrustAndConfigTests(PodListenerWorld):
    """The redeem reply carries the pinned certificates the pod must trust, and a stored configuration that no longer reads gives a plain refusal before anything is issued."""

    def test_a_tls_endpoint_gives_the_pod_exactly_its_pinned_certificate(self) -> None:
        pem, digest, _ = make_certificate()
        endpoint = {**cluster_body()["model_endpoints"][0], "tls": {"pin_sha256": digest, "certificate_pem": pem}}
        self.add_cluster(model_endpoints=[endpoint], insecure_network=False)
        answer, _ = self.redeem(self.offer_pod_job(JOB))
        self.assertEqual(200, answer.status, answer.body)
        self.assertEqual([{"sha256": digest, "pem": pem}], answer.json()["inference_trust"])
        self.assertTrue(answer.json()["endpoints"][0]["url"].startswith("https://"))

    def test_an_all_plain_configuration_gives_the_pod_no_trust_material(self) -> None:
        self.add_cluster()
        answer, _ = self.redeem(self.offer_pod_job(JOB))
        self.assertEqual(200, answer.status, answer.body)
        self.assertEqual([], answer.json()["inference_trust"])

    def test_a_stored_configuration_that_no_longer_reads_is_refused_and_nothing_is_issued(self) -> None:
        self.add_cluster()
        token = self.offer_pod_job(JOB)
        stored = json.loads(self.db.query("SELECT config_json FROM cluster_configs WHERE cluster_id=?", (CLUSTER,))[0]["config_json"])
        stored["image"] = "not-a-pinned-image"
        with self.db.transaction() as connection:
            # the ledger cannot be edited, so damage is simulated by lifting its guard for one statement in this scratch database and putting it back exactly
            guard = connection.execute("SELECT sql FROM sqlite_master WHERE name='cluster_configs_immutable_update'").fetchone()["sql"]
            connection.execute("DROP TRIGGER cluster_configs_immutable_update")
            connection.execute("UPDATE cluster_configs SET config_json=? WHERE cluster_id=?", (json.dumps(stored), CLUSTER))
            connection.execute(guard)
        answer, _ = self.redeem(token)
        self.assertEqual(409, answer.status, answer.body)
        self.assertIn("config_invalid", answer.body.decode() if isinstance(answer.body, bytes) else answer.body)
        self.assertIn("no longer reads correctly, so the step was not started", answer.body.decode() if isinstance(answer.body, bytes) else answer.body)
        self.assertEqual([], self.db.query("SELECT * FROM machine_certificates WHERE job_id=?", (JOB,)))
        self.assertEqual("OFFERED", self.job_row()["state"])
        self.assertEqual("ISSUED", self.token_row()["state"])


    def _pinned_cluster(self, **certificate):
        pem, digest, _ = make_certificate(**certificate)
        endpoint = {**cluster_body()["model_endpoints"][0], "tls": {"pin_sha256": digest, "certificate_pem": pem}}
        self.add_cluster(model_endpoints=[endpoint], insecure_network=False)

    def test_a_pin_that_expired_after_the_mint_is_refused_with_nothing_changed(self) -> None:
        self._pinned_cluster()
        token = self.offer_pod_job(JOB, window=100 * 86_400)
        self.now += timedelta(days=40)             # past the pinned certificate's end (it was good for 30 more days when the step was offered)
        answer, _ = self.redeem(token)
        text = answer.body.decode() if isinstance(answer.body, bytes) else answer.body
        self.assertEqual(409, answer.status, text)
        self.assertIn("config_invalid", text)
        self.assertIn("example-model", text)
        self.assertIn("Pin the server's current certificate and resubmit the cluster's configuration", text)
        self.assertEqual([], self.db.query("SELECT * FROM machine_certificates WHERE job_id=?", (JOB,)))
        self.assertEqual("OFFERED", self.job_row()["state"])
        self.assertEqual("ISSUED", self.token_row()["state"])

    def test_a_pin_that_is_not_yet_valid_is_refused_the_same_way(self) -> None:
        self._pinned_cluster()
        token = self.offer_pod_job(JOB, window=100 * 86_400)
        self.now -= timedelta(days=5)              # before the pinned certificate's start
        answer, _ = self.redeem(token)
        self.assertEqual(409, answer.status)
        self.assertEqual("OFFERED", self.job_row()["state"])
        self.assertEqual("ISSUED", self.token_row()["state"])

    def test_a_pin_that_is_still_valid_redeems(self) -> None:
        self._pinned_cluster()
        answer, _ = self.redeem(self.offer_pod_job(JOB))
        self.assertEqual(200, answer.status, answer.body)

    def test_an_out_of_date_authority_refuses_the_job_certificate_and_leaves_the_step_waiting(self) -> None:
        self.add_cluster()
        token = self.offer_pod_job(JOB)
        self.authority._clock = lambda: self.now + timedelta(days=4000)      # beyond the authority's 3650 days
        answer, _ = self.redeem(token)
        text = answer.body.decode() if isinstance(answer.body, bytes) else answer.body
        self.assertEqual(400, answer.status, text)
        self.assertIn("machine authority certificate is not valid now", text)
        self.assertIn("Check this machine's clock", text)
        self.assertEqual([], self.db.query("SELECT * FROM machine_certificates WHERE job_id=?", (JOB,)))
        self.assertEqual("OFFERED", self.job_row()["state"])
        self.assertEqual("ISSUED", self.token_row()["state"])


class JobScopeTests(PodListenerWorld):
    def setUp(self) -> None:
        super().setUp()
        self.add_cluster()
        self.first, _ = self.redeemed("mt-pod-1", name="first")
        self.second, _ = self.redeemed("mt-pod-2", name="second")

    def test_a_job_certificate_is_refused_for_every_route_of_another_job(self) -> None:
        mine, other = self.client(self.first), "mt-pod-2"
        for method, route, body in (("post", "accept", {"inputs_verified": True}), ("post", "heartbeat", {"state": "running"}), ("post", "activity", {"first_seq": 1, "events": [{"type": "message", "body": {}}]}),
                                    ("post", "stopped", {"proof": "x", "kind": "failed"}), ("post", "report", self.report_body())):
            answer = mine.post_json(f"/worker/v1/jobs/{other}/{route}", body)
            self.assertEqual((403, "job_credential_scope"), (answer.status, answer.error()[0]), route)
        for path in (f"/worker/v1/jobs/{other}/inputs/packet",):
            self.assertEqual(403, mine.request("GET", path).status)
        self.assertEqual(403, mine.request("PUT", f"/worker/v1/jobs/{other}/artifacts/packet", body=b"x", headers={"X-Content-SHA256": "a" * 64}).status)
        self.assertEqual("GRANTED", self.job_row("mt-pod-2")["state"], "the other job was not touched")

    def test_a_job_certificate_is_refused_for_every_machine_route(self) -> None:
        client = self.client(self.first)
        for path, body in (("/worker/v1/jobs/next", {"free_slots": 1, "wait_seconds": 0}), ("/worker/v1/renew", {"certificate_request": "x" * 64}),
                           ("/worker/v1/machine/report", {"facts": {}, "self_test": {}, "endpoints": []})):
            answer = client.post_json(path, body)
            self.assertEqual((403, "job_credential_scope"), (answer.status, answer.error()[0]), path)

    def test_a_job_certificate_cannot_enroll_or_reach_the_authority_routes_as_a_machine(self) -> None:
        answer = self.client(self.first).post_json("/worker/v1/enroll", {"code": "x" * 40, "certificate_request": "x" * 64, "report": {}})
        self.assertNotEqual(200, answer.status)


class LeaseTests(PodListenerWorld):
    def setUp(self) -> None:
        super().setUp()
        self.add_cluster()
        self.identity, _ = self.redeemed()

    def beat(self):
        return self.client(self.identity).post_json(f"/worker/v1/jobs/{JOB}/heartbeat", {"state": "running"})

    def test_the_certificate_dies_with_the_lease_plus_a_minute(self) -> None:
        self.assertEqual(200, self.beat().status)
        self.advance(seconds=120 + 30)
        self.assertEqual(200, self.beat().status, "still inside the lease that the last heartbeat set")
        self.advance(seconds=121 + 61)
        answer = self.beat()
        self.assertEqual((401, "certificate_expired"), (answer.status, answer.error()[0]))
        self.assertEqual("REVOKED", self.db.query("SELECT state FROM machine_certificates WHERE job_id=?", (JOB,))[0]["state"], "refusing it also records it as revoked")

    def test_the_certificate_dies_when_the_step_stops(self) -> None:
        stopped = self.client(self.identity).post_json(f"/worker/v1/jobs/{JOB}/stopped", {"proof": "the pod stopped", "kind": "failed"})
        self.assertEqual(200, stopped.status)
        self.assertEqual("REVOKED", self.db.query("SELECT state FROM machine_certificates WHERE job_id=?", (JOB,))[0]["state"])
        self.assertIn(self.beat().status, (401, 403))

    def finish_body(self, **changes):
        body = {"dispatch_id": JOB, "source_runner_id": "runner-x", "source_worktree_id": "w", "packet_sha256": "a" * 64, "packet_bytes": 1, "base_sha": "a" * 40, "object_format": "sha1",
                "bundle_sha256": None, "bundle_bytes": None, "candidate_sha": None, "tree_sha": None}
        body.update(changes)
        return body

    def test_after_the_result_is_delivered_the_certificate_is_good_to_send_that_same_result_again_and_nothing_else_for_two_minutes(self) -> None:
        """A lost answer to the finish must not strand a finished pod with 'machine_revoked': a retry of the finish is answered, every other route is refused, and the grace ends."""
        with self.db.transaction() as connection:
            connection.execute("UPDATE worker_jobs SET state='ACCEPTED' WHERE job_id=?", (JOB,))
        with self.db.transaction() as connection:
            connection.execute("UPDATE worker_jobs SET state='FINISHED',finished_at=?,manifest_digest=?,manifest_json='{}' WHERE job_id=?",
                               (self.now.isoformat(timespec="seconds"), "d" * 64, JOB))
        client = self.client(self.identity)
        self.assertEqual("job_credential_scope", self.beat().error()[0], "a finished step's certificate does nothing but resend the finish")
        self.assertEqual(403, client.request("GET", f"/worker/v1/jobs/{JOB}/inputs/packet").status)
        retry = client.post_json(f"/worker/v1/jobs/{JOB}/finish", self.finish_body())
        self.assertEqual("already_finished", retry.error()[0], "the finish route is reached (a different result is not taken; the same one would be answered as already delivered)")
        self.advance(seconds=121)
        late = client.post_json(f"/worker/v1/jobs/{JOB}/finish", self.finish_body())
        self.assertIn(late.status, (401, 403), "the grace is over")

    def test_the_certificate_dies_when_the_controller_declares_the_machine_silent_or_the_step_withdrawn(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE worker_jobs SET state='SILENT',silent_at='t' WHERE job_id=?", (JOB,))
        answer = self.beat()
        self.assertEqual((403, "machine_revoked"), (answer.status, answer.error()[0]))

    def test_a_revoked_cluster_cuts_every_pods_certificate_at_once(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET state='REVOKED' WHERE machine_id=?", (CLUSTER,))
        self.assertIn(self.beat().status, (401, 403))


class ReportTests(PodListenerWorld):
    def setUp(self) -> None:
        super().setUp()
        self.add_cluster()
        self.identity, self.data = self.redeemed()
        self.client_ = self.client(self.identity)

    def accept(self):
        return self.client_.post_json(f"/worker/v1/jobs/{JOB}/accept", {"inputs_verified": True})

    def inputs(self):
        return self.client_.request("GET", f"/worker/v1/jobs/{JOB}/inputs/packet")

    def test_nothing_is_said_into_the_activity_feed_before_the_pod_has_reported(self) -> None:
        answer = self.client_.post_json(f"/worker/v1/jobs/{JOB}/activity", {"first_seq": 1, "events": [{"type": "message", "body": {}}]})
        self.assertEqual((409, "report_required"), (answer.status, answer.error()[0]))

    def test_nothing_is_given_and_nothing_starts_until_the_pod_has_reported(self) -> None:
        answer = self.inputs()
        self.assertEqual(409, answer.status)
        self.assertEqual("report_required", answer.error()[0])
        self.assertEqual((409, "report_required"), (self.accept().status, self.accept().error()[0]))
        sent = self.client_.post_json(f"/worker/v1/jobs/{JOB}/report", self.report_body())
        self.assertEqual((200, True), (sent.status, sent.json()["accepted"]))
        self.assertEqual(200, self.inputs().status)
        self.assertEqual(200, self.accept().status)
        self.assertEqual("sandbox", self.job_row()["isolation"], "the isolation the pod measured is recorded for the step")
        again = self.client_.post_json(f"/worker/v1/jobs/{JOB}/report", self.report_body())
        self.assertEqual((200, True), (again.status, again.json()["idempotent"]))

    def test_a_report_without_the_pods_self_test_is_not_a_report(self) -> None:
        body = self.report_body()
        del body["self_test"]
        answer = self.client_.post_json(f"/worker/v1/jobs/{JOB}/report", body)
        self.assertEqual((400, "bad_request"), (answer.status, answer.error()[0]))
        self.assertIsNone(self.token_row()["reported_at"])

    def test_a_pod_that_is_not_cut_off_from_the_network_is_stopped_and_the_step_says_why(self) -> None:
        bad = self.report_body(tripwire={"ok": False, "detail": "the pod can still reach 10.96.0.1:443", "checked": 3})
        answer = self.client_.post_json(f"/worker/v1/jobs/{JOB}/report", bad)
        self.assertEqual((409, "report_refused"), (answer.status, answer.error()[0]))
        self.assertIn("could not show that it is cut off from the network", self.job_row()["stop_proof"])
        self.assertIn("10.96.0.1:443", self.job_row()["stop_proof"])
        self.assertEqual("VOID", self.token_row()["state"])
        self.assertTrue(self.db.query("SELECT 1 FROM audit_events WHERE event_type='POD_REPORT_REFUSED'"))

    def test_a_pod_that_measures_weaker_isolation_than_its_cluster_was_approved_for_is_stopped(self) -> None:
        weaker = self.report_body(isolation={"running": "pod-only", "user_namespace": False, "detail": "no user namespace", "uid_map": "0 0 4294967295"})
        answer = self.client_.post_json(f"/worker/v1/jobs/{JOB}/report", weaker)
        self.assertEqual((409, "report_refused"), (answer.status, answer.error()[0]))
        self.assertIn("weaker isolation (pod-only) than this cluster was approved for (sandbox)", self.job_row()["stop_proof"])

    def test_a_sandbox_pod_without_its_user_namespace_is_stopped(self) -> None:
        odd = self.report_body(isolation={"running": "sandbox", "user_namespace": False, "detail": "x", "uid_map": "x"})
        answer = self.client_.post_json(f"/worker/v1/jobs/{JOB}/report", odd)
        self.assertEqual(409, answer.status)
        self.assertIn("no user namespace of its own", self.job_row()["stop_proof"])

    def test_a_pod_whose_agent_program_is_not_the_qualified_version_runs_nothing(self) -> None:
        body = self.report_body(self_test={"sandbox": {"ok": True, "detail": "x"}, "network": {"ok": True, "detail": "x"}, "read_only_root": {"ok": True, "detail": "x"},
                                           "model_runtime": {"ok": False, "detail": "the installed agent program is 17.0.0, not the qualified 18.0.6"}})
        answer = self.client_.post_json(f"/worker/v1/jobs/{JOB}/report", body)
        self.assertEqual((409, "report_refused"), (answer.status, answer.error()[0]))
        self.assertIn("not the qualified version", self.job_row()["stop_proof"])
        self.assertIn("17.0.0", self.job_row()["stop_proof"])

    def test_a_report_must_follow_the_protocol(self) -> None:
        for body in ({}, {"tripwire": {"ok": True}}, self.report_body(extra="x"), {"tripwire": {"ok": "yes", "detail": ""}, "isolation": self.report_body()["isolation"]}):
            self.assertEqual(400, self.client_.post_json(f"/worker/v1/jobs/{JOB}/report", body).status)


class PodOnlyReportTests(PodListenerWorld):
    isolation = "pod-only"

    def test_a_pod_only_cluster_runs_in_the_lower_trust_path_and_nothing_else_is_accepted(self) -> None:
        self.add_cluster()
        identity, data = self.redeemed()
        self.assertEqual(("pod-only", "pod-only"), (data["required_isolation"], data["grant"]["isolation"]))
        client = self.client(identity)
        sandbox_claim = self.report_body(isolation={"running": "sandbox", "user_namespace": True, "detail": "x", "uid_map": "x"})
        refused = client.post_json(f"/worker/v1/jobs/{JOB}/report", sandbox_claim)
        self.assertEqual(409, refused.status, "the isolation a pod runs in is the one its cluster was approved for")

    def test_the_pod_only_report_is_recorded_as_lower_trust(self) -> None:
        self.add_cluster()
        identity, _ = self.redeemed()
        sent = self.client(identity).post_json(f"/worker/v1/jobs/{JOB}/report", self.report_body())
        self.assertEqual(200, sent.status)
        self.assertEqual("pod-only", self.job_row()["isolation"])


class ListenerLimitTests(PodListenerWorld):
    def test_limits_for_a_cluster_are_kept_per_job_not_per_machine(self) -> None:
        self.add_cluster()
        first, _ = self.redeemed("mt-pod-1", name="first")
        second, _ = self.redeemed("mt-pod-2", name="second")
        seen: list[dict] = []
        original = self.service.heartbeat

        def spy(machine, job_id, body):
            seen.append({"short": dict(self.listener.limits["short"]), "job": job_id})
            return original(machine, job_id, body)
        self.service.heartbeat = spy
        self.client(first).post_json("/worker/v1/jobs/mt-pod-1/heartbeat", {"state": "running"})
        self.client(second).post_json("/worker/v1/jobs/mt-pod-2/heartbeat", {"state": "running"})
        self.assertEqual([f"{CLUSTER}/mt-pod-1", f"{CLUSTER}/mt-pod-2"], [next(iter(item["short"])) for item in seen])


class ReapRevokesTests(PodListenerWorld):
    """A pod whose step went silent is never presented again, so nothing else would end its certificate: once its Job is confirmed gone, the certificate is revoked."""

    def certificate_state(self, job_id: str) -> str:
        return str(self.db.query("SELECT state FROM machine_certificates WHERE job_id=?", (job_id,))[0]["state"])

    def test_a_silent_pods_certificate_is_revoked_once_its_job_is_gone_and_a_running_pods_is_kept(self) -> None:
        self.add_cluster()
        self.redeemed(JOB, name="pod-silent")
        self.redeemed("mt-pod-2", name="pod-running")
        with self.db.transaction() as connection:
            connection.execute("UPDATE worker_jobs SET state='SILENT',silent_at='2026-01-01T00:00:00+00:00' WHERE job_id=?", (JOB,))
        adapter = self.cluster_adapter(self.authority)
        self.assertEqual([JOB], adapter.reap())
        self.assertEqual("REVOKED", self.certificate_state(JOB))
        self.assertEqual("CURRENT", self.certificate_state("mt-pod-2"), "a running pod keeps its certificate")
        self.assertIsNotNone(self.token_row(JOB)["job_gone_at"])
        audited = self.db.query("SELECT 1 FROM audit_events WHERE event_type='POD_CERTIFICATE_REVOKED' AND json_extract(details_json,'$.job_id')=?", (JOB,))
        self.assertEqual(1, len(audited))
        self.assertEqual([], adapter.reap(), "a Job seen gone is not asked about again")
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM audit_events WHERE event_type='POD_CERTIFICATE_REVOKED'")), "revoked and recorded once")


if __name__ == "__main__":
    unittest.main()
