"""RC-S5: the features a pod job is judged by while its own pod has not reported yet.

A skill step is judged before its pod exists, so its own pod row has no report.  The service then falls back to the cluster's latest accepted pod report of the same config version,
under the same image digest rule as a pod's own report.  Features stay compatibility evidence only.
"""
from __future__ import annotations

import unittest
from unittest import mock

from forgecommand.worker_protocol import FEATURE_NAMES
from forgecommand.kube_config import parse_config
from tests.pod_world import CLUSTER, PodListenerWorld, cluster_body

EARLIER = "mt-pod-1"
NEXT = "mt-pod-2"


class EarlierReportTests(PodListenerWorld):
    def setUp(self) -> None:
        super().setUp()
        self.add_cluster()

    def report_for(self, job_id: str, name: str, **changes: object) -> None:
        identity, _ = self.redeemed(job_id, name=name)
        answer = self.client(identity).post_json(f"/worker/v1/jobs/{job_id}/report", self.report_body(**changes))
        self.assertEqual(200, answer.status)

    def earlier_report_with_skills(self) -> None:
        self.report_for(EARLIER, "pod", features=["skills"])

    def test_a_job_with_no_report_of_its_own_uses_the_clusters_earlier_report(self) -> None:
        self.earlier_report_with_skills()
        self.offer_pod_job(NEXT)
        self.assertIsNone(self.token_row(NEXT)["report_json"])
        self.assertEqual(frozenset({"skills"}), self.service.reported_features(CLUSTER, NEXT))

    def test_a_cluster_asked_about_before_any_job_uses_its_current_version_report(self) -> None:
        self.assertEqual(frozenset(), self.service.reported_features(CLUSTER))
        self.earlier_report_with_skills()
        self.assertEqual(frozenset({"skills"}), self.service.reported_features(CLUSTER))
        self.store.change(CLUSTER, parse_config(cluster_body(isolation=self.isolation, namespace="other-space")), actor="admin", reason="test")
        self.assertEqual(frozenset(), self.service.reported_features(CLUSTER))

    def test_no_earlier_report_gives_nothing(self) -> None:
        self.offer_pod_job(EARLIER)
        self.offer_pod_job(NEXT)
        self.assertEqual(frozenset(), self.service.reported_features(CLUSTER, NEXT))

    def test_an_earlier_report_on_another_config_version_gives_nothing(self) -> None:
        self.earlier_report_with_skills()
        self.store.change(CLUSTER, parse_config(cluster_body(isolation=self.isolation, namespace="other-space")), actor="admin", reason="test")
        self.offer_pod_job(NEXT)
        self.assertEqual(2, self.token_row(NEXT)["config_version"])
        self.assertEqual(frozenset(), self.service.reported_features(CLUSTER, NEXT))

    def test_an_earlier_report_from_another_cluster_gives_nothing(self) -> None:
        self.earlier_report_with_skills()
        self.add_cluster("other-cluster")
        self.offer_pod_job(NEXT, cluster="other-cluster")
        self.assertEqual(frozenset(), self.service.reported_features(CLUSTER, NEXT))

    def test_an_earlier_report_with_a_different_image_digest_gives_nothing(self) -> None:
        self.earlier_report_with_skills()
        self.offer_pod_job(NEXT)
        with mock.patch("forgecommand.worker_service.image_digest_of", return_value="e" * 64):
            self.assertEqual(frozenset(), self.service.reported_features(CLUSTER, NEXT))
        with mock.patch("forgecommand.worker_service.image_digest_of", return_value=None):
            self.assertEqual(frozenset(), self.service.reported_features(CLUSTER, NEXT))

    def test_the_jobs_own_report_wins_over_an_earlier_one(self) -> None:
        self.earlier_report_with_skills()
        self.report_for(NEXT, "pod-next")
        self.assertEqual(frozenset(), self.service.reported_features(CLUSTER, NEXT))
        self.assertEqual(frozenset({"skills"}), self.service.reported_features(CLUSTER, EARLIER))

    def test_the_newest_earlier_report_is_the_one_used(self) -> None:
        self.earlier_report_with_skills()
        self.report_for(NEXT, "pod-next", features=list(FEATURE_NAMES))
        self.offer_pod_job("mt-pod-3")
        self.assertEqual(frozenset(FEATURE_NAMES), self.service.reported_features(CLUSTER, "mt-pod-3"))


if __name__ == "__main__":
    unittest.main()
