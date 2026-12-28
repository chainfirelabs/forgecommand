"""Stage 17b.2 (D-027, D-038, D-040): the hosted API adapters against local HTTPS fakes of the three APIs, with a test certificate authority.

Each API has its own request and response mapping; the planner (and steering), reviewer, approval recommender and answerer use the existing prompt builders and response checks.  The key
is read fresh and travels only in the request's authentication header; every failure is a typed error with fixed words (an error body that repeats the key is never echoed); a redirect, an
untrusted certificate, a host the key is not bound to and a proxy setting never carry the key anywhere else.
"""
from __future__ import annotations

import json
import logging
import os
import unittest
from unittest.mock import patch

from forgecommand import hosted_api
from forgecommand import qualification_suite as suite
from forgecommand.hosted_api import HostedRunner, HostedSpec, RefusedKey
from forgecommand.structured_agents import (
    PlannerRequest, ReviewRequest, StructuredAgentConfiguration, StructuredAgentMalformed, StructuredAgentRateLimited, StructuredAgentTimedOut, StructuredAgentUnavailable,
)
from tests import fast_fixtures
from tests.keys_world import ALLOW, API_BASE, API_KEY_HEADER, SEEDED, SEEDED_NEW, FakeProvider, KeyWorld
from tests.test_job_qualification import plan_for

APIS = ("openai-chat", "anthropic-messages", "google-gemini")
CREATED = "2026-10-12T00:00:00+00:00"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class CaptureLogs(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.text: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.text.append(record.getMessage() + " " + " ".join(str(item) for item in (record.args or ())))


class HostedBase(KeyWorld):
    def setUp(self) -> None:
        super().setUp()
        self.store = self.keystore()
        self.store.add("hosted-one", source="encrypted", hosts=["localhost"], value=SEEDED, actor="alex", entered_via="command-line", presence="workstation")
        self.logs = CaptureLogs()
        logging.getLogger().addHandler(self.logs)
        self.addCleanup(logging.getLogger().removeHandler, self.logs)

    def provider(self, api: str, **kwargs) -> FakeProvider:
        return self.serve(FakeProvider(api, **kwargs))

    def spec(self, provider: FakeProvider, **kwargs) -> HostedSpec:
        return HostedSpec(provider.api, provider.base_url, "model-one", kwargs.pop("key", "hosted-one"), kwargs.pop("effort", None))

    def adapter(self, job: str, provider: FakeProvider, **kwargs):
        return hosted_api.adapter_for(job, self.spec(provider, **kwargs), self.store, context=provider.client_context(), cloud_check=ALLOW)

    def runner(self, provider: FakeProvider, **kwargs) -> HostedRunner:
        return HostedRunner(self.spec(provider, **kwargs), self.store, context=provider.client_context(), cloud_check=ALLOW)


class EveryApiServesEveryJobTests(HostedBase):
    def test_each_api_does_each_job_and_the_key_travels_only_in_its_header(self) -> None:
        for api in APIS:
            with self.subTest(api=api):
                request = PlannerRequest(**suite.planner_fixture(CREATED))
                plan = plan_for(request)
                replies = {"planner": json.dumps({"task_brief": plan.brief.to_object(), "plan_spec": plan.plan_spec.to_object()}),
                           "reviewer": json.dumps({"decision": "PASS", "summary": "Looks right.", "findings": [], "rework_instructions": []}),
                           "approval_recommender": json.dumps({"recommendation": "approve", "reasons": ["It does what was asked."], "risks_checked": ["scope"]}),
                           "steer": json.dumps({"apply": "next_step", "reason": "later work"}), "answerer": "A plain answer."}
                current = {"job": "planner"}
                provider = self.provider(api, reply=lambda system, user: replies[current["job"]])
                # the planner (and steering)
                planner = self.adapter("planner", provider)
                got = planner.complete(request)
                self.assertEqual([], suite.planner_failures(got))
                current["job"] = "steer"
                self.assertEqual({"apply": "next_step", "reason": "later work"}, json.loads(planner.steer({"request": "text", "direction": "d"})))
                # the reviewer
                current["job"] = "reviewer"
                clean_evidence = suite.REVIEWER_CASES[1][1]
                review = self.adapter("reviewer", provider).review(ReviewRequest(**suite.review_request_fields(clean_evidence)))
                self.assertEqual("PASS", review.decision)
                # the approval recommender
                current["job"] = "approval_recommender"
                advice = self.adapter("approval_recommender", provider).advise(suite.advice_request_fields(suite.ADVISOR_CASES[1][1], suite.ADVISOR_CASES[1][2], True))
                self.assertEqual("approve", advice.recommendation)
                # the answerer
                current["job"] = "answerer"
                answerer = self.adapter("answerer", provider)
                self.assertEqual("A plain answer.", answerer.converse("Be brief.", "What is it?", timeout_seconds=30))
                version = self.store.require("hosted-one").current_version
                self.assertEqual(("hosted-one", version), answerer.key_used)
                # what was sent: the key only in its header, never in a body or an address
                chat_path = {"openai-chat": "/v1/chat/completions", "anthropic-messages": "/v1/messages"}.get(api)
                self.assertGreaterEqual(len(provider.requests), 5)
                for item in provider.requests:
                    self.assertEqual(SEEDED, item["headers"][API_KEY_HEADER[api]].removeprefix("Bearer "))
                    self.assertNotIn(SEEDED.encode(), item["body"])
                    self.assertNotIn(SEEDED, item["path"])
                    self.assertEqual("POST", item["method"])
                    self.assertLessEqual(len(item["body"]), 1024 * 1024)
                    self.assertTrue(item["path"] == chat_path if chat_path else item["path"] == "/v1beta/models/model-one:generateContent", item["path"])
                last = json.loads(provider.requests[-1]["body"])
                if api == "openai-chat":
                    self.assertEqual({"model", "messages", "max_completion_tokens"}, set(last))
                    self.assertEqual("system", last["messages"][0]["role"])
                    self.assertIn("response_format", json.loads(provider.requests[0]["body"]))
                elif api == "anthropic-messages":
                    self.assertEqual("2023-06-01", provider.requests[0]["headers"]["anthropic-version"])
                    self.assertEqual("Be brief.", last["system"])
                    self.assertNotIn("response_format", json.loads(provider.requests[0]["body"]))
                else:
                    self.assertEqual("Be brief.", last["systemInstruction"]["parts"][0]["text"])
                    self.assertEqual("application/json", json.loads(provider.requests[0]["body"])["generationConfig"]["responseMimeType"])
                    self.assertNotIn("responseMimeType", last["generationConfig"])      # an answer is free text

    def test_the_effort_is_sent_only_where_the_api_has_one(self) -> None:
        provider = self.provider("openai-chat", reply=lambda system, user: "{}")
        runner = HostedRunner(HostedSpec("openai-chat", provider.base_url, "model-one", "hosted-one", "high"), self.store, context=provider.client_context(), cloud_check=ALLOW)
        runner.exchange(None, "hi", json_mode=False, max_tokens=10, total_seconds=20, operation="test")
        self.assertEqual("high", json.loads(provider.requests[-1]["body"])["reasoning_effort"])
        for api in ("anthropic-messages", "google-gemini"):
            self.assertEqual((), hosted_api.HOSTED_APIS[api].efforts)

    def test_a_reply_that_is_not_the_object_asked_for_is_asked_again_once_and_then_malformed(self) -> None:
        provider = self.provider("openai-chat", reply=lambda system, user: "Sure! Here you go.")
        with self.assertRaises(StructuredAgentMalformed):
            self.adapter("reviewer", provider).review(ReviewRequest(**suite.review_request_fields(suite.REVIEWER_CASES[1][1])))
        self.assertEqual(2, len(provider.requests))
        provider.reply = lambda system, user: "```json\n" + json.dumps({"decision": "PASS", "summary": "ok", "findings": [], "rework_instructions": []}) + "\n```"
        self.assertEqual("PASS", self.adapter("reviewer", provider).review(ReviewRequest(**suite.review_request_fields(suite.REVIEWER_CASES[1][1]))).decision)

    def test_a_reply_that_asks_to_use_a_tool_or_is_cut_short_is_refused(self) -> None:
        for api, body in (("openai-chat", {"choices": [{"message": {"content": "x", "tool_calls": [{"id": "1"}]}, "finish_reason": "tool_calls"}]}),
                          ("openai-chat", {"choices": [{"message": {"content": "x"}, "finish_reason": "length"}]}),
                          ("anthropic-messages", {"content": [{"type": "tool_use", "id": "1"}], "stop_reason": "tool_use"}),
                          ("anthropic-messages", {"content": [{"type": "text", "text": "x"}], "stop_reason": "max_tokens"}),
                          ("google-gemini", {"candidates": [{"content": {"parts": [{"functionCall": {"name": "x"}}]}, "finishReason": "STOP"}]}),
                          ("google-gemini", {"candidates": [{"content": {"parts": [{"text": "x"}]}, "finishReason": "MAX_TOKENS"}]}),
                          ("google-gemini", {"promptFeedback": {"blockReason": "SAFETY"}})):
            provider = self.provider(api)
            provider._answer = lambda text, body=body: body       # type: ignore[method-assign]
            with self.subTest(api=api, body=body), self.assertRaises(StructuredAgentMalformed):
                self.runner(provider).exchange(None, "hi", json_mode=False, max_tokens=10, total_seconds=20, operation="test")


class FailureTests(HostedBase):
    def asking(self, provider: FakeProvider, **kwargs) -> str:
        return self.runner(provider, **kwargs).exchange(None, "hi", json_mode=False, max_tokens=10, total_seconds=20, operation="answer")

    def test_401_and_a_confirmed_403_mean_the_provider_refused_the_stored_key_and_the_entry_stays_unavailable(self) -> None:
        for status, scripted in ((401, [(401, {})]), (403, [(403, {}), (403, {})])):       # a 403 on a job call is confirmed by one model-list call with the same key
            provider = self.provider("openai-chat", reply=lambda system, user: "ok")
            provider.queue = scripted
            with self.subTest(status=status), self.assertRaises(RefusedKey) as caught:
                self.asking(provider)
            message = str(caught.exception)
            self.assertIn("The provider refused the stored key `hosted-one`", message)
            self.assertIn("forgecommand secrets rotate hosted-one", message)
            self.assertNotIn(SEEDED, message, "the error body repeated the key; it is never echoed")
            self.assertNotIsInstance(caught.exception, StructuredAgentUnavailable)
            info = self.store.require("hosted-one")
            self.assertEqual(info.current_version, info.refused_version)
            self.assertEqual("refused", self.store.status(info)["state"])
            self.assertEqual(("KEY_REFUSED", "the provider refused the stored key `hosted-one`. Replace it: forgecommand secrets rotate hosted-one"), self.store.refusal_for_use("hosted-one", "localhost"))
            self.store.clear_refused("hosted-one", actor="alex")

    def test_429_is_rate_limited_and_any_retry_after_is_kept_as_a_number(self) -> None:
        provider = self.provider("anthropic-messages")
        provider.queue = [(429, {"Retry-After": "37"})]
        with self.assertRaises(StructuredAgentRateLimited) as caught:
            self.asking(provider)
        self.assertEqual(37, caught.exception.retry_after_seconds)
        self.assertIn("37 seconds", str(caught.exception))
        self.assertNotIn(SEEDED, str(caught.exception))
        provider.queue = [(429, {"Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT"})]
        with self.assertRaises(StructuredAgentRateLimited) as caught:
            self.asking(provider)
        self.assertIsNone(caught.exception.retry_after_seconds)
        provider.queue = [(429, {"Retry-After": "999999"})]
        with self.assertRaises(StructuredAgentRateLimited) as caught:
            self.asking(provider)
        self.assertEqual(3600, caught.exception.retry_after_seconds)

    def test_server_errors_and_timeouts_are_unavailable_and_a_bad_request_is_a_configuration_error(self) -> None:
        for status in (500, 502, 503, 408):
            provider = self.provider("google-gemini")
            provider.queue = [(status, {})]
            with self.subTest(status=status), self.assertRaises(StructuredAgentUnavailable) as caught:
                self.asking(provider)
            self.assertNotIsInstance(caught.exception, StructuredAgentConfiguration)
        for status in (400, 404, 422):
            provider = self.provider("google-gemini")
            provider.queue = [(status, {})]
            with self.subTest(status=status), self.assertRaises(StructuredAgentConfiguration):
                self.asking(provider)
        slow = self.provider("openai-chat", reply=lambda system, user: "ok")
        slow.delay = 3.0
        with self.assertRaises(StructuredAgentTimedOut):
            self.runner(slow).exchange(None, "hi", json_mode=False, max_tokens=10, total_seconds=0.6, operation="answer")

    def test_a_reply_larger_than_one_mebibyte_or_not_json_is_malformed(self) -> None:
        big = self.provider("openai-chat", reply=lambda system, user: "x" * 1_200_000)
        with self.assertRaises(StructuredAgentMalformed):
            self.asking(big)
        junk = self.provider("openai-chat")
        junk.respond = lambda method, path, headers, body: (200, b"<html>not json</html>", {})      # type: ignore[method-assign]
        with self.assertRaises(StructuredAgentMalformed):
            self.asking(junk)

    def test_a_host_the_key_is_not_bound_to_is_refused_before_anything_is_sent(self) -> None:
        self.store.add("elsewhere-key", source="encrypted", hosts=["other.example.test"], value=SEEDED, actor="alex", entered_via="command-line", presence="workstation")
        provider = self.provider("openai-chat")
        with self.assertRaises(StructuredAgentConfiguration) as caught:
            self.asking(provider, key="elsewhere-key")
        self.assertIn("bound to other.example.test", str(caught.exception))
        self.assertEqual([], provider.requests)

    def test_a_redirect_is_never_followed_so_the_key_goes_nowhere_else(self) -> None:
        target = self.provider("openai-chat", reply=lambda system, user: "ok")
        provider = self.provider("openai-chat")
        provider.respond = lambda method, path, headers, body: (307, {}, {"Location": target.root + "/v1/chat/completions"})      # type: ignore[method-assign]
        with self.assertRaises(StructuredAgentUnavailable) as caught:
            self.asking(provider)
        self.assertIn("redirect", str(caught.exception))
        self.assertEqual(1, len(provider.requests))
        self.assertEqual([], target.requests, "the key was not sent to the redirect target")

    def test_an_untrusted_certificate_sends_nothing(self) -> None:
        provider = self.provider("openai-chat", reply=lambda system, user: "ok")
        runner = HostedRunner(self.spec(provider), self.store, context=provider.wrong_authority_context(), cloud_check=ALLOW)
        with self.assertRaises(StructuredAgentUnavailable) as caught:
            runner.exchange(None, "hi", json_mode=False, max_tokens=10, total_seconds=20, operation="answer")
        self.assertIn("certificate was not accepted", str(caught.exception))
        self.assertEqual([], provider.requests)

    def test_a_proxy_setting_is_ignored(self) -> None:
        provider = self.provider("openai-chat", reply=lambda system, user: "ok")
        with patch.dict(os.environ, {"HTTPS_PROXY": "http://127.0.0.1:9", "https_proxy": "http://127.0.0.1:9", "ALL_PROXY": "http://127.0.0.1:9"}):
            self.assertEqual("ok", self.asking(provider))
        self.assertEqual(1, len(provider.requests))

    def test_a_connection_to_nothing_is_unavailable_in_fixed_words(self) -> None:
        provider = self.provider("openai-chat")
        spec = HostedSpec("openai-chat", f"https://localhost:{provider.port + 1}/v1", "model-one", "hosted-one")
        with self.assertRaises(StructuredAgentUnavailable) as caught:
            HostedRunner(spec, self.store, context=provider.client_context(), cloud_check=ALLOW).exchange(None, "hi", json_mode=False, max_tokens=10, total_seconds=5, operation="answer")
        self.assertIn("could not be reached", str(caught.exception))

    def test_nothing_the_key_touches_is_logged(self) -> None:
        provider = self.provider("openai-chat", reply=lambda system, user: "ok")
        provider.queue = [(401, {})]
        with self.assertRaises(RefusedKey):
            self.asking(provider)
        self.assertEqual("ok", self.asking(provider))
        self.assertNotIn(SEEDED, "\n".join(self.logs.text))


class ProofTests(HostedBase):
    def test_the_model_list_proves_a_key_without_a_prompt(self) -> None:
        for api in APIS:
            with self.subTest(api=api):
                provider = self.provider(api, models=("model-one", "model-two"))
                version = self.store.require("hosted-one").current_version
                listing = hosted_api.prove(self.spec(provider), self.store, self.store.resolve("hosted-one").value, version, hosts=("localhost",), context=provider.client_context(), cloud_check=ALLOW)
                self.assertEqual((True, 2), (listing.found, listing.count))
                (request,) = provider.requests
                self.assertEqual("GET", request["method"])
                self.assertEqual(b"", request["body"])
                self.assertNotIn(SEEDED, request["path"])
                missing = hosted_api.prove(HostedSpec(api, provider.base_url, "model-nine", "hosted-one"), self.store, self.store.resolve("hosted-one").value, version,
                                           hosts=("localhost",), context=provider.client_context(), cloud_check=ALLOW)
                self.assertEqual(False, missing.found)

    def test_a_pending_value_the_provider_refuses_fails_without_marking_the_current_key_refused(self) -> None:
        provider = self.provider("openai-chat")
        version = self.store.require("hosted-one").current_version
        with self.assertRaises(RefusedKey):
            hosted_api.prove(self.spec(provider), self.store, hosted_api.Secret("not-the-key"), "e-pending", hosts=("localhost",), context=provider.client_context(), cloud_check=ALLOW)
        self.assertIsNone(self.store.require("hosted-one").refused_version)
        self.assertEqual(version, self.store.require("hosted-one").current_version)

    def test_the_qualification_identity_names_the_api_host_model_and_effort_but_never_the_key(self) -> None:
        provider = self.provider("openai-chat")
        one = HostedSpec("openai-chat", provider.base_url, "model-one", "hosted-one", "high")
        two = HostedSpec("openai-chat", provider.base_url, "model-one", "hosted-one", "high")
        self.assertEqual(one.identity(), two.identity())
        self.assertEqual({"kind": "hosted-api", "api": "openai-chat", "host": "localhost", "base_url": provider.base_url, "model": "model-one", "effort": "high"}, one.identity())
        self.assertNotEqual(one.identity(), HostedSpec("openai-chat", provider.base_url, "model-two", "hosted-one", "high").identity())
        self.assertNotEqual(one.identity(), HostedSpec("anthropic-messages", provider.base_url, "model-one", "hosted-one").identity())


class CloudDecisionBeforeEveryRequestTests(HostedBase):
    """FC-ASSIST-KEY AK1b (contract S2): the cloud decision is read immediately before every outbound request; a call already sent completes and none starts after cloud is off."""

    def fake(self, *replies: int):
        sent: list[str] = []
        statuses = list(replies)

        def sender(url, **_kw):
            sent.append(url)
            status = statuses.pop(0) if statuses else 200
            body = b'{"data":[{"id":"model-one"}],"choices":[{"message":{"content":"ok"}}]}'
            return hosted_api.http.Response(status, {}, body)
        return sent, sender

    def runner_with(self, sender, check) -> HostedRunner:
        import ssl
        spec = HostedSpec("openai-chat", "https://localhost/v1", "model-one", "hosted-one", None)
        return HostedRunner(spec, self.store, context=ssl.create_default_context(), sender=sender, cloud_check=check)

    def test_a_job_call_is_refused_while_cloud_is_off_and_nothing_is_sent(self) -> None:
        sent, sender = self.fake()
        runner = self.runner_with(sender, lambda: "cloud connections are off")
        with self.assertRaises(StructuredAgentUnavailable) as caught:
            runner.exchange(None, "hi", json_mode=False, max_tokens=10, total_seconds=5, operation="answer")
        self.assertEqual("The hosted API at localhost was not asked: cloud connections are off.", str(caught.exception))
        self.assertEqual([], sent)

    def test_a_runner_built_without_a_cloud_decision_sends_nothing(self) -> None:
        import ssl
        sent, sender = self.fake()
        runner = HostedRunner(HostedSpec("openai-chat", "https://localhost/v1", "model-one", "hosted-one", None), self.store, context=ssl.create_default_context(), sender=sender)
        with self.assertRaises(StructuredAgentUnavailable) as caught:
            runner.exchange(None, "hi", json_mode=False, max_tokens=10, total_seconds=5, operation="answer")
        self.assertEqual("The hosted API at localhost was not asked: no cloud decision was given for this connection.", str(caught.exception))
        with self.assertRaises(StructuredAgentUnavailable):
            runner.list_models()
        self.assertEqual([], sent)

    def test_a_check_that_cannot_be_read_fails_closed(self) -> None:
        sent, sender = self.fake()

        def broken() -> str | None:
            raise RuntimeError("settings store unreadable")
        runner = self.runner_with(sender, broken)
        with self.assertRaises(StructuredAgentUnavailable) as caught:
            runner.list_models()
        self.assertEqual("The hosted API at localhost was not asked: the cloud settings could not be read.", str(caught.exception))
        self.assertEqual([], sent)

    def test_the_probe_after_a_403_is_not_sent_when_cloud_turns_off_after_the_403(self) -> None:
        sent, sender = self.fake(403)
        state = {"words": None}

        def lock_after_the_403(url, **kw):
            response = sender(url, **kw)
            state["words"] = "the air-gapped lock is on"
            return response
        runner = self.runner_with(lock_after_the_403, lambda: state["words"])
        with self.assertRaises(StructuredAgentUnavailable) as caught:
            runner.exchange(None, "hi", json_mode=False, max_tokens=10, total_seconds=5, operation="answer")
        self.assertEqual("The hosted API at localhost was not asked: the air-gapped lock is on.", str(caught.exception))
        self.assertEqual(1, len(sent))

    def test_a_qualification_stops_between_cases_when_the_lock_is_set_and_the_second_case_sends_nothing(self) -> None:
        import ssl
        from forgecommand import job_qualification
        sent, sender = self.fake()
        state = {"words": None}

        def flip(url, **kw):
            response = sender(url, **kw)
            state["words"] = "the air-gapped lock is on"        # the lock is set right after the first case's request went out
            return response
        spec = HostedSpec("openai-chat", "https://localhost/v1", "model-one", "hosted-one", None)
        adapter = hosted_api.adapter_for("reviewer", spec, self.store, context=ssl.create_default_context(), sender=flip, cloud_check=lambda: state["words"])
        with self.assertRaises(StructuredAgentUnavailable) as caught:
            job_qualification.run_job_cases("reviewer", adapter, created_at=CREATED)       # no before_case: the transport check alone is the backstop
        self.assertEqual("The hosted API at localhost was not asked: the air-gapped lock is on.", str(caught.exception))
        self.assertEqual(1, len(sent))


if __name__ == "__main__":
    unittest.main()
