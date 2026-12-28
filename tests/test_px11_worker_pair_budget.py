"""FC-PX-11 W1b-D (ECO-D-114): the worker's input-download receive bound is the AGGREGATE of one (machine, repository) pair, reserved before a download opens its connection or stream.

There is no worker-wide cap: a pair that is full makes only its own further downloads wait, with a plain reason when they give up; other repositories never wait on it.  Real sockets, real TLS 1.3 with a
scratch certificate, real frames over real pipes (the fixtures of test_px11_worker_receive_bound.py: the scratch HTTPS server listens on an ephemeral 127.0.0.1 port, never 8765 or 8000).
"""
from __future__ import annotations

import os
import random
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from forgecommand.worker import client as client_module
from forgecommand.worker import stdio
from forgecommand.worker.client import ControllerClient, ControllerUnreachable
from forgecommand.errors import ConfigurationError
from forgecommand.worker import config as config_module
from forgecommand.worker import download_budget
from forgecommand.worker.download_budget import NO_REPOSITORY, PAIR_BUDGET_BYTES, PAIRS, WAIT_REASON, DownloadWaitEnded, PairBudgets
from forgecommand.worker_protocol import MAX_ARTIFACT_BYTES
from forgecommand.worker.executor import JobAborted, WorkerStopping
from tests import test_px11_worker_receive_bound as bound
from tests.test_px11_worker_cache import CacheWorld, FakeClient
from tests.test_px11_worker_receive_bound import CHUNK_BYTES, MIB, Sink, StdioSource, TlsSource, measured, settle, sha, wait_for

PAYLOAD = os.urandom(12 * MIB)


def setUpModule() -> None:
    bound.setUpModule()


def tearDownModule() -> None:
    bound.tearDownModule()


def tls_hold() -> int:
    return client_module.tls_download_hold(client_module.DOWNLOAD_RCVBUF_BYTES)


def stdio_hold() -> int:
    return stdio.DOWNLOAD_WINDOW_BYTES + stdio.MAX_FRAME_BYTES


class BudgetTests(unittest.TestCase):
    def test_the_constants_are_derived_from_the_pair_budget_with_the_measured_holds(self) -> None:
        self.assertEqual(MIB, PAIR_BUDGET_BYTES)
        effective = client_module.measured_receive_buffer(client_module.DOWNLOAD_RCVBUF_BYTES or 0)
        self.assertGreaterEqual(effective, client_module.DOWNLOAD_RCVBUF_BYTES or 0)
        measured("constants", pair_budget=PAIR_BUDGET_BYTES, tls_rcvbuf_requested=client_module.DOWNLOAD_RCVBUF_BYTES, tls_rcvbuf_effective=effective, controller_sndbuf_effective=client_module.measured_buffer(client_module.socket.SO_SNDBUF, client_module.CONTROLLER_SNDBUF_BYTES), tls_read=client_module.DOWNLOAD_READ_BYTES,
                 tls_record=client_module.MAX_TLS_RECORD_BYTES, tls_hold=tls_hold(), stdio_window=stdio.DOWNLOAD_WINDOW_BYTES, stdio_frame=stdio.MAX_FRAME_BYTES, stdio_hold=stdio_hold())
        sender = client_module.measured_buffer(client_module.socket.SO_SNDBUF, client_module.CONTROLLER_SNDBUF_BYTES)
        self.assertEqual(sender + effective + client_module.DOWNLOAD_READ_BYTES + client_module.MAX_TLS_RECORD_BYTES, tls_hold())
        self.assertEqual(sender, bound.SERVER_SNDBUF * 2, "the scratch server's send buffer is what the controller must set")
        self.assertEqual(client_module.CONTROLLER_SNDBUF_BYTES, bound.SERVER_SNDBUF)
        self.assertGreaterEqual(PAIR_BUDGET_BYTES // tls_hold(), 2, "at least two TLS downloads of one pair proceed at once")
        self.assertGreaterEqual(PAIR_BUDGET_BYTES // stdio_hold(), 2)
        self.assertEqual(PAIR_BUDGET_BYTES, 4 * stdio_hold(), "four stdio streams of one pair fit exactly")
        self.assertEqual(PAIR_BUDGET_BYTES, client_module.tls_download_hold(None), "no receive-buffer setting: the kernel autotunes, so the whole budget is reserved")
        for name in ("MAX_CONCURRENT_INPUT_DOWNLOADS", "DOWNLOAD_SLOTS", "DOWNLOAD_SLOT_WAIT_SECONDS"):
            self.assertFalse(hasattr(client_module, name), name + " (the worker-wide cap) is gone")
            self.assertFalse(hasattr(stdio, name), name)

    def test_the_sum_of_one_pairs_reservations_never_exceeds_the_budget_under_contention(self) -> None:
        budgets, lock = PairBudgets(), threading.Lock()
        held = {"now": 0, "peak": 0}
        failures: list[str] = []

        def work(seed: int) -> None:
            rng = random.Random(seed)
            for _ in range(40):
                amount = rng.choice((100_000, 150_000, 262_144, 262_144, 400_000, 1 << 20))
                with budgets.reserve("repo-a", amount):
                    with lock:
                        held["now"] += min(amount, budgets.limit)
                        held["peak"] = max(held["peak"], held["now"])
                        if held["now"] > budgets.limit:
                            failures.append(f"{held['now']} held")
                    time.sleep(0.0005)
                    with lock:
                        held["now"] -= min(amount, budgets.limit)
        threads = [threading.Thread(target=work, args=(seed,)) for seed in range(12)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(120)
        self.assertEqual([], failures)
        self.assertLessEqual(held["peak"], budgets.limit)
        self.assertEqual(0, held["now"])
        self.assertEqual((0, 0, 0), budgets.state("repo-a"), "the pair is dropped once nobody uses it")

    def test_a_pair_that_is_full_does_not_make_another_pair_wait(self) -> None:
        budgets = PairBudgets()
        full = budgets.reserve("repo-a", budgets.limit)
        done = threading.Event()
        threading.Thread(target=lambda: (budgets.reserve("repo-b", budgets.limit).release(), done.set()), daemon=True).start()
        self.assertTrue(done.wait(5), "repository B waited for repository A")
        full.release()

    def test_waiters_are_served_in_arrival_order_and_a_big_one_is_not_starved(self) -> None:
        budgets = PairBudgets(1000)
        first = budgets.reserve("p", 600)
        order: list[str] = []

        def waiter(name: str, amount: int) -> None:
            with budgets.reserve("p", amount):
                order.append(name)
                time.sleep(0.05)
        big = threading.Thread(target=waiter, args=("big", 900))
        big.start()
        wait_for(lambda: budgets.state("p")[1] == 1, "the big one to queue")
        small = threading.Thread(target=waiter, args=("small", 300))      # (300 would fit beside the 600 held, but the big one is ahead of it)
        small.start()
        wait_for(lambda: budgets.state("p")[1] == 2, "the small one to queue")
        time.sleep(0.2)
        self.assertEqual([], order, "the small one jumped the queue")
        first.release()
        big.join(10)
        small.join(10)
        self.assertEqual(["big", "small"], order)

    def test_a_waiter_that_gives_up_raises_a_distinct_error_with_the_plain_reason_and_leaves_the_queue(self) -> None:
        budgets = PairBudgets()
        full = budgets.reserve("p", budgets.limit)
        stop = threading.Event()
        caught: list[BaseException] = []

        def waiter() -> None:
            try:
                budgets.reserve("p", 1000, cancel=stop.is_set)
            except BaseException as exc:  # noqa: BLE001
                caught.append(exc)
        thread = threading.Thread(target=waiter)
        thread.start()
        wait_for(lambda: budgets.state("p")[1] == 1, "the waiter to queue")
        stop.set()
        thread.join(10)
        self.assertEqual(1, len(caught))
        self.assertIsInstance(caught[0], DownloadWaitEnded)
        self.assertNotIsInstance(caught[0], ControllerUnreachable)
        self.assertIn(WAIT_REASON, str(caught[0]))
        self.assertNotIn("unreachable", str(caught[0]).lower())
        self.assertEqual((budgets.limit, 0), budgets.state("p")[:2])
        full.release()
        self.assertEqual((0, 0, 0), budgets.state("p"))

    def test_a_download_without_a_repository_uses_one_shared_bounded_fallback_pair(self) -> None:
        budgets = PairBudgets()
        one = budgets.reserve(None, 800_000)
        self.assertEqual(800_000, budgets.state(None)[0])
        self.assertEqual(800_000, budgets.state(NO_REPOSITORY)[0])
        stop = threading.Event()
        stop.set()
        with self.assertRaises(DownloadWaitEnded):
            budgets.reserve(None, 800_000, cancel=stop.is_set)      # (a second unknown-repository download is held to the same single budget)
        one.release()


class TlsPairTests(unittest.TestCase):
    def client(self, source: TlsSource, *, timeout: float = 30.0) -> ControllerClient:
        assert bound.CERT_DIR is not None
        return ControllerClient("127.0.0.1", source.port, authority_path=Path(bound.CERT_DIR.name) / "cert.pem", server_name="127.0.0.1", timeout=timeout)

    def start(self, source: TlsSource, directory: Path, name: str, pair: str | None, payload: bytes, outcomes: dict[str, Any], *, cancel: Any = None) -> threading.Thread:
        client = self.client(source)

        def work() -> None:
            try:
                client.download("/input", directory / name, expected_sha256=sha(payload), expected_bytes=len(payload), max_bytes=64 * MIB, pair=pair, cancel=cancel)
                outcomes[name] = "ok"
            except (ControllerUnreachable, DownloadWaitEnded) as exc:
                outcomes[name] = exc
        thread = threading.Thread(target=work, daemon=True)
        thread.start()
        return thread

    def test_six_simultaneous_downloads_on_one_pair_paused_hold_at_most_one_mib_then_all_complete(self) -> None:
        total, fit = 6, PAIR_BUDGET_BYTES // tls_hold()
        payload = PAYLOAD[:6 * MIB]
        source, sink = TlsSource(payload), Sink()
        self.addCleanup(source.close)
        self.addCleanup(sink.release.set)
        outcomes: dict[str, Any] = {}
        with tempfile.TemporaryDirectory() as raw, patch.object(os, "fdopen", sink.fdopen):
            threads = [self.start(source, Path(raw), f"in{index}", "repo-a", payload, outcomes) for index in range(total)]
            wait_for(lambda: sink.parked == fit, "the receivers that fit to be paused")
            accepted = settle(source.total)
            ahead = accepted - sink.total()
            reserved, waiting, _peak = PAIRS.state("repo-a")
            measured("tls-six-on-one-pair", downloads=total, holding=sink.parked, waiting=waiting, reserved=reserved, accepted=accepted, written=sink.total(), accepted_ahead=ahead, hold_each=tls_hold())
            self.assertEqual(fit, source.connections)
            self.assertEqual(total - fit, waiting)
            self.assertLessEqual(reserved, PAIR_BUDGET_BYTES)
            self.assertLessEqual(ahead, PAIR_BUDGET_BYTES, "aggregate accepted-by-sender minus written exceeds the pair's 1 MiB")
            sink.release.set()
            for thread in threads:
                thread.join(120)
            self.assertEqual({f"in{index}": "ok" for index in range(total)}, outcomes)
            for index in range(total):
                self.assertEqual(sha(payload), sha((Path(raw) / f"in{index}").read_bytes()))
        self.assertEqual((0, 0, 0), PAIRS.state("repo-a"), "every reservation was released")

    def test_two_pairs_proceed_independently_while_one_pair_is_paused_and_full(self) -> None:
        fit = PAIR_BUDGET_BYTES // tls_hold()
        big, small = PAYLOAD[:6 * MIB], PAYLOAD[:512 * 1024]
        source_a, source_b, sink_a = TlsSource(big), TlsSource(small), Sink()
        self.addCleanup(sink_a.release.set)
        self.addCleanup(source_a.close)
        self.addCleanup(source_b.close)
        outcomes: dict[str, Any] = {}
        with tempfile.TemporaryDirectory() as raw:
            with patch.object(os, "fdopen", sink_a.fdopen):
                threads_a = [self.start(source_a, Path(raw), f"a{index}", "repo-a", big, outcomes) for index in range(fit + 2)]
                wait_for(lambda: sink_a.parked == fit, "pair A's downloads to be paused and the pair full")
                settle(source_a.total)
                self.assertEqual(fit + 2 - fit, PAIRS.state("repo-a")[1])
                # pair B's file is written through the real fdopen: the gate is on pair A's sink only when the name starts with "a"; B uses its own sink-free path
            sink_b = Sink()
            sink_b.release.set()
            started = time.monotonic()
            with patch.object(os, "fdopen", sink_b.fdopen):
                self.start(source_b, Path(raw), "b0", "repo-b", small, outcomes).join(60)
            elapsed = time.monotonic() - started
            measured("tls-two-pairs", pair_a_holding=sink_a.parked, pair_a_waiting=PAIRS.state("repo-a")[1], pair_b_seconds=round(elapsed, 3))
            self.assertEqual("ok", outcomes.get("b0"), outcomes)
            self.assertEqual(fit, sink_a.parked, "pair A is still paused and full while B completed")
            self.assertEqual(sha(small), sha((Path(raw) / "b0").read_bytes()))
            sink_a.release.set()
            for thread in threads_a:
                thread.join(120)
            self.assertTrue(all(outcomes[f"a{index}"] == "ok" for index in range(fit + 2)), outcomes)

    def test_no_fifth_download_stall_and_no_controller_unreachable_across_pairs_and_within_one(self) -> None:
        payload = PAYLOAD[:2 * MIB]
        source = TlsSource(payload)
        self.addCleanup(source.close)
        outcomes: dict[str, Any] = {}
        with tempfile.TemporaryDirectory() as raw:
            names = [(f"x{index}", f"repo-{index % 3}") for index in range(9)] + [(f"n{index}", None) for index in range(3)]
            threads = [self.start(source, Path(raw), name, pair, payload, outcomes) for name, pair in names]
            for thread in threads:
                thread.join(180)
        self.assertEqual({name: "ok" for name, _pair in names}, outcomes)
        self.assertFalse([value for value in outcomes.values() if isinstance(value, ControllerUnreachable)])

    def test_a_waiting_download_gives_up_with_the_plain_reason_when_told_to_and_never_opened_a_connection(self) -> None:
        fit = PAIR_BUDGET_BYTES // tls_hold()
        payload = PAYLOAD[:6 * MIB]
        source, sink = TlsSource(payload), Sink()
        self.addCleanup(source.close)
        self.addCleanup(sink.release.set)
        stop = threading.Event()
        outcomes: dict[str, Any] = {}
        with tempfile.TemporaryDirectory() as raw, patch.object(os, "fdopen", sink.fdopen):
            holders = [self.start(source, Path(raw), f"h{index}", "repo-a", payload, outcomes) for index in range(fit)]
            wait_for(lambda: sink.parked == fit, "the holders to be paused")
            waiter = self.start(source, Path(raw), "w", "repo-a", payload, outcomes, cancel=stop.is_set)
            wait_for(lambda: PAIRS.state("repo-a")[1] == 1, "the waiter to queue")
            stop.set()
            waiter.join(10)
            error = outcomes["w"]
            self.assertIsInstance(error, DownloadWaitEnded)
            self.assertNotIsInstance(error, ControllerUnreachable)
            self.assertIn(WAIT_REASON, str(error))
            self.assertEqual(fit, source.connections, "the waiter never connected")
            self.assertFalse((Path(raw) / "w").exists())
            sink.release.set()
            for thread in holders:
                thread.join(120)
            self.assertTrue(all(outcomes[f"h{index}"] == "ok" for index in range(fit)))


class StdioPairTests(unittest.TestCase):
    PAYLOAD = PAYLOAD

    def start(self, client: stdio.StdioClient, directory: Path, name: str, pair: str | None, payload: bytes, outcomes: dict[str, Any], *, cancel: Any = None) -> threading.Thread:
        def work() -> None:
            try:
                client.download("/input", directory / name, expected_sha256=sha(payload), expected_bytes=len(payload), max_bytes=64 * MIB, pair=pair, cancel=cancel)
                outcomes[name] = "ok"
            except (ControllerUnreachable, DownloadWaitEnded) as exc:
                outcomes[name] = exc
        thread = threading.Thread(target=work, daemon=True)
        thread.start()
        return thread

    def test_six_simultaneous_downloads_on_one_pair_paused_hold_at_most_one_mib_then_all_complete(self) -> None:
        total, fit = 6, PAIR_BUDGET_BYTES // stdio_hold()
        payload = self.PAYLOAD[:4 * MIB]
        source = StdioSource(payload, confirm=stdio.DOWNLOAD_WINDOW_BYTES, credit=stdio.DOWNLOAD_WINDOW_BYTES)
        self.addCleanup(source.close)
        client, sink = source.client(), Sink()
        self.addCleanup(sink.release.set)
        outcomes: dict[str, Any] = {}
        with tempfile.TemporaryDirectory() as raw, patch.object(os, "fdopen", sink.fdopen):
            threads = [self.start(client, Path(raw), f"in{index}", "repo-a", payload, outcomes) for index in range(total)]
            wait_for(lambda: sink.parked == fit, "the receivers that fit to be paused")
            accepted = settle(source.counter.total)
            ahead = accepted - sink.total()
            reserved, waiting, _peak = PAIRS.state("repo-a")
            measured("stdio-six-on-one-pair", downloads=total, holding=sink.parked, waiting=waiting, reserved=reserved, accepted=accepted, written=sink.total(), accepted_ahead=ahead, hold_each=stdio_hold(),
                     window=stdio.DOWNLOAD_WINDOW_BYTES)
            self.assertEqual(fit, source.requested, "a download that could not reserve sent its request")
            self.assertEqual(total - fit, waiting)
            self.assertLessEqual(ahead, PAIR_BUDGET_BYTES, "aggregate accepted-by-sender minus written exceeds the pair's 1 MiB")
            self.assertLessEqual(ahead, fit * (stdio.DOWNLOAD_WINDOW_BYTES + CHUNK_BYTES))
            sink.release.set()
            for thread in threads:
                thread.join(120)
            self.assertEqual({f"in{index}": "ok" for index in range(total)}, outcomes)
            for index in range(total):
                self.assertEqual(sha(payload), sha((Path(raw) / f"in{index}").read_bytes()))

    def test_two_pairs_proceed_independently_while_one_pair_is_paused_and_full(self) -> None:
        fit = PAIR_BUDGET_BYTES // stdio_hold()
        payload = self.PAYLOAD[:4 * MIB]
        source = StdioSource(payload, confirm=stdio.DOWNLOAD_WINDOW_BYTES, credit=stdio.DOWNLOAD_WINDOW_BYTES)
        self.addCleanup(source.close)
        client, sink = source.client(), Sink()
        self.addCleanup(sink.release.set)
        outcomes: dict[str, Any] = {}
        with tempfile.TemporaryDirectory() as raw:
            with patch.object(os, "fdopen", sink.fdopen):
                threads_a = [self.start(client, Path(raw), f"a{index}", "repo-a", payload, outcomes) for index in range(fit + 2)]
                wait_for(lambda: sink.parked == fit, "pair A's downloads to be paused and the pair full")
                settle(source.counter.total)
            gate_b = Sink()
            gate_b.release.set()
            started = time.monotonic()
            with patch.object(os, "fdopen", gate_b.fdopen):
                self.start(client, Path(raw), "b0", "repo-b", payload, outcomes).join(60)
            elapsed = time.monotonic() - started
            measured("stdio-two-pairs", pair_a_holding=sink.parked, pair_a_waiting=PAIRS.state("repo-a")[1], pair_b_seconds=round(elapsed, 3))
            self.assertEqual("ok", outcomes.get("b0"), outcomes)
            self.assertEqual(fit, sink.parked, "pair A is still paused and full while B completed")
            sink.release.set()
            for thread in threads_a:
                thread.join(120)
            self.assertTrue(all(outcomes[f"a{index}"] == "ok" for index in range(fit + 2)), outcomes)

    def test_no_fifth_download_stall_and_no_controller_unreachable(self) -> None:
        payload = self.PAYLOAD[:1 * MIB]
        source = StdioSource(payload, confirm=stdio.DOWNLOAD_WINDOW_BYTES, credit=stdio.DOWNLOAD_WINDOW_BYTES)
        self.addCleanup(source.close)
        client = source.client()
        outcomes: dict[str, Any] = {}
        with tempfile.TemporaryDirectory() as raw:
            names = [(f"x{index}", f"repo-{index % 3}") for index in range(9)] + [(f"n{index}", None) for index in range(3)]
            threads = [self.start(client, Path(raw), name, pair, payload, outcomes) for name, pair in names]
            for thread in threads:
                thread.join(180)
        self.assertEqual({name: "ok" for name, _pair in names}, outcomes)

    def test_a_controller_that_did_not_confirm_the_small_window_holds_the_whole_pair_budget_and_still_works(self) -> None:
        """The seam: the 4 MiB credit cannot be reserved in 1 MiB, so such a download takes the pair's whole budget (its own pair serialises; the bound is not in force until Lane B honours the window)."""
        payload = self.PAYLOAD[:1 * MIB]
        source = StdioSource(payload, confirm=None, credit=stdio.WINDOW_BYTES)
        self.addCleanup(source.close)
        client = source.client()
        self.assertIsNone(client.download_window)
        outcomes: dict[str, Any] = {}
        with tempfile.TemporaryDirectory() as raw, patch.object(PAIRS, "reserve", wraps=PAIRS.reserve) as spy:
            threads = [self.start(client, Path(raw), f"in{index}", "repo-a", payload, outcomes) for index in range(3)]
            for thread in threads:
                thread.join(120)
        self.assertEqual({f"in{index}": "ok" for index in range(3)}, outcomes)
        self.assertEqual([PAIR_BUDGET_BYTES] * 3, [call.args[1] for call in spy.call_args_list])

    def test_a_waiting_download_gives_up_with_the_plain_reason_when_told_to_and_never_sent_its_request(self) -> None:
        fit = PAIR_BUDGET_BYTES // stdio_hold()
        payload = self.PAYLOAD[:4 * MIB]
        source = StdioSource(payload, confirm=stdio.DOWNLOAD_WINDOW_BYTES, credit=stdio.DOWNLOAD_WINDOW_BYTES)
        self.addCleanup(source.close)
        client, sink = source.client(), Sink()
        self.addCleanup(sink.release.set)
        stop = threading.Event()
        outcomes: dict[str, Any] = {}
        with tempfile.TemporaryDirectory() as raw, patch.object(os, "fdopen", sink.fdopen):
            holders = [self.start(client, Path(raw), f"h{index}", "repo-a", payload, outcomes) for index in range(fit)]
            wait_for(lambda: sink.parked == fit, "the holders to be paused")
            waiter = self.start(client, Path(raw), "w", "repo-a", payload, outcomes, cancel=stop.is_set)
            wait_for(lambda: PAIRS.state("repo-a")[1] == 1, "the waiter to queue")
            stop.set()
            waiter.join(10)
            error = outcomes["w"]
            self.assertIsInstance(error, DownloadWaitEnded)
            self.assertNotIsInstance(error, ControllerUnreachable)
            self.assertIn(WAIT_REASON, str(error))
            self.assertEqual(fit, source.requested)
            sink.release.set()
            for thread in holders:
                thread.join(120)
            self.assertTrue(all(outcomes[f"h{index}"] == "ok" for index in range(fit)))


class WorkerReceiveBoundTests(unittest.TestCase):
    """PX-R2 R-S4 (Sol re-review S4): a job's packet is fetched under the job's own key, so the worker-side aggregate of one repository is the pair budget PLUS one packet credit per running
    job.  The exact bound is MAX_CONCURRENCY x PACKET_CREDIT_BYTES + PAIR_BUDGET_BYTES; these tests pin the numbers and drive that many same-repository packet downloads at once."""

    def test_the_bound_is_the_named_formula_with_the_named_numbers(self) -> None:
        self.assertEqual(MIB, download_budget.PACKET_CAP_BYTES)
        self.assertEqual(MAX_ARTIFACT_BYTES["packet"], download_budget.PACKET_CAP_BYTES)
        self.assertEqual(stdio_hold(), download_budget.PACKET_CREDIT_BYTES, "the packet credit is the stdio window plus one frame")
        self.assertEqual(min(stdio.DOWNLOAD_WINDOW_BYTES, download_budget.PACKET_CAP_BYTES) + stdio.MAX_FRAME_BYTES, download_budget.PACKET_CREDIT_BYTES, "a packet at the cap reserves one credit")
        self.assertLessEqual(tls_hold(), download_budget.PACKET_CREDIT_BYTES, "a TLS packet download holds no more than the credit")
        self.assertEqual(64, config_module.MAX_CONCURRENCY)
        self.assertEqual(64 * 256 * 1024 + MIB, download_budget.WORKER_RECEIVE_BOUND_BYTES)
        self.assertEqual(17 * MIB, download_budget.WORKER_RECEIVE_BOUND_BYTES)
        self.assertEqual(MIB + 256 * 1024, download_budget.receive_bound_bytes(1))
        with self.assertRaisesRegex(ConfigurationError, "concurrency must be between 1 and 64", msg="a worker cannot run more jobs than the bound counts"):
            config_module.config_from_body(Path("/nonexistent"), Path("/nonexistent/worker.json"), {"schema_version": config_module.SCHEMA_VERSION, "concurrency": 65})

    def test_the_maximum_number_of_same_repository_packet_downloads_paused_never_exceed_the_bound(self) -> None:
        jobs = config_module.MAX_CONCURRENCY
        baseline = threading.active_count()
        bound_bytes = download_budget.receive_bound_bytes(jobs)
        packet = PAYLOAD[:download_budget.PACKET_CAP_BYTES]
        bundle = PAYLOAD[:4 * MIB]
        packets = StdioSource(packet, confirm=stdio.DOWNLOAD_WINDOW_BYTES, credit=stdio.DOWNLOAD_WINDOW_BYTES)
        bundles = StdioSource(bundle, confirm=stdio.DOWNLOAD_WINDOW_BYTES, credit=stdio.DOWNLOAD_WINDOW_BYTES)
        self.addCleanup(packets.close)
        self.addCleanup(bundles.close)
        packet_client, bundle_client, sink = packets.client(), bundles.client(), Sink()
        self.addCleanup(sink.release.set)
        outcomes: dict[str, Any] = {}

        def start(client: stdio.StdioClient, directory: Path, name: str, pair: object, payload: bytes) -> threading.Thread:
            def work() -> None:
                try:
                    client.download("/input", directory / name, expected_sha256=sha(payload), expected_bytes=len(payload), max_bytes=64 * MIB, pair=pair)
                    outcomes[name] = "ok"
                except (ControllerUnreachable, DownloadWaitEnded) as exc:
                    outcomes[name] = exc
            thread = threading.Thread(target=work, daemon=True)
            thread.start()
            return thread
        keys = [("job-packet", f"job-{index}") for index in range(jobs)]
        fit = PAIR_BUDGET_BYTES // stdio_hold()
        with tempfile.TemporaryDirectory() as raw, patch.object(os, "fdopen", sink.fdopen):
            threads = [start(packet_client, Path(raw), f"packet{index}", key, packet) for index, key in enumerate(keys)]      # (every running job fetching its packet of repository A)
            threads += [start(bundle_client, Path(raw), f"bundle{index}", "repo-a", bundle) for index in range(fit + 2)]      # (and repository A's pair full of bundle downloads)
            wait_for(lambda: sink.parked == jobs + fit, "every packet and the pair's bundles to be paused", 120.0)
            accepted = settle(lambda: packets.counter.total() + bundles.counter.total())
            ahead = accepted - sink.total()
            reserved = sum(PAIRS.state(key)[0] for key in keys) + PAIRS.state("repo-a")[0]
            measured("r-s4-max-concurrency", jobs=jobs, packet_credit=download_budget.PACKET_CREDIT_BYTES, pair_budget=PAIR_BUDGET_BYTES, bound=bound_bytes, reserved=reserved, accepted_ahead=ahead,
                     bundle_waiting=PAIRS.state("repo-a")[1])
            self.assertLessEqual(reserved, bound_bytes, "the reservations of one repository exceed the formula")
            self.assertEqual(bound_bytes, reserved, "at the maximum concurrency every packet holds one credit and the pair is full: the formula is exact, not loose")
            self.assertLessEqual(ahead, bound_bytes, "aggregate accepted-by-sender minus written for one repository exceeds MAX_CONCURRENCY x packet credit + 1 MiB")
            self.assertEqual(2, PAIRS.state("repo-a")[1], "the pair's own bound still makes the extra bundle downloads wait")
            sink.release.set()
            for thread in threads:
                thread.join(120)
            self.assertEqual({**{f"packet{index}": "ok" for index in range(jobs)}, **{f"bundle{index}": "ok" for index in range(fit + 2)}}, outcomes)
            self.assertEqual(sha(packet), sha((Path(raw) / "packet0").read_bytes()))
        packets.close()
        bundles.close()
        deadline = time.monotonic() + 20      # (the two sources' threads end before the next test, so none is left writing at interpreter shutdown)
        while threading.active_count() > baseline and time.monotonic() < deadline:
            time.sleep(0.05)


class RecordingClient(FakeClient):
    def __init__(self) -> None:
        super().__init__()
        self.pairs: list[tuple[str, str | None]] = []
        self.cancels: list[Any] = []
        self.wait_on: str | None = None

    def download(self, path: str, target: Path, *, expected_sha256: str, expected_bytes: int, max_bytes: int, pair: str | None = None, cancel: Any = None) -> None:
        name = path.rsplit("/", 1)[1]
        self.pairs.append((name, pair))
        self.cancels.append(cancel)
        if name == self.wait_on:
            raise DownloadWaitEnded()
        super().download(path, target, expected_sha256=expected_sha256, expected_bytes=expected_bytes, max_bytes=max_bytes, pair=pair, cancel=cancel)


class ExecutorTests(CacheWorld):
    def setUp(self) -> None:
        super().setUp()
        self.recording = RecordingClient()
        self.client = self.recording      # type: ignore[assignment]

    def make_job(self, repository_id: str = "repo-7") -> Any:
        source = self.project()
        base = source.commit()
        job = self.job(source.bundle(base, self.base / "x.bundle"), base, repository_id=repository_id, client=self.recording)
        (job.directory / "inputs").mkdir(parents=True, exist_ok=True)
        return job

    def test_the_executor_passes_the_repository_id_once_the_packet_is_fetched_and_the_job_key_for_the_packet(self) -> None:
        job = self.make_job()
        job.download_inputs(self.recording)
        self.assertEqual([("packet", ("job-packet", job.job_id)), ("bundle", "repo-7")], self.recording.pairs, "the packet is what names the repository, so it is fetched under the job's own key (FC-PX-11 S3)")
        self.assertTrue(all(callable(cancel) for cancel in self.recording.cancels))

    def test_a_download_that_gives_up_waiting_aborts_the_job_with_the_plain_reason_never_controller_unreachable(self) -> None:
        job = self.make_job()
        self.recording.wait_on = "bundle"
        with self.assertRaises(JobAborted) as caught:
            job.download_inputs(self.recording)
        message = str(caught.exception)
        self.assertIn(WAIT_REASON, message)
        self.assertNotIn("unreachable", message.lower())
        self.assertNotIn("could not be fetched", message)
        self.assertEqual(0, job.transfers)

    def test_when_the_worker_is_stopping_the_wait_ends_as_a_stop_of_the_worker(self) -> None:
        job = self.make_job()
        self.recording.wait_on = "packet"
        self.runner.stopping.set()
        with self.assertRaises(WorkerStopping):
            job.download_inputs(self.recording)

    def test_the_cancel_callable_follows_the_job_stop_and_the_worker_stop(self) -> None:
        job = self.make_job()
        self.assertFalse(job.stop_waiting())
        job.stop_requested.set()
        self.assertTrue(job.stop_waiting())
        job.stop_requested.clear()
        self.runner.stopping.set()
        self.assertTrue(job.stop_waiting())


if __name__ == "__main__":
    unittest.main()
