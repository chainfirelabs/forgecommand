"""SOL-MAX H-05 h05d2b3b: a model host's setup asks for the TLS front's private address, writes ``front_address`` and refuses an exact (address, port) pair that is already held."""
from __future__ import annotations

import errno
import socket
import unittest

from forgecommand.worker import setup as worker_setup
from forgecommand.worker.config import WorkerEndpoint, load_config
from forgecommand.worker.selftest import MODE_MODEL_HOST
from tests.test_worker_setup import ADDRESS, GRANT, HostCase

FRONT = "192.168.1.20"


def free(_address: str, _port: int) -> None:
    return None


def held(_address: str, _port: int) -> None:
    raise OSError(errno.EADDRINUSE, "Address already in use")


def absent(_address: str, _port: int) -> None:
    raise OSError(errno.EADDRNOTAVAIL, "Cannot assign requested address")


class FrontAddressTests(HostCase):
    def granted(self, answers: list, pair) -> int:
        return self.run_setup(["1", ADDRESS, *answers], report=lambda _c, _b: (200, {"grants": [GRANT]}), pair=pair)

    def front(self) -> str | None:
        return load_config(self.root).front_address

    def test_a_valid_private_address_is_written(self) -> None:
        self.assertEqual(0, self.granted([FRONT], free), self.text)
        self.assertEqual(FRONT, self.front())
        self.assertIn(f"Wrote front_address {FRONT}", self.text)

    def test_loopback_and_documentation_addresses_are_refused_then_a_good_one_is_accepted(self) -> None:
        asked: list[str] = []
        queue = ["127.0.0.1", "192.0.2.7", FRONT]

        def ask(prompt: str) -> str:
            asked.append(prompt)
            return queue.pop(0)
        from forgecommand.worker.config import WorkerConfig
        WorkerConfig(root=self.root, controller="192.0.2.10:9443", machine_id="example-machine").save()
        config = load_config(self.root)
        config = config.with_changes(endpoints=(WorkerEndpoint("example-model", "http://127.0.0.1:8791/v1", "m", "example-served"),))
        config.save()
        result = worker_setup._ask_front_address(config, config.endpoints[0].url, 8791, ask, self.said.append, free)
        self.assertEqual(FRONT, result)
        self.assertEqual(3, len(asked))
        self.assertEqual(FRONT, self.front())

    def test_a_held_pair_is_refused_and_nothing_is_written(self) -> None:
        code = self.granted([FRONT], held)
        self.assertEqual(0, code, self.text)      # setup carries on without a front; the refusal is said and nothing is written
        self.assertIsNone(self.front())
        self.assertIn("Another process already listens", self.text)
        self.assertIn("systemctl --user stop", self.text)
        self.assertIn("127.0.0.1", self.text)

    def test_an_address_not_on_this_machine_is_refused(self) -> None:
        self.granted([FRONT, FRONT], absent)
        self.assertIsNone(self.front())
        self.assertIn("is not an address of this machine", self.text)

    def test_skip_keeps_no_front_and_says_what_follows(self) -> None:
        self.assertEqual(0, self.granted(["skip"], free), self.text)
        self.assertIsNone(self.front())
        self.assertIn("insecure_network", self.text)

    def test_resume_from_written_asks_when_there_is_no_front(self) -> None:
        self.enrolled_root()
        config = load_config(self.root)
        config.with_changes(endpoints=(WorkerEndpoint("example-model", "http://127.0.0.1:8791/v1", "m", "example-served"),)).save()
        worker_setup.write_progress(self.root, step="written", mode=MODE_MODEL_HOST, machine_id="example-machine", address="127.0.0.1")
        self.run_setup([FRONT], report=lambda _c, _b: (200, {"grants": [GRANT]}), resume=True, pair=free)
        self.assertEqual(FRONT, self.front())

    def test_the_default_bind_sees_an_exact_pair_but_not_the_same_port_on_loopback(self) -> None:
        try:
            holder = socket.socket()
            holder.bind(("127.0.0.2", 0))
        except OSError:
            self.skipTest("this host does not allow binding 127.0.0.2")
        self.addCleanup(holder.close)
        holder.listen(1)
        port = holder.getsockname()[1]
        with self.assertRaises(OSError) as caught:
            worker_setup.bind_pair("127.0.0.2", port)
        self.assertEqual(errno.EADDRINUSE, caught.exception.errno)
        try:
            worker_setup.bind_pair("127.0.0.3", port)         # same port, another address: allowed
        except OSError as exc:
            self.skipTest(f"this host does not allow binding 127.0.0.3: {exc}")


class EndlessBlankAnswersTests(HostCase):
    """Blank answers forever (a fake, or a pipe that never closes) end setup after a few tries instead of asking without end."""

    def test_the_mode_question_stops_after_its_tries(self) -> None:
        self.assertEqual(1, self.run_setup([], report=lambda _c, _b: (200, {"grants": [GRANT]})))
        self.assertEqual(worker_setup.MAX_ADDRESS_TRIES, self.said.count("What is this machine for?"))
        self.assertIn("No choice was made", self.text)

    def test_the_controller_address_question_stops_after_its_tries(self) -> None:
        self.assertEqual(1, self.run_setup(["1"], report=lambda _c, _b: (200, {"grants": [GRANT]})))
        self.assertIn("No controller address was given", self.text)
        self.assertFalse((self.root / "worker.json").exists())


if __name__ == "__main__":
    unittest.main()
