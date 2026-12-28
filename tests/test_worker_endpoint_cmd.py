"""``forgecommand-worker endpoint list|add|remove``: plan, digest, confirm, refusals, backup and restore, with a fake model-server fetcher (no network)."""
from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from forgecommand.errors import ConfigurationError
from forgecommand.worker import endpoints_cmd
from forgecommand.worker.config import MAX_ENDPOINTS, WorkerConfig, WorkerEndpoint, load_config
from forgecommand.worker.main import build_parser

URL = "http://model-server-1.example.test:8000/v1"
ARGS = ["endpoint", "add", "model-server-1", "--url", URL, "--model-identity", "example/model-a", "--served-model-id", "model-a"]


def serving(*ids: str):
    def fetch(_url: str) -> list[str]:
        return list(ids)
    return fetch


def down(_url: str) -> list[str]:
    raise OSError("Connection refused")


class EndpointCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        WorkerConfig(root=self.root, controller="worker.example.test:9443", machine_id="example-machine").save()

    def parse(self, words: list[str]):
        return build_parser().parse_args(["--root", str(self.root), *words])

    def change(self, words: list[str], fetch=serving("model-a"), euid=lambda: 1000) -> tuple[int, str]:
        lines: list[str] = []
        code = endpoints_cmd.run_change(self.parse(words), fetch=fetch, euid=euid, say=lines.append)
        return code, "\n".join(lines)

    def digest(self, words: list[str]) -> str:
        return endpoints_cmd._digest(endpoints_cmd.make_plan(self.root, self.parse(words), fetch=serving("model-a"))[0])

    def add_one(self) -> None:
        self.assertEqual(0, self.change([*ARGS, "--confirm", self.digest(ARGS)])[0])


class AddTests(EndpointCase):
    def test_plan_changes_nothing_and_exits_4(self) -> None:
        before = (self.root / "worker.json").read_bytes()
        code, text = self.change(ARGS)
        self.assertEqual(4, code)
        self.assertEqual(before, (self.root / "worker.json").read_bytes())
        self.assertIn("--confirm " + self.digest(ARGS), text)
        self.assertIn("after:  model-server-1", text)

    def test_confirm_writes_endpoint_keeps_mode_and_records_copy(self) -> None:
        self.add_one()
        config = load_config(self.root)
        self.assertEqual(("model-server-1", URL, "example/model-a", "model-a"), tuple(getattr(config.endpoints[0], k) for k in ("name", "url", "model_identity", "served_model_id")))
        self.assertEqual(0o600, (self.root / "worker.json").stat().st_mode & 0o777)
        folders = list((self.root / endpoints_cmd.RECORDS_FOLDER).iterdir())
        self.assertEqual(1, len(folders))
        self.assertEqual(json.loads((folders[0] / "worker.json").read_text())["endpoints"], [])

    def test_wrong_digest_is_refused_and_writes_nothing(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, "not for the present plan"):
            self.change([*ARGS, "--confirm", "0" * 64])
        self.assertEqual((), load_config(self.root).endpoints)

    def test_digest_for_other_values_is_refused(self) -> None:
        digest = self.digest(ARGS)
        with self.assertRaisesRegex(ConfigurationError, "not for the present plan"):
            self.change([*ARGS, "--max-output-tokens", "100", "--confirm", digest])

    def test_duplicate_name_is_refused_with_remove_hint(self) -> None:
        self.add_one()
        with self.assertRaisesRegex(ConfigurationError, "remove it first"):
            self.change(ARGS)

    def test_beyond_max_is_refused(self) -> None:
        config = load_config(self.root)
        config.with_changes(endpoints=tuple(WorkerEndpoint(f"e{n}", URL, "m", "s") for n in range(MAX_ENDPOINTS))).save()
        with self.assertRaisesRegex(ConfigurationError, "the most a worker records"):
            self.change(ARGS)

    def test_unreachable_server_is_refused(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, "did not answer.*Connection refused"):
            self.change(ARGS, fetch=down)
        self.assertEqual((), load_config(self.root).endpoints)

    def test_served_model_not_listed_is_refused(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, "does not list 'model-a'.*other-model"):
            self.change(ARGS, fetch=serving("other-model"))

    def test_bad_values_are_refused_and_identity_help_names_the_controller_command(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, "forgecommand capabilities"):
            self.change(["endpoint", "add", "e", "--url", URL, "--model-identity", " ", "--served-model-id", "model-a"])
        with self.assertRaisesRegex(ConfigurationError, "endpoint name"):
            self.change(["endpoint", "add", "bad name", "--url", URL, "--model-identity", "m", "--served-model-id", "model-a"])
        with self.assertRaisesRegex(ConfigurationError, "must look like http"):
            self.change(["endpoint", "add", "e", "--url", "ftp://x", "--model-identity", "m", "--served-model-id", "model-a"])

    def test_root_is_refused(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, "running as root"):
            self.change(ARGS, euid=lambda: 0)

    def test_failed_readback_restores_the_previous_file(self) -> None:
        before = (self.root / "worker.json").read_bytes()

        def failing(_root: Path) -> None:
            raise ValueError("broken")
        with self.assertRaisesRegex(ConfigurationError, "previous one was put back"):
            endpoints_cmd.run_change(self.parse([*ARGS, "--confirm", self.digest(ARGS)]), fetch=serving("model-a"), verify=failing, euid=lambda: 1000, say=lambda _l: None)
        self.assertEqual(before, (self.root / "worker.json").read_bytes())

    def test_existing_endpoint_extras_survive(self) -> None:
        extra = {"name": "kept", "url": URL, "model_identity": "m", "served_model_id": "s", "supports_developer_role": True}
        body = json.loads((self.root / "worker.json").read_text())
        body["endpoints"] = [extra]
        (self.root / "worker.json").write_text(json.dumps(body))
        self.add_one()
        self.assertTrue(load_config(self.root).endpoints[0].supports_developer_role)

    def test_missing_configuration_is_refused(self) -> None:
        (self.root / "worker.json").unlink()
        with self.assertRaisesRegex(ConfigurationError, "no configuration yet"):
            self.change(ARGS)


class RemoveListTests(EndpointCase):
    def test_remove_plan_then_confirm(self) -> None:
        self.add_one()
        words = ["endpoint", "remove", "model-server-1"]
        self.assertEqual(4, self.change(words)[0])
        self.assertEqual(1, len(load_config(self.root).endpoints))
        self.assertEqual(0, self.change([*words, "--confirm", self.digest(words)])[0])
        self.assertEqual((), load_config(self.root).endpoints)

    def test_remove_unknown_is_refused(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, "no endpoint called nope"):
            self.change(["endpoint", "remove", "nope"])

    def test_list_json_and_text(self) -> None:
        self.add_one()
        lines: list[str] = []
        endpoints_cmd.run_list(self.parse(["endpoint", "list", "--json"]), say=lines.append)
        item = json.loads(lines[0])["endpoints"][0]
        self.assertEqual(("model-server-1", URL, "example/model-a", "model-a", 65536, 8192),
                         tuple(item[k] for k in ("name", "url", "model_identity", "served_model_id", "context_capacity", "max_output_tokens")))
        lines.clear()
        endpoints_cmd.run_list(self.parse(["endpoint", "list"]), say=lines.append)
        self.assertIn("example/model-a", "\n".join(lines))

    def test_list_empty_says_how_to_add(self) -> None:
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            self.assertEqual(0, endpoints_cmd.run_endpoint(self.parse(["endpoint", "list"])))
        self.assertIn("endpoint add", buffer.getvalue())


if __name__ == "__main__":
    unittest.main()
