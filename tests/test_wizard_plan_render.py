"""FC-47h2: the wizard's plan screens show one field per line: no JSON and no digest."""
from __future__ import annotations

import json
import re
import unittest

from forgecommand import setup_wizard_steps as steps

DIGEST = "a1" * 32
ENTRY = {"endpoint_id": "model-server-1", "url": "http://192.0.2.10:8080", "served_model_id": "a-local-model", "model_roles": ["implementation"],
         "context_capacity": 262144, "max_output_tokens": 8192, "supports_developer_role": False, "catalog_digest": DIGEST}


class _Context:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def say(self, text: str) -> None:
        self.lines.append("  " + text)


def render(plan: dict[str, object]) -> str:
    context = _Context()
    steps._show_plan(context, plan)  # type: ignore[arg-type]
    return "\n".join(context.lines)


class PlanRenderTests(unittest.TestCase):
    def assert_plain(self, text: str) -> None:
        self.assertNotRegex(text, r"[{}\[\]]", text)
        self.assertNotIn('"', text)
        self.assertIsNone(re.search(r"[0-9a-f]{64}", text), text)

    def test_a_first_endpoint_has_the_mock_up_shape(self) -> None:
        text = render({"changes": {"inference_endpoints": {"before": None, "after": {"endpoints": [ENTRY]}},
                                   "inference_primary_endpoint_id": {"before": None, "after": "model-server-1"}},
                       "recorded_as_unobserved": ["provider", "build", "harness"]})
        for row in ("  Changes to config/controller.json", "    + endpoint  model-server-1", "        address ", "        model ", "        context         262144 tokens",
                    "  Recorded later, when first seen: provider, build, harness"):
            self.assertIn(row, text)
        self.assertRegex(text, r"address\s+http://192\.0\.2\.10:8080\n")
        self.assertRegex(text, r"model\s+a-local-model\n")
        self.assertRegex(text, r"context\s+262144 tokens\n")
        self.assert_plain(text)

    def test_an_added_second_endpoint_counts_the_others(self) -> None:
        after = f"2 endpoint(s), adding {json.dumps(ENTRY, sort_keys=True)}"
        text = render({"changes": {"inference_endpoints.endpoints": {"before": "1 endpoint(s)", "after": after}}})
        self.assertIn("    + endpoint  model-server-1", text)
        self.assertIn("    unchanged: 1 other endpoint", text)
        self.assert_plain(text)

    def test_a_changed_key_has_was_and_now_lines_and_a_mapping_is_nested(self) -> None:
        text = render({"changes": {"inference_network_policy": {"before": {"mode": "local", "allowed": ["127.0.0.1"], "digest": DIGEST},
                                                                  "after": {"mode": "private", "allowed": ["127.0.0.1", "192.0.2.10"]}}}})
        self.assertIn("    ~ inference_network_policy", text)
        self.assertRegex(text, r"\n\s+was\n\s+mode\s+local\n\s+allowed\s+127\.0\.0\.1\n\s+digest\s+\(a digest")
        self.assertRegex(text, r"\n\s+now\n\s+mode\s+private\n\s+allowed\s+127\.0\.0\.1, 192\.0\.2\.10")
        self.assert_plain(text)

    def test_a_removed_endpoint_and_a_changed_endpoint(self) -> None:
        changed = {**ENTRY, "context_capacity": 65536}
        text = render({"changes": {"inference_endpoints": {"before": {"endpoints": [ENTRY, {**ENTRY, "endpoint_id": "gone"}]}, "after": {"endpoints": [changed]}}}})
        self.assertIn("    - endpoint  gone", text)
        self.assertIn("    ~ endpoint  model-server-1", text)
        self.assertRegex(text, r"context capacity\n\s+was\s+262144\n\s+now\s+65536")
        self.assert_plain(text)

    def test_a_key_removed_and_deep_values_are_bounded(self) -> None:
        deep: object = "x"
        for _ in range(8):
            deep = {"k": deep}
        text = render({"changes": {"gone_key": {"before": "x", "after": None}, "deep": {"before": None, "after": deep}}})
        self.assertIn("    - gone_key", text)
        self.assertIn("(more, not shown)", text)
        self.assert_plain(text)


LONG_PATH = "/srv/example/" + "s" * 320
OTHER_PATH = "/srv/example/" + "t" * 320


class WholeAddressTests(unittest.TestCase):
    def test_a_long_endpoint_address_prints_whole(self) -> None:
        url = "http://192.0.2.10:8080/" + "w" * 320
        text = render({"changes": {"inference_endpoints": {"before": None, "after": {"endpoints": [{**ENTRY, "url": url}]}}}})
        self.assertIn(url + "\n", text + "\n")
        self.assertNotIn("...", text)

    def test_a_changed_path_key_prints_was_and_now_whole(self) -> None:
        text = render({"changes": {"project_root_path": {"before": LONG_PATH, "after": OTHER_PATH}}})
        self.assertRegex(text, r"was\s+" + re.escape(LONG_PATH) + r"\n")
        self.assertRegex(text, r"now\s+" + re.escape(OTHER_PATH) + r"(\n|$)")
        self.assertNotIn("...", text)

    def test_prose_over_the_bound_is_still_cut(self) -> None:
        note = "word " * 80
        text = render({"changes": {"note": {"before": None, "after": note}}})
        self.assertIn("...", text)
        self.assertNotIn(note.strip(), text)

    def test_a_value_with_a_line_break_stays_on_its_own_line(self) -> None:
        fake = "+ endpoint  imitation-line"
        for breaker in ("\n", "\t", " ", " ", "\x85", "\r\n"):
            with self.subTest(breaker=repr(breaker)):
                path = f"/srv/example/first{breaker}    {fake}"
                url = f"http://192.0.2.10:8080/{breaker}{fake}"
                note = f"short note{breaker}    {fake}"
                text = render({"changes": {"project_root_path": {"before": path, "after": path + "2"},
                                           "inference_endpoints": {"before": None, "after": {"endpoints": [{**ENTRY, "url": url}]}},
                                           "note": {"before": None, "after": note}}})
                for row in text.splitlines():
                    self.assertFalse(row.lstrip().startswith("+ endpoint  imitation"), text)
                self.assertEqual(len(text.splitlines()), len(render({"changes": {"project_root_path": {"before": "a", "after": "b"},
                                                                         "inference_endpoints": {"before": None, "after": {"endpoints": [ENTRY]}},
                                                                         "note": {"before": None, "after": "n"}}}).splitlines()), text)
                self.assertIn("first", text)
                self.assertIn(fake, text)

    def test_a_path_with_control_characters_is_cleaned_and_whole(self) -> None:
        dirty = "/srv/example/\x1b[31m" + "s" * 320 + "\r\x07next"
        text = render({"changes": {"project_root_path": {"before": None, "after": dirty}}})
        for bad in ("\x1b", "\r", "\x07"):
            self.assertNotIn(bad, text)
        self.assertEqual(len(text.splitlines()), 3, text)
        self.assertIn("s" * 320, text)
        self.assertNotIn("...", text)


if __name__ == "__main__":
    unittest.main()
