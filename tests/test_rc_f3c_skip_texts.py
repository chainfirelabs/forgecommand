"""RC-F3c: the skip texts of the two kind proofs name their cause, so a reader of a skipped run knows what to supply.

The S5 proof can also skip because the kind node cannot run pods with their own user namespace.  That is a limit of the proof's cluster, not of the product, and its text has to say so.
"""
from __future__ import annotations

import unittest

from tests import test_rc_f3_pod_proof as f3
from tests import test_rc_s5_skills_pod_proof as s5


class SkipTextTests(unittest.TestCase):
    def test_the_s5_text_names_each_missing_thing(self) -> None:
        text = s5.kind_skip_reason()
        for word in ("FORGECOMMAND_KIND_TESTS", "FORGECOMMAND_KIND_IMAGE", "user namespace"):
            self.assertIn(word, text)
        self.assertEqual(text, s5.KIND_SKIP_REASON)

    def test_the_s5_node_limit_text_says_it_is_the_proof_not_the_product(self) -> None:
        text = s5.NODE_LIMIT_SKIP_REASON
        self.assertIn("user namespace", text)
        self.assertIn("/sys", text)
        self.assertIn("not of the product", text)

    def test_a_read_only_sys_is_told_from_a_writable_one(self) -> None:
        self.assertTrue(s5.node_sys_is_read_only("sysfs /sys sysfs ro,nosuid,nodev,noexec,relatime 0 0\n"))
        self.assertFalse(s5.node_sys_is_read_only("sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\n"))
        self.assertFalse(s5.node_sys_is_read_only("proc /proc proc ro 0 0\n"))

    def test_the_f3_texts_name_the_tool_and_the_image(self) -> None:
        self.assertIn("kind, kubectl and docker", f3.TOOLS_SKIP_REASON)
        self.assertIn("not found", f3.TOOLS_SKIP_REASON)
        self.assertIn("FORGECOMMAND_RCF3_IMAGE", f3.IMAGE_SKIP_REASON)
        self.assertIn(f3.IMAGE, f3.IMAGE_SKIP_REASON)

    def test_the_docstrings_say_which_proof_each_module_gives(self) -> None:
        self.assertIn("managed skills pod path", s5.__doc__)
        self.assertIn("not of the product", s5.__doc__)
        self.assertIn("not the managed pod path", f3.__doc__)
        self.assertIn("GrantReader", f3.__doc__)


if __name__ == "__main__":
    unittest.main()
