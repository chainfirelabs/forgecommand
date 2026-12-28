"""scripts/check_state_docs.py (SOL-MAX H-04) on a temporary Git repository: one test per refusal and one pass."""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "check_state_docs.py"
HOOK = ROOT / "scripts" / "hooks" / "pre-push"

CURRENT = """# Current

## Now

```state
version: {version}
schema: {schema}
main: {main}
main_schema: {main_schema}
```

- Some text.{extra}

## Active gate

History.
"""


class StateDocsCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="state docs ")
        self.addCleanup(self._tmp.cleanup)
        self.repo = Path(self._tmp.name).resolve()
        self.env = {key: value for key, value in os.environ.items() if not key.startswith(("GIT_", "PYTHON"))}
        self.env.update(
            GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull,
            GIT_AUTHOR_NAME="Example Author", GIT_AUTHOR_EMAIL="author@example.test",
            GIT_COMMITTER_NAME="Example Author", GIT_COMMITTER_EMAIL="author@example.test",
        )
        self.git("init", "-q", "-b", "main")
        self.write_code(version="1.0.0", schema=5)

    def git(self, *args: str) -> str:
        result = subprocess.run(["git", *args], cwd=self.repo, env=self.env, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, f"git {' '.join(args)}: {result.stderr}")
        return result.stdout.strip()

    def write(self, path: str, text: str) -> None:
        target = self.repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)

    def write_code(self, *, version: str, schema: int) -> None:
        self.write("src/forgecommand/__init__.py", f'__version__ = "{version}"\n')
        self.write("src/forgecommand/database.py", f"CURRENT_SCHEMA_VERSION = {schema}\n")

    def commit(self, message: str = "change") -> str:
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD")

    def write_current(self, *, version="1.0.0", schema="5", main="HEAD", main_schema="5", extra="") -> None:
        self.write("docs/state/CURRENT.md", CURRENT.format(version=version, schema=schema, main=main, main_schema=main_schema, extra=extra))

    def run_check(self, tip: str = "HEAD") -> subprocess.CompletedProcess[str]:
        # --tree is the working directory here: the script reads files from it and asks Git about commits from the cwd.
        return subprocess.run([sys.executable, str(SCRIPT), "--tree", str(self.repo), "--tip", tip],
                              cwd=self.repo, env=self.env, text=True, capture_output=True)

    def assert_refused(self, result: subprocess.CompletedProcess[str], fragment: str) -> None:
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(fragment, result.stdout)

    def base_main(self) -> str:
        """A main commit with its code, then a branch on top of it holding the records."""
        self.commit("main work")
        main = self.git("rev-parse", "HEAD")
        self.git("checkout", "-q", "-b", "work")
        return main


class Checks(StateDocsCase):
    def test_matching_documents_pass(self) -> None:
        main = self.base_main()
        self.write_current(main=main)
        self.commit("records")
        result = self.run_check()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("match Git and the code", result.stdout)

    def test_missing_block_refuses(self) -> None:
        self.base_main()
        self.write("docs/state/CURRENT.md", "# Current\n\n## Now\n\n- No block here.\n")
        self.commit("records")
        self.assert_refused(self.run_check(), "no fenced block with the info string 'state'")

    def test_malformed_block_and_missing_key_refuse(self) -> None:
        main = self.base_main()
        self.write("docs/state/CURRENT.md", "## Now\n\n```state\nversion 1.0.0\n```\n")
        self.commit("records")
        self.assert_refused(self.run_check(), "not 'key: value'")
        self.write("docs/state/CURRENT.md", f"## Now\n\n```state\nversion: 1.0.0\nschema: 5\nmain: {main}\n```\n")
        self.commit("records again")
        self.assert_refused(self.run_check(), "lacks the key(s): main_schema")

    def test_version_and_schema_differences_refuse(self) -> None:
        main = self.base_main()
        self.write_current(version="0.9.0", schema="4", main=main)
        self.commit("records")
        result = self.run_check()
        self.assert_refused(result, "says version 0.9.0 but the code says 1.0.0")
        self.assertIn("says schema 4 but the code says 5", result.stdout)

    def test_main_that_does_not_resolve_refuses(self) -> None:
        self.base_main()
        self.write_current(main="0123456789abcdef")
        self.commit("records")
        self.assert_refused(self.run_check(), "is not a commit in this repository")

    def test_main_that_is_not_an_ancestor_of_the_tip_refuses(self) -> None:
        self.base_main()
        self.git("checkout", "-q", "-b", "other", "main")
        self.write("other.txt", "x\n")
        other = self.commit("elsewhere")
        self.git("checkout", "-q", "work")
        self.write_current(main=other)
        self.commit("records")
        self.assert_refused(self.run_check(), "is not part of the pushed history")

    def test_main_that_is_only_on_the_branch_refuses(self) -> None:
        self.base_main()
        self.write("branch.txt", "x\n")
        branch_only = self.commit("branch work")
        self.write_current(main=branch_only)
        self.commit("records")
        self.assert_refused(self.run_check(), "is on no main branch")

    def test_main_schema_that_differs_from_the_schema_at_main_refuses(self) -> None:
        main = self.base_main()
        self.write_current(main=main, main_schema="4")
        self.commit("records")
        self.assert_refused(self.run_check(), "main was at schema 4 but at")

    def test_block_that_has_not_caught_up_with_the_main_it_contains_refuses(self) -> None:
        old_main = self.base_main()
        self.git("checkout", "-q", "main")
        self.write("later.txt", "x\n")
        self.commit("newer main work")  # main moves on; the work branch merges it
        self.git("checkout", "-q", "work")
        self.write_current(main=old_main)
        self.commit("records")
        self.git("merge", "-q", "--no-edit", "main")
        result = self.run_check()
        self.assert_refused(result, "still accounts for the older")
        # Updating the block to the merged main passes.
        main_now = self.git("rev-parse", "main")
        self.write_current(main=main_now)
        self.commit("catch up")
        self.assertEqual(self.run_check().returncode, 0)

    def _state_commit_on_main(self) -> tuple[str, str]:
        """Main work, then the state commit directly on top of it on main. Returns (main work, state commit)."""
        work_main = self.base_main()
        self.git("checkout", "-q", "main")
        self.write_current(main=work_main)
        return work_main, self.commit("state commit")

    def test_tag_on_the_main_tip_whose_block_names_its_first_parent_passes(self) -> None:
        _, state = self._state_commit_on_main()
        self.git("tag", "v1.0.0", state)
        result = self.run_check("v1.0.0")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(self.run_check("main").returncode, 0)

    def test_block_naming_an_older_main_still_refuses_on_a_branch(self) -> None:
        old_main = self.base_main()
        self.git("checkout", "-q", "main")
        self.write("later.txt", "x\n")
        self.commit("newer main work")
        self.git("checkout", "-q", "work")
        self.write_current(main=old_main)
        self.commit("records")
        self.git("merge", "-q", "--no-edit", "main")
        self.assert_refused(self.run_check(), "still accounts for the older")

    def test_tip_on_main_whose_block_names_something_other_than_its_first_parent_refuses(self) -> None:
        old_main = self.base_main()
        self.git("checkout", "-q", "main")
        self.write("later.txt", "x\n")
        self.commit("newer main work")
        self.write_current(main=old_main)  # names the grandparent, not the first parent
        state = self.commit("state commit")
        self.git("tag", "v1.0.0", state)
        self.assert_refused(self.run_check("v1.0.0"), "still accounts for the older")

    def test_branch_push_after_main_moved_refuses_even_when_the_block_names_a_former_first_parent(self) -> None:
        work_main = self.base_main()
        self.write_current(main=work_main)
        self.commit("records")
        self.git("checkout", "-q", "main")
        self.write("later.txt", "x\n")
        self.commit("main moves on")
        self.git("checkout", "-q", "work")
        self.git("merge", "-q", "--no-edit", "main")  # the branch tip is a merge, not main's tip
        self.assert_refused(self.run_check(), "still accounts for the older")

    def test_not_on_main_note_about_a_commit_on_main_refuses_until_marked(self) -> None:
        main = self.base_main()
        self.write_current(main=main)
        self.write("docs/validation.md", f"# Validation\n\n## Entry one\n\nCommit `{main[:12]}`. Not on `main`.\n\n## Entry two\n\nNot on `main`; commit `0123456789ab` is from another repository.\n")
        self.commit("records")
        result = self.run_check()
        self.assert_refused(result, "docs/validation.md section '## Entry one'")
        self.assertNotIn("Entry two", result.stdout)  # a hash that does not resolve is ignored
        self.write("docs/validation.md", f"# Validation\n\n## Entry one\n\nCommit `{main[:12]}`. Not on `main`.\n\n**Now on `main`:** landed.\n")
        self.commit("marked")
        self.assertEqual(self.run_check().returncode, 0)

    def test_now_section_with_the_stale_note_refuses(self) -> None:
        main = self.base_main()
        self.write_current(main=main, extra=f" Work `{main[:12]}` is Not on `main`.")
        self.commit("records")
        self.assert_refused(self.run_check(), "the '## Now' section of docs/state/CURRENT.md")

    def test_no_main_ref_skips_the_main_rules_with_one_line(self) -> None:
        main = self.base_main()
        self.git("branch", "-D", "main")
        self.write_current(main=main)
        self.write("docs/validation.md", f"# V\n\n## Entry\n\nCommit `{main[:12]}`. Not on `main`.\n")
        self.commit("records")
        result = self.run_check()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("'main' rules were skipped", result.stdout)
        # The rest still runs: a wrong version refuses even with no main ref.
        self.write_current(version="9.9.9", main=main)
        self.commit("wrong version")
        self.assert_refused(self.run_check(), "says version 9.9.9")


class HookAndRepository(unittest.TestCase):
    def test_hook_names_state_docs(self) -> None:
        text = HOOK.read_text()
        checks = re.search(r'^CHECKS="([^"]*)"', text, re.MULTILINE)
        self.assertIsNotNone(checks)
        self.assertIn("state_docs", checks.group(1).split())
        self.assertIn("check_state_docs()", text)

    def test_this_repository_state_block_is_present_and_well_formed(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        self.addCleanup(sys.path.remove, str(ROOT / "scripts"))
        import check_state_docs
        block, reason = check_state_docs.read_block((ROOT / "docs" / "state" / "CURRENT.md").read_text())
        self.assertIsNotNone(block, reason)


if __name__ == "__main__":
    unittest.main()
