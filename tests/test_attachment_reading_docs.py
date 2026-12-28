"""R21 row 57: the install guides say how to read PDF and .docx attachments and pictures, and what they say matches the code.

* Each of the four install and setup guides, and the user guide, links ``docs/capabilities-deployment.md``, which the Docs page ships.
* The programs, package, settings, role, limits and page words the guides name are the ones in the code, the image and the chart.
"""
from __future__ import annotations

import dataclasses
import re
import unittest
from pathlib import Path

from forgecommand import config, documents, docx_extract, hosted_api, setup_endpoint_roles, user_docs

ROOT = Path(__file__).resolve().parents[1]
TARGET = "docs/capabilities-deployment.md"
GUIDES = ("docs/guides/install.md", "docs/guides/install-container.md", "docs/guides/install-kubernetes.md", "docs/guides/setup-wizard.md")


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def part(path: str) -> str:
    """The guide's section on attachments and pictures, without its heading."""
    found = re.search(r"^#{2,3} (?:Read a|A)ttachments and pictures\n(.*?)(?=^#{2,3} |\Z)", read(path), re.M | re.S)
    return found.group(1) if found else ""


class LinkTests(unittest.TestCase):
    def test_each_guide_links_the_capability_document_from_its_attachment_section(self) -> None:
        for path in GUIDES:
            with self.subTest(path=path):
                self.assertIn("](../capabilities-deployment.md)", part(path))

    def test_the_ask_for_work_guide_links_it_where_it_describes_attachments(self) -> None:
        text = read("docs/guides/ask-for-work.md")
        start = text.index("to attach documents.")
        self.assertIn("](../capabilities-deployment.md)", text[start:text.index("\n", start)])

    def test_the_docs_page_ships_the_linked_document_and_it_lints_clean(self) -> None:
        listed = user_docs.read_manifest(read(user_docs.MANIFEST_PATH))
        self.assertIn(TARGET, listed)
        _documents, findings = user_docs.lint_manifest(ROOT)
        self.assertEqual([], findings[TARGET])


class FactTests(unittest.TestCase):
    def test_the_host_guide_names_the_programs_the_readers_start_and_the_package(self) -> None:
        text = part("docs/guides/install.md")
        for word in ("`pdftotext`", "`poppler-utils`", "`bubblewrap`", "`prlimit`", "`/usr/bin/python3`"):
            self.assertIn(word, text)
        self.assertIn('shutil.which("pdftotext")', read("src/forgecommand/documents.py"))
        self.assertIn("poppler-utils", read("scripts/ci/gate.sh"))
        self.assertEqual(("/usr/bin/python3", "/usr/bin/bwrap", "/usr/bin/prlimit"), (docx_extract.PYTHON, docx_extract.BWRAP, docx_extract.PRLIMIT))

    def test_the_container_and_cluster_guides_say_the_image_cannot_read_a_pdf(self) -> None:
        installed = re.search(r"apt-get install -y --no-install-recommends ([^\\\n]+)", read("Dockerfile").split("AS runtime", 1)[1])
        assert installed is not None
        self.assertNotIn("poppler-utils", installed.group(1).split())
        for path in GUIDES[1:3]:
            self.assertIn("The image has no `pdftotext` program", part(path), path)

    def test_each_install_kind_names_its_own_sandbox_switch(self) -> None:
        self.assertIn("--overlay check-sandbox", read("docs/guides/install-container.md"))
        self.assertIn("(#4-let-the-checks-run-their-sandbox)", part("docs/guides/install-container.md"))
        self.assertTrue((ROOT / "deploy" / "compose" / "compose.check-sandbox.yaml").is_file())
        self.assertIn("`security.checkSandbox.profile`", part("docs/guides/install-kubernetes.md"))
        self.assertRegex(read("deploy/helm/forgecommand/values.yaml"), r"(?m)^security:\n  checkSandbox:\n    profile:")
        self.assertIn("(#allow-the-check-sandbox-on-ubuntu-2404-or-later)", part("docs/guides/install.md"))

    def test_the_picture_settings_role_and_limits_are_the_codes(self) -> None:
        fields = {item.name: item.default for item in dataclasses.fields(config.InferenceEndpoint)}
        self.assertEqual((False, 1), (fields["accepts_images"], fields["max_pictures"]))
        self.assertEqual(4, config.MAX_ENDPOINT_PICTURES)
        self.assertIn("vision", setup_endpoint_roles.KNOWN_ROLES)
        self.assertFalse(hosted_api.HostedPlannerAdapter.accepts_images)
        text = part("docs/guides/install.md")
        for word in ("`accepts_images`", "`max_pictures`", "1 to 4", "`vision`", "forgecommand setup endpoint pictures", "forgecommand setup endpoint add-roles",
                     "ForgeCommand does not check this", "`forgecommand jobs show`", "A hosted API connection does not read pictures"):
            self.assertIn(word, text)
        for path in GUIDES[1:3]:
            self.assertIn("`accepts_images`", part(path), path)
            self.assertIn("`forgecommand setup endpoint pictures`", part(path), path)
        # The wizard sets nothing about pictures, so it names the two commands to run afterwards.
        for command in ("`forgecommand setup endpoint add-roles`", "`forgecommand setup endpoint pictures`"):
            self.assertIn(command, part(GUIDES[3]))
        # The picture options live in setup_endpoint_pictures.py, not in the general endpoint commands.
        for option in ("--accepts-images", "--max-pictures"):
            self.assertNotIn(option, read("src/forgecommand/cli.py") + read("src/forgecommand/setup_endpoint.py"))

    def test_the_page_words_are_the_pages_words(self) -> None:
        pages = "".join(p.read_text(encoding="utf-8") for p in (ROOT / "src" / "forgecommand" / "templates").glob("*.js"))
        sources = pages + "".join(p.read_text(encoding="utf-8") for p in (ROOT / "src" / "forgecommand").glob("*.py"))
        text = part("docs/guides/install.md")
        for words in ("Text read locally", "Could not be read as text", "Allow cloud access for this request", "A picture can be read here."):
            self.assertIn(words, text)
            self.assertIn(words, sources)

    def test_the_capability_document_says_what_the_registry_really_checks(self) -> None:
        text = read(TARGET)
        self.assertIn("does not start the sandbox", text)
        self.assertIn("the first entry of the planner list or of the reviewer list", text)
        self.assertIn("_first_entry_is_cloud", read("src/forgecommand/cloud_access.py"))
        self.assertIn(documents.TEXT_TYPES[0], text)


if __name__ == "__main__":
    unittest.main()
