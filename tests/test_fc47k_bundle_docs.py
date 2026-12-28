"""FC-47k: the install guide leads with the bundle, and the offline-bundle page names which bundle is for which install and that no page fixes an exact agent version.

* The install and offline-bundle pages name no exact agent version; the wizard reads it and the tool is qualified.
* No ``omp/<digits>`` version literal remains under ``src/forgecommand`` (the shipped copy of the docs included).
* The install guide, the deployment options and the container guide each link ``offline-bundle.md`` with a relative path that resolves to it.
* The new page lints clean and is listed in the manifest right after the install guide.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

from forgecommand import user_docs

ROOT = Path(__file__).resolve().parent.parent
PAGE = ROOT / "docs" / "guides" / "offline-bundle.md"
INSTALL = ROOT / "docs" / "guides" / "install.md"
DEPLOYMENT = ROOT / "docs" / "deployment-options.md"
CONTAINER = ROOT / "docs" / "guides" / "install-container.md"
TARGET = PAGE.resolve()
VERSION_LITERAL = re.compile(r"\bomp/\d")
LINK = re.compile(r"\]\(([^)\s]*offline-bundle\.md)(#[^)\s]*)?\)")


class OfflineBundleDocsTests(unittest.TestCase):
    def test_the_pages_name_no_exact_agent_version(self) -> None:
        for source in (PAGE, INSTALL):
            with self.subTest(source=source.name):
                text = source.read_text(encoding="utf-8")
                self.assertIsNone(VERSION_LITERAL.search(text), source.name)
                self.assertIn("agent-tool.md#", text)

    def test_no_agent_version_literal_remains_in_the_source_tree(self) -> None:
        found = [str(path.relative_to(ROOT)) for path in sorted((ROOT / "src" / "forgecommand").rglob("*"))
                 if path.is_file() and path.suffix in {".py", ".md", ".json", ".html", ".js", ".toml", ".txt"}
                 and VERSION_LITERAL.search(path.read_text(encoding="utf-8", errors="replace"))]
        self.assertEqual([], found)

    def test_the_install_guide_leads_with_the_bundle(self) -> None:
        text = INSTALL.read_text(encoding="utf-8")
        self.assertLess(text.index("### From a release bundle, offline"), text.index("### From the source tree"))
        self.assertLess(text.index("./install.sh --bundle"), text.index("./install.sh\n"))

    def test_each_install_page_links_the_offline_bundle_page(self) -> None:
        for source in (INSTALL, DEPLOYMENT, CONTAINER):
            with self.subTest(source=source.name):
                links = LINK.findall(source.read_text(encoding="utf-8"))
                self.assertTrue(links, f"{source.name} does not link offline-bundle.md")
                for relative, _anchor in links:
                    self.assertEqual((source.parent / relative).resolve(), TARGET, source.name)

    def test_the_page_lints_clean_and_is_listed_after_the_install_guide(self) -> None:
        listed = user_docs.read_manifest((ROOT / user_docs.MANIFEST_PATH).read_text(encoding="utf-8"))
        self.assertEqual(listed[listed.index("docs/guides/install-container.md") + 1], "docs/guides/install-kubernetes.md")
        self.assertEqual(listed[listed.index("docs/guides/install-kubernetes.md") + 1], "docs/guides/offline-bundle.md")
        _docs, findings = user_docs.lint_manifest(ROOT)
        self.assertEqual(findings["docs/guides/offline-bundle.md"], [])


if __name__ == "__main__":
    unittest.main()
