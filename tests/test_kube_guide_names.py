"""R48: the object names the Kubernetes guides give match the names the chart makes.

Reads the chart templates and the guide text only. No helm, no cluster, no network.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

SOURCE = Path(__file__).resolve().parent.parent
CHART = SOURCE / "deploy" / "helm" / "forgecommand"
INSTALL = (SOURCE / "docs" / "guides" / "install-kubernetes.md").read_text()
HELPERS = (CHART / "templates" / "_helpers.tpl").read_text()


def template(name: str) -> str:
    return (CHART / "templates" / name).read_text()


class FullnameRule(unittest.TestCase):
    def test_helper_rule(self):
        block = HELPERS.split('define "forgecommand.fullname"')[1].split("{{- end -}}\n\n")[0]
        self.assertIn(".Values.fullnameOverride", block)
        self.assertIn("contains $name .Release.Name", block)
        self.assertIn('printf "%s-%s" .Release.Name $name', block)

    def test_claim_and_account_helpers(self):
        self.assertIn('printf "state-%s-0" (include "forgecommand.fullname" .)', HELPERS)
        self.assertIn('printf "%s-check-launcher" (include "forgecommand.fullname" .)', HELPERS)

    def test_object_suffixes(self):
        pairs = {
            "service-headless.yaml": "}}-headless",
            "service-listener.yaml": "}}-api",
            "backup-cronjob.yaml": "}}-backup",
            "restore-job.yaml": "}}-restore",
            "networkpolicy.yaml": "}}-checks",
        }
        for file, suffix in pairs.items():
            self.assertIn('include "forgecommand.fullname" . ' + suffix, template(file), file)
        self.assertIn('include "forgecommand.projectsClaim"', template("statefulset.yaml") + template("projects-pvc.yaml") + HELPERS)
        self.assertIn('printf "%s-projects"', HELPERS)


class GuideNames(unittest.TestCase):
    def test_pod_name_sentence_states_the_rule(self):
        line = next(item for item in INSTALL.splitlines() if item.startswith("The chart names its objects"))
        self.assertIn("forgecommand-0", line)
        self.assertIn("contains `forgecommand`", line)
        self.assertIn("fullnameOverride", line)

    def test_release_placeholder_is_explained(self):
        self.assertRegex(INSTALL, r"<release>` (below )?(stands for|is) the chart's full name")

    def test_default_release_names(self):
        for name in ("statefulset/forgecommand", "state-forgecommand-0", "forgecommand-projects", "service/forgecommand-api",
                     "job/forgecommand-restore", "forgecommand-restored-0", "state-forgecommand-0"):
            self.assertTrue(name in INSTALL, name)
        self.assertEqual(len(re.findall(r"forgecommand-restored", INSTALL)) > 0, True)


if __name__ == "__main__":
    unittest.main()
