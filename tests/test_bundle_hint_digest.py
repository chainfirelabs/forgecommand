"""A bundle install command shown to a person always carries the digest option."""

import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "src" / "forgecommand"


class BundleHintDigestTests(unittest.TestCase):
    def test_every_bundle_line_names_the_digest_option(self):
        bad = []
        for path in sorted(SRC.glob("*.py")):
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if "--bundle" not in line:
                    continue
                if "--expected-sha256" in line or "--no-expected-sha256" in line:
                    continue
                bad.append(f"{path.name}:{number}: {line.strip()}")
        self.assertEqual([], bad, "bundle command without a digest option")


if __name__ == "__main__":
    unittest.main()
