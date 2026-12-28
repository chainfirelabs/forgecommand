import unittest

from forgecommand.errors import ConfigurationError
from forgecommand.publication import command_bundle, remote_url_digest, render_commands


class SliceSevenPublicationContractsTests(unittest.TestCase):
    def test_typed_bundle_binds_both_immutable_worktrees_and_renders_fail_fast(self) -> None:
        bundle = command_bundle(
            checkout="/safe/checkout", candidate_worktree="/safe/candidate", integration_worktree="/safe/integration",
            remote="origin", candidate_sha="a" * 40, integration_sha="b" * 40, base_sha="c" * 40, remote_url_digest="d" * 64,
            target_ref="refs/heads/release/manual", expected_ref_sha="ABSENT",
            default_ref="refs/heads/main", default_sha="c" * 40, expires_at="2030-01-01T00:00:00+00:00",
        )
        self.assertEqual(["ASSERT_NOT_EXPIRED", "ASSERT_LOCAL_FACTS", "ASSERT_REMOTE_REF", "PUSH_EXACT_REF"], [step["kind"] for step in bundle])
        rendered = render_commands(bundle)
        self.assertIn("/safe/candidate", rendered)
        self.assertIn("/safe/integration", rendered)
        self.assertIn("cat-file -e", rendered)
        self.assertIn("merge-base --is-ancestor", rendered)
        self.assertIn("push --porcelain -- origin", rendered)

    def test_bundle_rejects_default_branch_and_shell_like_ref(self) -> None:
        common = dict(checkout="/x", candidate_worktree="/candidate", integration_worktree="/integration", remote="origin", candidate_sha="a" * 40, integration_sha="b" * 40, base_sha="c" * 40, remote_url_digest="d" * 64, expected_ref_sha="ABSENT", default_ref="refs/heads/main", default_sha="c" * 40, expires_at="2030-01-01T00:00:00+00:00")
        with self.assertRaises(ConfigurationError):
            command_bundle(**common, target_ref="refs/heads/main")
        with self.assertRaises(ConfigurationError):
            command_bundle(**common, target_ref="refs/heads/release;evil")

    def test_remote_url_digest_matches_renderer_preflight(self) -> None:
        url = "https://example.invalid/org/repo.git"
        self.assertEqual("b1fe67e5a339a70cd976a4e1274f1903e1681563bdcfa8e9f18db9fd00a5678e", remote_url_digest(url))
        bundle = command_bundle(checkout="/x", candidate_worktree="/candidate", integration_worktree="/integration", remote="origin", candidate_sha="a" * 40, integration_sha="b" * 40, base_sha="c" * 40, remote_url_digest=remote_url_digest(url), target_ref="refs/heads/release/manual", expected_ref_sha="ABSENT", default_ref="refs/heads/main", default_sha="c" * 40, expires_at="2030-01-01T00:00:00+00:00")
        self.assertIn(remote_url_digest(url), render_commands(bundle))
