"""Row 11g (FC-OIDC-SECRET-SET): ``forgecommand sign-in oidc secret set`` and ``sign-in oidc ca set`` place the client secret and the private certificate authority file in the controller's
private ``oidc`` directory themselves, from standard input.  The secret is never in an argument, output, log or message, bad input changes nothing, and the stored file passes the controller's
own checks."""
from __future__ import annotations

import io
import json
import os
import stat
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import oidc
from forgecommand.oidc import MAX_CA_BYTES, SECRET_MAX_BYTES, read_ca_file, read_secret
from forgecommand.settings_store import SIGN_IN_OIDC
from tests import fast_fixtures
from tests.oidc_world import CLIENT_SECRET, certificates
from tests.test_settings_cli import SettingsCliWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()
    certificates()


class _Stdin:
    """Standard input as the command sees it: bytes through ``.buffer``, and a terminal or not."""

    def __init__(self, data: bytes, terminal: bool = False) -> None:
        self.buffer = io.BytesIO(data)
        self._terminal = terminal

    def isatty(self) -> bool:
        return self._terminal


class PlaceWorld(SettingsCliWorld):
    def setUp(self) -> None:
        super().setUp()
        self.directory = Path(self.db.path).resolve().parent / "oidc"           # not made: the command makes it
        self.secret_file = self.directory / "client-secret"
        self.ca_file = self.directory / "provider-ca.pem"

    def place(self, *verb: str, data: bytes = b"", terminal: bool = False, typed: str | None = None):
        with patch("sys.stdin", _Stdin(data, terminal)), patch("getpass.getpass", lambda prompt="": typed or ""):
            return self.cli("sign-in", "oidc", *verb, json_output=True)

    def secret_set(self, data: bytes, **kwargs):
        return self.place("secret", "set", data=data, **kwargs)

    def ca_set(self, data: bytes, **kwargs):
        return self.place("ca", "set", data=data, **kwargs)

    def valid_ca(self) -> bytes:
        return Path(certificates()["ca.pem"]).read_bytes()


class SecretSetTests(PlaceWorld):
    def test_a_piped_secret_goes_into_a_private_file_in_a_private_directory_and_the_controller_reads_it(self) -> None:
        code, out, err = self.secret_set((CLIENT_SECRET + "\n").encode())
        self.assertEqual(0, code, out + err)
        result = json.loads(out)
        self.assertEqual(("PLACED", str(self.secret_file), f"file:{self.secret_file}"), (result["status"], result["path"], result["source"]))
        self.assertEqual(0o600, stat.S_IMODE(os.lstat(self.secret_file).st_mode))
        self.assertEqual(0o700, stat.S_IMODE(os.lstat(self.directory).st_mode))
        self.assertEqual(os.geteuid(), os.lstat(self.secret_file).st_uid)
        self.assertEqual(CLIENT_SECRET, read_secret(f"file:{self.secret_file}", directory=self.directory))
        self.assertIn(f"--secret file:{self.secret_file}", " ".join(result["next"]))
        self.assertEqual([], [name for name in os.listdir(self.directory) if name.endswith(".tmp")])

    def test_the_secret_is_never_in_the_output_the_plain_words_the_log_or_an_error(self) -> None:
        marker = "Zx9-never-show-this-secret-4417"
        seen = []
        code, out, err = self.secret_set(marker.encode())
        seen += [out, err]
        self.assertEqual(0, code)
        with patch("sys.stdin", _Stdin(marker.encode())), patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "plain"}):
            code, out, err = self.cli("sign-in", "oidc", "secret", "set", json_output=False)
        seen += [out, err]
        self.assertEqual(0, code, out + err)
        self.assertIn("The client secret was placed in", out)
        for bad in (b"", b"\xff\xfe" + marker.encode(), (marker + "\n" + marker).encode(), marker.encode() * 400):      # refusals must not repeat the input either
            _, out, err = self.secret_set(bad)
            seen += [out, err]
        for found in seen:
            self.assertNotIn(marker, found)
        for log in Path(self.root).rglob("*.log*"):
            self.assertNotIn(marker, log.read_text(errors="ignore"))
        for log in Path(self.root).rglob("*.jsonl"):
            self.assertNotIn(marker, log.read_text(errors="ignore"))
        with self.assertRaises(oidc.OidcUnavailable) as raised:
            oidc.check_secret_input(b"\xff" + marker.encode())
        self.assertNotIn(marker, str(raised.exception) + raised.exception.detail)

    def test_no_option_takes_the_secret(self) -> None:
        from forgecommand import cli
        parser = cli.build_parser()
        secret_parser = None
        for action in parser._subparsers._group_actions[0].choices["sign-in"]._subparsers._group_actions[0].choices["oidc"]._subparsers._group_actions[0].choices["secret"]._subparsers._group_actions[0].choices.items():
            if action[0] == "set":
                secret_parser = action[1]
        self.assertIsNotNone(secret_parser)
        self.assertEqual([], [option for action in secret_parser._actions for option in action.option_strings if option not in {"-h", "--help", "--from"}])
        with patch("sys.stdin", _Stdin(b"")), self.assertRaises(SystemExit):
            with patch("sys.stderr", io.StringIO()):
                cli.main(["--root", str(self.root), "sign-in", "oidc", "secret", "set", "--secret", "a-value"])
        with patch("sys.stdin", _Stdin(b"")), self.assertRaises(SystemExit):
            with patch("sys.stderr", io.StringIO()):
                cli.main(["--root", str(self.root), "sign-in", "oidc", "secret", "set", "a-value"])
        self.assertFalse(self.secret_file.exists())

    def test_a_terminal_asks_without_showing_what_is_typed(self) -> None:
        code, out, err = self.place("secret", "set", terminal=True, typed=CLIENT_SECRET)
        self.assertEqual(0, code, out + err)
        self.assertEqual(CLIENT_SECRET, read_secret(f"file:{self.secret_file}", directory=self.directory))
        self.assertNotIn(CLIENT_SECRET, out + err)

    def test_empty_oversize_and_non_text_input_are_each_refused_and_change_nothing(self) -> None:
        self.assertEqual(0, self.secret_set(b"first-secret\n")[0])
        before = self.secret_file.read_bytes()
        for name, bad in (("empty", b""), ("only newlines", b"\r\n\n"), ("blank", b"   \n"), ("oversize", b"s" * (SECRET_MAX_BYTES + 1)), ("not utf-8", b"\xff\xfe\xfd"),
                          ("several lines", b"one\ntwo\n")):
            with self.subTest(name):
                code, out, err = self.secret_set(bad)
                self.assertEqual(1, code, out + err)
                self.assertIn("SIGN_IN_REFUSED", err + out)
                self.assertIn("stored", err + out)
                self.assertEqual(before, self.secret_file.read_bytes())
                self.assertEqual([], [n for n in os.listdir(self.directory) if n.endswith(".tmp")])
        self.assertEqual(0, self.secret_set(b"s" * SECRET_MAX_BYTES + b"\n")[0])          # the longest allowed secret still reads back

    def test_a_secret_that_is_a_symbolic_link_or_a_directory_is_refused(self) -> None:
        self.directory.mkdir(mode=0o700)
        elsewhere = Path(self.directory.parent) / "elsewhere.txt"
        elsewhere.write_text("keep me")
        os.symlink(elsewhere, self.secret_file)
        code, out, err = self.secret_set(b"new-secret")
        self.assertEqual(1, code, out + err)
        self.assertIn("link or not a regular file", err + out)
        self.assertEqual("keep me", elsewhere.read_text())
        self.assertTrue(os.path.islink(self.secret_file))
        os.unlink(self.secret_file)
        self.secret_file.mkdir()
        self.assertEqual(1, self.secret_set(b"new-secret")[0])

    def test_a_state_directory_owned_by_another_user_is_refused_in_plain_words(self) -> None:
        with patch("os.geteuid", lambda: os.getuid() + 1):
            code, out, err = self.secret_set(b"a-secret")
        self.assertEqual(1, code, out + err)
        self.assertIn("Run this as the controller's user", err + out)
        self.assertFalse(self.directory.exists())

    def test_a_directory_that_others_can_enter_is_refused_not_repaired(self) -> None:
        self.directory.mkdir(mode=0o755)
        os.chmod(self.directory, 0o755)
        code, out, err = self.secret_set(b"a-secret")
        self.assertEqual(1, code, out + err)
        self.assertIn("not private", err + out)
        self.assertFalse(self.secret_file.exists())

    def test_rotation_replaces_the_secret_and_a_systemd_setting_is_told_the_file_is_unused(self) -> None:
        self.assertEqual(0, self.secret_set(b"old-secret")[0])
        self.assertEqual(0, self.secret_set(b"new-secret\n")[0])
        self.assertEqual("new-secret", read_secret(f"file:{self.secret_file}", directory=self.directory))
        self.assertEqual(0o600, stat.S_IMODE(os.lstat(self.secret_file).st_mode))
        code, out, err = self.secret_set(b"new-secret")
        self.assertNotIn("not used until", out)
        self.assertIn("no restart is needed", out)
        with patch("forgecommand.cli._current_secret_source", lambda args: "systemd:forgecommand-oidc-secret"):
            code, out, err = self.secret_set(b"newer-secret")
        self.assertEqual(0, code, out + err)
        self.assertIn("not used until you run: forgecommand sign-in oidc configure --secret file:", out)

    def test_the_commands_change_neither_the_settings_nor_the_database(self) -> None:
        before = self.store().current().version
        self.assertEqual(0, self.secret_set(b"a-secret")[0])
        self.assertEqual(0, self.ca_set(self.valid_ca())[0])
        record = self.store().current()
        self.assertEqual(before, record.version)
        self.assertIsNone(record.values[SIGN_IN_OIDC])

    def test_a_failed_write_leaves_the_old_file_and_no_temporary_file(self) -> None:
        self.assertEqual(0, self.secret_set(b"old-secret")[0])
        with patch("os.replace", side_effect=OSError(28, "No space left on device")):
            code, out, err = self.secret_set(b"new-secret")
        self.assertEqual(1, code, out + err)
        self.assertNotIn("new-secret", out + err)
        self.assertEqual("old-secret", read_secret(f"file:{self.secret_file}", directory=self.directory))
        self.assertEqual([], [n for n in os.listdir(self.directory) if n.endswith(".tmp")])

    def test_standard_input_that_cannot_be_read_is_refused(self) -> None:
        class Broken(_Stdin):
            @property
            def buffer(self):
                raise OSError("closed")

            @buffer.setter
            def buffer(self, value):
                pass
        with patch("sys.stdin", Broken(b"")):
            code, out, err = self.cli("sign-in", "oidc", "secret", "set", json_output=True)
        self.assertEqual(1, code)
        self.assertIn("Standard input could not be read", err + out)


class CaSetTests(PlaceWorld):
    def test_a_valid_authority_is_placed_readable_by_the_controller(self) -> None:
        code, out, err = self.ca_set(self.valid_ca())
        self.assertEqual(0, code, out + err)
        result = json.loads(out)
        self.assertEqual(("PLACED", str(self.ca_file)), (result["status"], result["path"]))
        self.assertNotIn("source", result)
        self.assertEqual(0o644, stat.S_IMODE(os.lstat(self.ca_file).st_mode))
        self.assertEqual(0o700, stat.S_IMODE(os.lstat(self.directory).st_mode))
        self.assertIn("-----BEGIN CERTIFICATE-----", read_ca_file(str(self.ca_file), self.directory))
        self.assertIn(f"--ca-file {self.ca_file}", " ".join(result["next"]))

    def test_input_that_is_not_a_loadable_certificate_authority_is_refused_and_changes_nothing(self) -> None:
        self.assertEqual(0, self.ca_set(self.valid_ca())[0])
        before = self.ca_file.read_bytes()
        broken = b"-----BEGIN CERTIFICATE-----\nnot a certificate at all\n-----END CERTIFICATE-----\n"
        for name, bad in (("empty", b""), ("text", b"hello"), ("a key, not a certificate", b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
                          ("garbled certificate", broken), ("oversize", self.valid_ca() + b"#" * MAX_CA_BYTES)):
            with self.subTest(name):
                code, out, err = self.ca_set(bad)
                self.assertEqual(1, code, out + err)
                self.assertIn("SIGN_IN_REFUSED", err + out)
                self.assertEqual(before, self.ca_file.read_bytes())
                self.assertEqual([], [n for n in os.listdir(self.directory) if n.endswith(".tmp")])

    def test_a_terminal_is_refused_with_the_command_to_use(self) -> None:
        code, out, err = self.ca_set(b"", terminal=True)
        self.assertEqual(1, code, out + err)
        self.assertIn("provider-ca.pem", err + out)
        self.assertIn("standard input", err + out)
        self.assertFalse(self.ca_file.exists())

    def test_rotation_replaces_the_file_and_a_link_is_refused(self) -> None:
        self.assertEqual(0, self.ca_set(self.valid_ca())[0])
        other = self.valid_ca() + b"\n# a comment line\n"
        self.assertEqual(0, self.ca_set(other)[0])
        self.assertEqual(other, self.ca_file.read_bytes())
        os.unlink(self.ca_file)
        os.symlink(Path(certificates()["ca.pem"]), self.ca_file)
        code, out, err = self.ca_set(self.valid_ca())
        self.assertEqual(1, code, out + err)
        self.assertIn("link or not a regular file", err + out)

    def test_another_users_state_directory_is_refused(self) -> None:
        with patch("os.geteuid", lambda: os.getuid() + 1):
            code, out, err = self.ca_set(self.valid_ca())
        self.assertEqual(1, code, out + err)
        self.assertIn("Run this as the controller's user", err + out)


class FromFileTests(PlaceWorld):
    """``--from FILE``: the file path is named, the contents are never echoed, and an unsafe file is refused with nothing stored."""

    def make(self, name: str, data: bytes, mode: int) -> str:
        path = Path(self.root) / name
        path.write_bytes(data)
        os.chmod(path, mode)
        return str(path)

    def test_a_private_secret_file_is_placed_and_never_echoed(self) -> None:
        path = self.make("client-secret.txt", (CLIENT_SECRET + "\n").encode(), 0o600)
        with patch("sys.stdin", _Stdin(b"ignored", True)):
            code, out, err = self.cli("sign-in", "oidc", "secret", "set", "--from", path)
        self.assertEqual(0, code, out + err)
        self.assertEqual(CLIENT_SECRET, read_secret(f"file:{self.secret_file}", directory=self.directory))
        self.assertNotIn(CLIENT_SECRET, out + err)

    def test_a_certificate_authority_file_is_placed_and_a_public_readable_one_is_fine(self) -> None:
        path = self.make("provider-ca.pem", self.valid_ca(), 0o644)
        code, out, err = self.cli("sign-in", "oidc", "ca", "set", "--from", path)
        self.assertEqual(0, code, out + err)
        self.assertEqual(self.valid_ca(), self.ca_file.read_bytes())

    def test_a_secret_file_others_can_read_or_write_is_refused_and_nothing_is_stored(self) -> None:
        for mode in (0o640, 0o604, 0o660, 0o606, 0o644):
            with self.subTest(oct(mode)):
                path = self.make("loose.txt", CLIENT_SECRET.encode(), mode)
                code, out, err = self.cli("sign-in", "oidc", "secret", "set", "--from", path)
                self.assertEqual(1, code, out + err)
                self.assertIn("chmod 600", out + err)
                self.assertNotIn(CLIENT_SECRET, out + err)
                self.assertFalse(self.secret_file.exists())

    def test_a_symbolic_link_a_directory_and_a_missing_file_are_refused(self) -> None:
        real = self.make("real.txt", CLIENT_SECRET.encode(), 0o600)
        link = Path(self.root) / "link.txt"
        os.symlink(real, link)
        for name, path, words in (("link", str(link), "symbolic link"), ("directory", str(self.root), "not a regular file"), ("missing", str(Path(self.root) / "nope.txt"), "could not be opened")):
            with self.subTest(name):
                code, out, err = self.cli("sign-in", "oidc", "secret", "set", "--from", path)
                self.assertEqual(1, code, out + err)
                self.assertIn(words, out + err)
                self.assertFalse(self.secret_file.exists())
        code, out, err = self.cli("sign-in", "oidc", "ca", "set", "--from", str(link))
        self.assertEqual(1, code, out + err)
        self.assertFalse(self.ca_file.exists())

    def test_an_oversize_file_is_refused_for_both_verbs(self) -> None:
        path = self.make("big.txt", b"s" * (SECRET_MAX_BYTES + 1), 0o600)
        code, out, err = self.cli("sign-in", "oidc", "secret", "set", "--from", path)
        self.assertEqual(1, code, out + err)
        self.assertFalse(self.secret_file.exists())
        path = self.make("big.pem", b"-" * (MAX_CA_BYTES + 1), 0o600)
        code, out, err = self.cli("sign-in", "oidc", "ca", "set", "--from", path)
        self.assertEqual(1, code, out + err)
        self.assertFalse(self.ca_file.exists())

    def test_a_world_writable_certificate_authority_file_is_refused(self) -> None:
        path = self.make("writable.pem", self.valid_ca(), 0o666)
        code, out, err = self.cli("sign-in", "oidc", "ca", "set", "--from", path)
        self.assertEqual(1, code, out + err)
        self.assertIn("chmod go-w", out + err)
        self.assertFalse(self.ca_file.exists())


if __name__ == "__main__":
    unittest.main()
