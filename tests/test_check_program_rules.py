"""P8-04 b1a-1a: which catalog programs may run (contract 13.2, 14.5, 14.8, 15.2, R7-1/2/4/5/6), on a fake tree and on the real host."""
from __future__ import annotations

import os
import shlex
import subprocess
import unittest

from forgecommand.check_program_rules import Refused, Resolved, exec_argv, exec_command, normalised_under_usr, resolve_and_inspect
from tests.check_program_fake import FakeFs, normal


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.fs = normal()

    def ok(self, path: str) -> Resolved:
        result = resolve_and_inspect(path, fs=self.fs)
        self.assertIsInstance(result, Resolved, getattr(result, "words", ""))
        assert isinstance(result, Resolved)
        return result

    def refused(self, path: str, *needles: str) -> str:
        result = resolve_and_inspect(path, fs=self.fs)
        self.assertIsInstance(result, Refused, f"{path} passed")
        assert isinstance(result, Refused)
        for needle in needles:
            self.assertIn(needle, result.words)
        return result.words


class FileRuleTests(Base):
    def test_plain_binary_passes(self) -> None:
        got = self.ok("/usr/bin/true")
        self.assertEqual(Resolved("/usr/bin/true", "/usr/bin/true", None, None, "/usr/bin/true"), got)

    def test_path_forms(self) -> None:
        for path in ("true", "./usr/bin/true", "/usr/bin/../bin/true", "/usr//bin/true", "/usr/bin/./true", "/usr/bin/true/", "/usr/bin/tr\nue"):
            self.refused(path)
        self.refused("relative", "absolute")
        self.refused("/usr/../etc/x", "plain absolute path")
        for path in (None, "", 3):
            self.assertIsInstance(resolve_and_inspect(path, fs=self.fs), Refused)

    def test_outside_usr_and_bin(self) -> None:
        self.fs.file("/opt/checks/tool")
        self.refused("/opt/checks/tool", "must be installed under /usr", "/opt/checks/tool")
        self.fs.file("/bin/true2")
        self.refused("/bin/true2", "outside /usr")

    def test_group_writable_file_world_writable_and_sticky_parents(self) -> None:
        self.fs.file("/usr/bin/gw", mode=0o775)
        self.refused("/usr/bin/gw", "/usr/bin/gw is writable by its group", "root")
        self.fs.file("/usr/bin/ww", mode=0o757)
        self.refused("/usr/bin/ww", "writable by everyone")
        self.fs.dir("/usr/local/w", mode=0o777)
        self.fs.file("/usr/local/w/t")
        self.refused("/usr/local/w/t", "/usr/local/w is writable by", "make it owned by root and not group- or world-writable")
        self.fs.dir("/usr/local/s", mode=0o1777)
        self.fs.file("/usr/local/s/t")
        self.refused("/usr/local/s/t", "/usr/local/s is writable by", "sticky")

    def test_not_root_owned_not_executable_missing_not_regular(self) -> None:
        self.fs.file("/usr/bin/mine", uid=1000)
        self.refused("/usr/bin/mine", "owned by uid 1000, not root")
        self.fs.file("/usr/bin/noexec", mode=0o644)
        self.refused("/usr/bin/noexec", "no execute permission")
        self.refused("/usr/bin/absent", "/usr/bin/absent cannot be inspected")
        self.refused("/usr/bin", "not a regular file")
        self.fs.dir("/usr/local/mine", uid=1000)
        self.fs.file("/usr/local/mine/t")
        self.refused("/usr/local/mine/t", "/usr/local/mine is owned by uid 1000")
        self.fs.nodes["/usr"].st_uid = 1000
        self.refused("/usr/bin/true", "/usr is owned by uid 1000")

    def test_file_as_directory_component(self) -> None:
        self.refused("/usr/bin/true/x", "/usr/bin/true is not a directory")


class LinkTests(Base):
    def test_relative_link_runs_real_with_given_name(self) -> None:
        got = self.ok("/usr/bin/python3")
        self.assertEqual(("/usr/bin/python3", "/usr/bin/python3.12", None, None, "/usr/bin/python3"), (got.path_given, got.path_real, got.interpreter_real, got.interpreter_arg, got.exec_name))
        self.assertEqual("exec -a /usr/bin/python3 /usr/bin/python3.12 -c pass", exec_command(got, ["/usr/bin/python3", "-c", "pass"]))

    def test_link_to_usr_local_passes(self) -> None:
        self.fs.file("/usr/local/bin/python3")
        self.fs.link("/usr/bin/pyl", "/usr/local/bin/python3")
        self.assertEqual("/usr/local/bin/python3", self.ok("/usr/bin/pyl").path_real)

    def test_link_outside_usr_refused_naming_target(self) -> None:
        self.fs.link("/usr/bin/awk", "/etc/alternatives/awk")
        self.refused("/usr/bin/awk", "/usr/bin/awk leads to /etc/alternatives/awk, which is outside /usr", "name the program it points to instead")
        self.fs.link("/usr/bin/up", "../../etc/awk")
        self.refused("/usr/bin/up", "outside /usr")
        self.fs.link("/usr/bin/top", "../..")
        self.refused("/usr/bin/top", "outside /usr")

    def test_chain_of_nine_links_refused_eight_pass(self) -> None:
        self.fs.file("/usr/bin/end")
        previous = "end"
        for number in range(8):
            self.fs.link(f"/usr/bin/h{number}", previous)
            previous = f"h{number}"
        self.assertEqual("/usr/bin/end", self.ok("/usr/bin/h7").path_real)
        self.fs.link("/usr/bin/h8", "h7")
        self.refused("/usr/bin/h8", "more than 8 symbolic links")

    def test_link_owner_and_parent(self) -> None:
        self.fs.link("/usr/bin/pl", "true", uid=1000)
        self.refused("/usr/bin/pl", "/usr/bin/pl is owned by uid 1000")
        self.fs.dir("/usr/local/gw", mode=0o775)
        self.fs.link("/usr/local/gw/l", "/usr/bin/true")
        self.refused("/usr/local/gw/l", "/usr/local/gw is writable by its group")

    def test_target_directory_group_writable_refused(self) -> None:
        self.fs.dir("/usr/lib/gw", mode=0o775)
        self.fs.file("/usr/lib/gw/prog")
        self.fs.link("/usr/bin/viadir", "/usr/lib/gw/prog")
        self.refused("/usr/bin/viadir", "/usr/lib/gw is writable by its group")

    def test_middle_directory_link(self) -> None:
        self.fs.dir("/usr/lib/real")
        self.fs.file("/usr/lib/real/tool")
        self.fs.link("/usr/local/bin/dirlink", "/usr/lib/real")
        self.assertEqual("/usr/lib/real/tool", self.ok("/usr/local/bin/dirlink/tool").path_real)

    def test_dotdot_resolves_in_kernel_order_not_lexically(self) -> None:
        # /usr/local/bin/dl -> /usr/lib/real (a directory); dl/../x is /usr/lib/x (the real parent), not /usr/local/bin/x.
        self.fs.dir("/usr/lib/real")
        self.fs.link("/usr/local/bin/dl", "/usr/lib/real")
        self.fs.link("/usr/local/bin/hop", "dl/../prog")
        self.fs.file("/usr/lib/prog")
        self.fs.file("/usr/local/bin/prog", mode=0o775)                 # the lexical answer would be refused: the real one passes
        self.assertEqual("/usr/lib/prog", self.ok("/usr/local/bin/hop").path_real)

    def test_dotdot_cannot_climb_out(self) -> None:
        self.fs.link("/usr/bin/out", "../../../etc/passwd")
        self.refused("/usr/bin/out", "outside /usr")

    def test_multicall_name_is_the_link_name(self) -> None:
        self.fs.file("/usr/bin/busybox")
        self.fs.link("/usr/bin/ls2", "busybox")
        got = self.ok("/usr/bin/ls2")
        self.assertEqual("exec -a /usr/bin/ls2 /usr/bin/busybox -l", exec_command(got, ["/usr/bin/ls2", "-l"]))


class ShebangTests(Base):
    def test_env_form_runs_interpreter_without_env(self) -> None:
        self.fs.script("/usr/local/bin/s", "#!/usr/bin/env python3")
        got = self.ok("/usr/local/bin/s")
        self.assertEqual(("/usr/bin/python3.12", None, "python3"), (got.interpreter_real, got.interpreter_arg, got.exec_name))
        self.assertEqual("exec -a python3 /usr/bin/python3.12 /usr/local/bin/s a b", exec_command(got, ["/usr/local/bin/s", "a", "b"]))
        self.assertNotIn("env", exec_command(got, ["/usr/local/bin/s"]).split())

    def test_space_after_bang_and_trailing_blanks(self) -> None:
        self.fs.script("/usr/local/bin/s1", "#! /usr/bin/python3")
        self.fs.script("/usr/local/bin/s2", "#! /usr/bin/env python3")
        self.fs.script("/usr/local/bin/s3", "#!\t/usr/bin/env python3 \t")
        self.assertEqual("/usr/bin/python3", self.ok("/usr/local/bin/s1").exec_name)
        self.assertEqual("python3", self.ok("/usr/local/bin/s2").exec_name)
        self.assertEqual("python3", self.ok("/usr/local/bin/s3").exec_name)

    def test_direct_form_with_one_argument(self) -> None:
        self.fs.script("/usr/local/bin/d", "#!/usr/bin/true -x")
        got = self.ok("/usr/local/bin/d")
        self.assertEqual(("/usr/bin/true", "-x", "/usr/bin/true"), (got.interpreter_real, got.interpreter_arg, got.exec_name))
        self.assertEqual("exec -a /usr/bin/true /usr/bin/true -x /usr/local/bin/d q", exec_command(got, ["/usr/local/bin/d", "q"]))

    def test_direct_interpreter_via_link_keeps_abs_name(self) -> None:
        self.fs.script("/usr/local/bin/p", "#!/usr/bin/python3")
        got = self.ok("/usr/local/bin/p")
        self.assertEqual(("/usr/bin/python3.12", "/usr/bin/python3"), (got.interpreter_real, got.exec_name))

    def test_refused_lines(self) -> None:
        cases = ["#!/workspace/interp", "#!/usr/bin/env -S PATH=/workspace/bin python3", "#!/usr/bin/env A=1 python3", "#!/usr/bin/env ./x", "#!/usr/bin/env -i python3",
                 "#!/usr/bin/true a b", "#!relative/interp", "#!/usr/bin/env", "#!/usr/bin/env a/b", "#!/usr/bin/env python3 extra", "#!/opt/interp", "#!/usr/bin/../bin/true",
                 "#!/usr//bin/true", "#!/usr/bin/true a\rb", "#!"]
        for number, line in enumerate(cases):
            with self.subTest(line=line):
                self.fs.script(f"/usr/local/bin/r{number}", line)
                words = self.refused(f"/usr/local/bin/r{number}")
                self.assertIn(f"/usr/local/bin/r{number}", words)

    def test_refused_line_is_quoted_and_python_hint(self) -> None:
        self.fs.script("/usr/local/bin/h", "#!/usr/bin/env -S python3 -u")
        words = self.refused("/usr/local/bin/h", "'#!/usr/bin/env -S python3 -u'", "-m <module>")
        self.assertIn("/usr/bin/python3 -m <module>", words)
        self.fs.script("/usr/local/bin/o", "#!/usr/local/bin/python3.12 -u -B")
        self.refused("/usr/local/bin/o", "-m <module>")

    def test_nested_shebang_interpreter_refused(self) -> None:
        self.fs.script("/usr/bin/inner", "#!/usr/bin/true")
        self.fs.script("/usr/local/bin/n", "#!/usr/bin/inner")
        self.refused("/usr/local/bin/n", "/usr/bin/inner", "compiled program")

    def test_missing_interpreter_and_interpreter_rules(self) -> None:
        self.fs.script("/usr/local/bin/m", "#!/usr/bin/env nothere")
        self.refused("/usr/local/bin/m", "names the interpreter /usr/bin/nothere", "cannot be inspected")
        self.fs.file("/usr/bin/gwint", mode=0o775)
        self.fs.script("/usr/local/bin/g", "#!/usr/bin/gwint")
        self.refused("/usr/local/bin/g", "/usr/bin/gwint is writable by its group")
        self.fs.file("/usr/local/bin/onlylocal")
        self.fs.script("/usr/local/bin/l", "#!/usr/bin/env onlylocal")
        self.refused("/usr/local/bin/l", "/usr/bin/onlylocal")           # NAME is looked up in /usr/bin only

    def test_env_name_grammar(self) -> None:
        self.fs.file("/usr/bin/_x.y+z-1")
        self.fs.script("/usr/local/bin/ok", "#!/usr/bin/env _x.y+z-1")
        self.ok("/usr/local/bin/ok")
        for number, name in enumerate(("-x", ".x", "a" * 65)):
            self.fs.script(f"/usr/local/bin/bad{number}", f"#!/usr/bin/env {name}")
            self.refused(f"/usr/local/bin/bad{number}")

    def test_only_elf_or_shebang_accepted(self) -> None:
        self.fs.file("/usr/local/bin/plain", b"echo hi\n")
        self.refused("/usr/local/bin/plain", "neither a compiled program nor a script")
        self.fs.file("/usr/local/bin/empty", b"")
        self.refused("/usr/local/bin/empty", "neither")
        self.fs.file("/usr/local/bin/nonl", b"#!/usr/bin/true")
        self.refused("/usr/local/bin/nonl", "does not end within 256 bytes")
        self.fs.file("/usr/local/bin/long", b"#!/usr/bin/env " + b"a" * 300 + b"\n")
        self.refused("/usr/local/bin/long", "256 bytes")
        self.fs.file("/usr/local/bin/bin", b"\x00\x01#!/x\n")
        self.refused("/usr/local/bin/bin", "neither")

    def test_open_error_refuses_with_words(self) -> None:
        class Failing(FakeFs):
            def read_head(self, path: str, _size: int) -> bytes:
                raise PermissionError(13, "Permission denied", path)
        fs = Failing()
        fs.file("/usr/bin/p")
        result = resolve_and_inspect("/usr/bin/p", fs=fs)
        self.assertIsInstance(result, Refused)
        self.assertIn("cannot be opened", result.words)           # type: ignore[union-attr]

    def test_non_ascii_line_refused(self) -> None:
        self.fs.file("/usr/local/bin/u", "#!/usr/bin/env café\n".encode())
        self.refused("/usr/local/bin/u")


class ExecCommandTests(Base):
    def test_quoting_is_shlex_join_only(self) -> None:
        got = self.ok("/usr/bin/true")
        argv = ["/usr/bin/true", "it's", "$(id)", "a;b", "*", "x y"]
        self.assertEqual(shlex.join(["exec", "-a", "/usr/bin/true", "/usr/bin/true", *argv[1:]]), exec_command(got, argv))
        self.assertEqual(argv[1:], shlex.split(exec_command(got, argv))[4:])


class ExecArgvTests(Base):
    """P8-04 b1a-2a: the one spawn list that the inline shell text and the Job runner's Popen both derive from (15.2 rule 5)."""
    def test_plain_binary_and_link(self) -> None:
        self.fs.file("/usr/bin/busybox")
        self.fs.link("/usr/bin/ls2", "busybox")
        self.assertEqual(("/usr/bin/busybox", ["/usr/bin/ls2", "-l", "it's"]), exec_argv(self.ok("/usr/bin/ls2"), ["/usr/bin/ls2", "-l", "it's"]))
        self.assertEqual(("/usr/bin/true", ["/usr/bin/true"]), exec_argv(self.ok("/usr/bin/true"), ["/usr/bin/true"]))

    def test_interpreter_forms(self) -> None:
        self.fs.script("/usr/local/bin/s", "#!/usr/bin/env python3")
        self.fs.script("/usr/local/bin/d", "#!/usr/bin/true -x")
        self.assertEqual(("/usr/bin/python3.12", ["python3", "/usr/local/bin/s", "a"]), exec_argv(self.ok("/usr/local/bin/s"), ["/usr/local/bin/s", "a"]))
        self.assertEqual(("/usr/bin/true", ["/usr/bin/true", "-x", "/usr/local/bin/d", "q"]), exec_argv(self.ok("/usr/local/bin/d"), ["/usr/local/bin/d", "q"]))

    def test_exec_command_is_derived_from_it(self) -> None:
        for path, argv in (("/usr/bin/true", ["/usr/bin/true", "$(id)", "a b"]), ("/usr/bin/python3", ["/usr/bin/python3", "-c", "pass"])):
            got = self.ok(path)
            executable, arguments = exec_argv(got, argv)
            self.assertEqual(shlex.join(["exec", "-a", arguments[0], executable, *arguments[1:]]), exec_command(got, argv))

    def test_normalised_under_usr(self) -> None:
        self.assertTrue(normalised_under_usr("/usr/bin/true"))
        for bad in (None, 3, "", "/bin/true", "/usr", "/usr/../usr/x", "/usr//bin/x", "usr/bin/x", "/usr/bin/x/"):
            self.assertFalse(normalised_under_usr(bad), bad)


@unittest.skipUnless(all(os.lstat(p).st_uid == 0 and not os.lstat(p).st_mode & 0o022 for p in ("/", "/usr", "/usr/bin")), "the host's /usr is not root-owned")
class RealHostTests(unittest.TestCase):
    def test_usr_bin_true_passes(self) -> None:
        got = resolve_and_inspect("/usr/bin/true")
        self.assertIsInstance(got, Resolved, getattr(got, "words", ""))

    def test_python3_resolves_its_link(self) -> None:
        if not os.path.lexists("/usr/bin/python3"):
            self.skipTest("no /usr/bin/python3")
        got = resolve_and_inspect("/usr/bin/python3")
        if isinstance(got, Refused):
            self.skipTest(f"this host's python3 is not admissible: {got.words}")
        self.assertEqual(os.path.realpath("/usr/bin/python3"), got.path_real)
        self.assertEqual("/usr/bin/python3", got.exec_name)

    def test_bin_and_opt_refused(self) -> None:
        for path in ("/bin/true", "/opt/x", "/usr/bin/definitely-not-installed"):
            self.assertIsInstance(resolve_and_inspect(path), Refused)

    def test_literal_arguments_reach_the_program(self) -> None:
        if not os.path.exists("/usr/bin/printf"):
            self.skipTest("no /usr/bin/printf")
        got = resolve_and_inspect("/usr/bin/printf")
        if isinstance(got, Refused):
            self.skipTest(got.words)
        argv = ["/usr/bin/printf", "%s|", "it's", "$(id)", "a;b", "*", "x  y", "`id`"]
        out = subprocess.run(["bash", "-c", exec_command(got, argv)], capture_output=True, text=True, timeout=20, cwd="/", check=True).stdout
        self.assertEqual("it's|$(id)|a;b|*|x  y|`id`|", out)


if __name__ == "__main__":
    unittest.main()
