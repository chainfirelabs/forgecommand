"""Fake setup steps and a fake ``forgecommand`` for the setup wizard's tests.  Nothing here is a real step.

Run as ``python3 -m tests.wizard_fakes WORLD SCENARIO [wizard options]`` (from the repository root) to drive the real command-line entry point
with these steps, so a test can put it behind a pseudo-terminal.
"""
from __future__ import annotations

import shutil
import sys
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import setup_wizard as sw

FAKE_COMMAND = '''#!{python}
import json, os, sys
log = os.environ["FAKE_LOG_DIR"]
world = os.environ["FAKE_WORLD"]
args = sys.argv[1:]
with open(os.path.join(log, "argv.log"), "a") as handle:
    handle.write(json.dumps(args) + "\\n")
with open(os.path.join(log, "env.log"), "a") as handle:
    handle.write(json.dumps(dict(os.environ), sort_keys=True) + "\\n")
if args[:2] == ["settings", "set"]:
    state = open(os.path.join(world, "state")).read()
    sys.stdout.write("This will change the setting (it is now %s). Apply? [y/N] " % state)
    sys.stdout.flush()
    answer = sys.stdin.readline().strip().lower()
    if answer in ("y", "yes"):
        open(os.path.join(world, "applied"), "w").write(state)
        print("applied")
        sys.exit(0)
    print("not applied")
    sys.exit(1)
if args[:2] == ["secrets", "add"]:
    value = sys.stdin.readline().rstrip("\\n")
    with open(os.path.join(log, "stdin.bin"), "w") as handle:
        handle.write(value)
    if os.environ.get("FAKE_FAIL") == "1":
        sys.stdout.write("could not store " + value + "\\n")
        sys.stderr.write("could not store " + value + "\\n")
        sys.exit(1)
    open(os.path.join(world, "key-" + args[2]), "w").write("stored")
    print(json.dumps({{"stored": args[2]}}))
    sys.exit(0)
print(json.dumps({{"ok": True}}))
'''


def install_fake_command(directory: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "forgecommand"
    path.write_text(FAKE_COMMAND.format(python=sys.executable))
    path.chmod(0o755)
    return path


def _path_shim(runner: sw.CommandRunner) -> list[str]:
    found = shutil.which("forgecommand", path=runner.environment.get("PATH"))
    if found is None:
        raise sw.WizardError("The test's fake `forgecommand` was not found on its PATH.")
    return [found]


def use_path_shim(case: unittest.TestCase) -> None:
    """Tests that stand a fake ``forgecommand`` on a scratch PATH: the product runs ``python -m forgecommand.entry`` (FC-49b), so these tests point the runner at the fake."""
    patcher = mock.patch.object(sw.CommandRunner, "executable", _path_shim)
    patcher.start()
    case.addCleanup(patcher.stop)


def _log_act(world: Path, name: str) -> None:
    with (world / "acts.log").open("a") as handle:
        handle.write(name + "\n")


def simple_step(world: Path, name: str, phase: str, *, ask: str | None = None, confirm: str | None = None, never: bool = False) -> sw.Step:
    marker = world / f"done-{name}"

    def check(_context: sw.StepContext) -> sw.FactResult:
        return sw.FactResult(marker.exists(), f"{name} is in place" if marker.exists() else f"{name} is not in place yet")

    def act(context: sw.StepContext) -> None:
        _log_act(world, name)
        answer = context.value(ask, f"Value for {name}") if ask else ""
        once = world / f"once-{name}"
        if once.exists():
            once.unlink()
            raise sw.WizardError(f"the fake step {name} could not finish")
        if (world / f"fail-{name}").exists():
            raise sw.WizardError(f"the fake step {name} could not finish")
        marker.write_text(str(answer))

    return sw.Step(name=name, title=f"Set up {name}", phase=phase, check=check, act=act, confirm=confirm, never_in_answers=never)


def passthrough_step(world: Path, name: str = "cloud") -> sw.Step:
    """A command with no plan of its own: the state changes between the wizard's screen and the command."""
    applied = world / "applied"

    def check(_context: sw.StepContext) -> sw.FactResult:
        done = applied.exists() and applied.read_text() == "B"
        return sw.FactResult(done, f"the setting is {(world / 'state').read_text()}")

    def act(context: sw.StepContext) -> None:
        _log_act(world, name)
        (world / "state").write_text("B")        # the world moves after the wizard showed "A" and before the command runs
        outcome = context.passthrough(["settings", "set", "cloud", "on"])
        if outcome.code != 0:
            raise sw.WizardError("the command did not apply the change")

    return sw.Step(name=name, title="Turn the setting on", phase="install and configure", check=check, act=act)


def key_step(world: Path, name: str = "key") -> sw.Step:
    """Stores a key by name: the key is typed at a hidden prompt and goes to the child's standard input only."""
    def check(context: sw.StepContext) -> sw.FactResult:
        name_given = str(context.given.get("key_name", "primary"))
        stored = (world / f"key-{name_given}").exists()
        return sw.FactResult(stored, "the key is stored" if stored else "the key is not stored yet")

    def act(context: sw.StepContext) -> None:
        _log_act(world, name)
        key_name = str(context.value("key_name", "Name for the key", default="primary"))
        outcome = context.run_secret_command(["secrets", "add", key_name], context.secret("API key"))
        if outcome.code != 0:
            raise sw.WizardError("storing the key failed: " + sw.shown_output(outcome))

    return sw.Step(name=name, title="Store the key", phase="models", check=check, act=act)


def fake_steps(world: Path) -> list[sw.Step]:
    """Four steps registered out of phase order on purpose."""
    return [
        simple_step(world, "activate", "Fleet and qualification and activation", never=True),
        simple_step(world, "install", "install and configure", ask="target"),
        simple_step(world, "prereqs", "prerequisites"),
        simple_step(world, "model", "models", confirm="Add the example model connection at example.test."),
    ]


def main(argv: list[str]) -> int:
    world = Path(argv[0])
    scenario = argv[1]
    options = argv[2:]
    sw.CommandRunner.executable = _path_shim      # FC-49b: this driver runs the fake `forgecommand` on its PATH
    steps = fake_steps(world) if scenario == "engine" else [passthrough_step(world)]
    state_root = options[options.index("--state-root") + 1]
    return sw.run_from_arguments(resume="--resume" in options, answers_path=options[options.index("--answers") + 1] if "--answers" in options else None,
                                 plain="--plain" in options, state_root=state_root, steps=steps)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
