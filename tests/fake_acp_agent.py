#!/usr/bin/python3
"""A small fake ACP agent program for the real-supervisor process test (tests/test_acp_supervisor_process.py).

It stands in for the installed agent program: the real supervisor starts it inside the real sandbox and talks the ACP protocol to it over standard input and output.
It uses only the Python standard library (the sandbox shows it /usr and nothing else) and never touches the network.

Behaviour, chosen by the task's objective text in the prompt (the prompt ends with the task as one JSON object):

* ``--version``                 prints the version the supervisor was told to expect.
* any other objective           writes one new file through the mediated ``fs/write_text_file`` callback, then writes the ResultPacket (the controller's template
                                with a status and a summary) to the result path, then answers the prompt.
* an objective with ``HOLD``    writes the file, then waits for the controller to stop it and never writes a result.
* an objective with ``GRANTS``  (FC-32.2) after writing the file, probes the read-only directories the prompt lists (``readable_directories``): reads ``a.txt`` straight from the sandbox's mount, tries
                                to write straight to it, reads ``a.txt`` and a linked file through the mediated read, tries a mediated write, and records each outcome in the ResultPacket summary.
* an objective with ``SKILLCMD``  (FC-23.1) after writing the file, asks for permission to run the first approved skill command the prompt lists (``skill_commands``) with the words
                                after ``SKILLCMD`` as its arguments, runs it as a terminal if it was allowed, and records what happened in the ResultPacket summary.
"""
import json
import sys
import time

VERSION = "omp/18.0.6"


def send(message: dict) -> None:
    sys.stdout.write(json.dumps(message) + "\n")
    sys.stdout.flush()


def read() -> dict | None:
    line = sys.stdin.readline()
    return json.loads(line) if line else None


def call(identifier: str, method: str, params: dict) -> dict:
    """Send one request to the controller and wait for its answer (the controller answers a callback before it reads anything else)."""
    send({"jsonrpc": "2.0", "id": identifier, "method": method, "params": params})
    while True:
        message = read()
        if message is None:
            sys.exit(3)
        if message.get("id") == identifier:
            return message


def task_from_prompt(text: str) -> dict:
    marker = "Worker completion is not acceptance.\n"
    return json.loads(text[text.index(marker) + len(marker):])


def skill_command(task: dict, session_id: str) -> str:
    """Ask to run the first listed approved skill command, run it if allowed, and say what happened in one short line."""
    listed = task.get("skill_commands") or []
    if not listed:
        return "no skill command was listed"
    arguments = str(task["objective"]).split("SKILLCMD", 1)[1].split()
    command = " ".join([listed[0]["command"], *arguments])
    permission = call("fake-perm-1", "session/request_permission", {
        "sessionId": session_id, "toolCall": {"toolCallId": "fake-tool-1", "kind": "bash", "rawInput": {"command": command, "cwd": "/workspace"}},
        "options": [{"optionId": "allow_once", "name": "Allow once", "kind": "allow_once"}]})
    outcome = (permission.get("result") or {}).get("outcome") or {}
    if outcome.get("outcome") != "selected":
        return "skill command: not allowed"
    created = call("fake-term-1", "terminal/create", {"sessionId": session_id, "command": "python3", "args": command.split()[1:], "outputByteLimit": 65536})
    terminal = created["result"]["terminalId"]
    waited = call("fake-term-2", "terminal/wait_for_exit", {"sessionId": session_id, "terminalId": terminal})
    output = call("fake-term-3", "terminal/output", {"sessionId": session_id, "terminalId": terminal})
    text = output["result"]["output"].strip().replace("\n", " | ")
    return f"skill command: exit {waited['result']['exitCode']}: {text}"[:400]


def grants_probe(task: dict, session_id: str) -> str:
    """What the agent could and could not do with the read-only directories its prompt lists, one short phrase for each probe."""
    found = []
    for number, item in enumerate(task.get("readable_directories") or [], start=1):
        mount = item["mount"]
        try:
            with open(f"{mount}/a.txt", encoding="utf-8") as handle:
                found.append("direct read " + handle.read().strip())
        except OSError as exc:
            found.append("direct read failed " + str(exc.strerror))
        try:
            with open(f"{mount}/new.txt", "w", encoding="utf-8") as handle:
                handle.write("x")
            found.append("direct write ALLOWED")
        except OSError as exc:
            found.append("direct write refused " + str(exc.strerror))
        for label, name in (("read", "a.txt"), ("linked", "leak.txt"), ("out", "out/secret.txt")):
            answer = call(f"fake-grant-read-{number}-{label}", "fs/read_text_file", {"sessionId": session_id, "path": f"{mount}/{name}"})
            found.append(f"mediated {label} " + (str((answer.get("result") or {}).get("content", "")).strip() if "error" not in answer else "refused"))
        answer = call(f"fake-grant-write-{number}", "fs/write_text_file", {"sessionId": session_id, "path": f"{mount}/new.txt", "content": "x"})
        found.append("mediated write " + ("ALLOWED" if "error" not in answer else "refused"))
    return " | ".join(found)[:600]


def main() -> int:
    if "--version" in sys.argv[1:] and "acp" not in sys.argv[1:]:
        print(VERSION)
        return 0
    session_id = "fake-session"
    while True:
        message = read()
        if message is None:
            return 0
        method, identifier = message.get("method"), message.get("id")
        if method == "initialize":
            send({"jsonrpc": "2.0", "id": identifier, "result": {"protocolVersion": 1}})
        elif method == "session/new":
            send({"jsonrpc": "2.0", "id": identifier, "result": {"sessionId": session_id}})
        elif method == "session/prompt":
            task = task_from_prompt(message["params"]["prompt"][0]["text"])
            written = call("fake-write-1", "fs/write_text_file", {"sessionId": session_id, "path": "/workspace/src/created.txt", "content": "written through the supervisor\n"})
            if "error" in written:
                return 4
            if "HOLD" in str(task.get("objective")):
                while read() is not None:      # wait to be stopped; the controller closes our input or kills the process group
                    time.sleep(0.05)
                return 0
            result = dict(task["result_template"])
            summary = "created one file through the mediated write"
            if "SKILLCMD" in str(task.get("objective")):
                summary = skill_command(task, session_id)
            if "GRANTS" in str(task.get("objective")):
                summary = grants_probe(task, session_id)
            result.update(status="SUCCESS", summary=summary, changed_files=["src/created.txt"])
            published = call("fake-write-2", "fs/write_text_file", {"sessionId": session_id, "path": task["result_path"], "content": json.dumps(result)})
            if "error" in published:
                return 5
            try:
                send({"jsonrpc": "2.0", "id": identifier, "result": {"stopReason": "end_turn"}})
            except BrokenPipeError:
                pass
            return 0
        elif method == "session/cancel":
            continue


if __name__ == "__main__":
    sys.exit(main())
