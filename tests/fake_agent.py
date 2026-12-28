#!/usr/bin/python3
"""A stand-in for the agent program, speaking the same protocol over standard input and output (tests only).

It is installed by the Stage 18a tests as the "agent program" of a worker, so the real supervisor, the real sandbox and the real result path run around it.  It reads the task the
controller wrote into the prompt and behaves by what the task's objective says:

* a task whose objective contains HANG: says one thing, then waits (so a cancel, an interrupt or a lost lease has something to stop);
* a task whose objective contains PARTIAL: writes its change, then waits (so there is partial work to keep);
* a task whose objective contains NOCHANGE: reports that nothing needed changing;
* the machine test job ("Append exactly one new final line to NOTES.md reading: ..."): appends that line to NOTES.md;
* otherwise: writes one line to the first file of its write scope, runs the task's first listed check, and reports success.
"""
import json
import re
import sys
import time

MODE = "normal"   # a test sets this to "wrong_line" (the test job gets a line it did not ask for) or "no_result" (the agent ends without a result)

if "--version" in sys.argv:
    print("omp/18.0.6")
    sys.exit(0)
if "acp" not in sys.argv:
    sys.exit(2)

SESSION = "session-fake"
counter = [1000]


def send(value):
    sys.stdout.write(json.dumps(value) + "\n")
    sys.stdout.flush()


def receive():
    line = sys.stdin.readline()
    return json.loads(line) if line else None


def ask(method, params):
    counter[0] += 1
    request_id = counter[0]
    send({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params})
    while True:
        message = receive()
        if message is None:
            sys.exit(1)
        if message.get("id") == request_id and "method" not in message:
            if "error" in message:
                raise RuntimeError(message["error"])
            return message["result"]


def say(text):
    send({"jsonrpc": "2.0", "method": "session/update", "params": {"sessionId": SESSION, "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": text}}}})


def work(prompt_id, body):
    objective = body.get("objective", "")
    say("Reading the task.")
    if "QUESTION" in objective:
        ask("fs/write_text_file", {"sessionId": SESSION, "path": "/workspace/.forgecommand-question.json", "content": json.dumps({"question": "Which color should I use?"})})
        reply = json.loads(ask("fs/read_text_file", {"sessionId": SESSION, "path": "/workspace/.forgecommand-reply.json"})["content"])
        if reply.get("answer") != "Blue":
            raise RuntimeError("The expected reply did not arrive in the live session")
    if "HANG" in objective:
        say("Taking my time.")
        time.sleep(3600)
    scope = body["allowed_write_scope"]
    if "PARTIAL" in objective:
        ask("fs/write_text_file", {"sessionId": SESSION, "path": "/workspace/" + scope[0], "content": "partial work\n"})
        say("Half way there.")
        time.sleep(3600)
    match = re.search(r"Append exactly one new final line to (\S+) reading: (.+?)(?: Then run|$)", objective)
    changed = []
    if "NOCHANGE" in objective:
        status = "NO_CHANGE"
    elif match:
        path, line = match.group(1), match.group(2).strip()
        if MODE == "wrong_line":
            line = "this is not the line that was asked for"
        old = ask("fs/read_text_file", {"sessionId": SESSION, "path": "/workspace/" + path})["content"]
        ask("fs/write_text_file", {"sessionId": SESSION, "path": "/workspace/" + path, "content": old + line + "\n"})
        changed, status = [path], "SUCCESS"
    else:
        path = scope[0]
        ask("fs/write_text_file", {"sessionId": SESSION, "path": "/workspace/" + path, "content": "# changed by the worker\n"})
        changed, status = [path], "SUCCESS"
    checks = body.get("required_checks") or []
    if checks and status != "NO_CHANGE":
        argv = checks[0].split()
        ask("session/request_permission", {"sessionId": SESSION, "toolCall": {"toolCallId": "tc-check", "kind": "execute", "rawInput": {"command": argv[0], "args": argv[1:]}},
                                            "options": [{"optionId": "allow", "kind": "allow_once"}, {"optionId": "deny", "kind": "reject_once"}]})
        terminal = ask("terminal/create", {"sessionId": SESSION, "command": argv[0], "args": argv[1:]})["terminalId"]
        ask("terminal/wait_for_exit", {"sessionId": SESSION, "terminalId": terminal})
        ask("terminal/output", {"sessionId": SESSION, "terminalId": terminal})
        ask("terminal/release", {"sessionId": SESSION, "terminalId": terminal})
    if MODE == "no_result":
        sys.exit(0)
    say("Writing the result.")
    result = dict(body["result_template"])
    result.update(status=status, summary="done by the fake agent", changed_files=changed, checks_run=checks[:1] if changed else [])
    ask("fs/write_text_file", {"sessionId": SESSION, "path": body["result_path"], "content": json.dumps(result)})
    send({"jsonrpc": "2.0", "id": prompt_id, "result": {"stopReason": "end_turn"}})


while True:
    message = receive()
    if message is None:
        break
    method = message.get("method")
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": message["id"], "result": {"protocolVersion": 1, "agentCapabilities": {}}})
    elif method == "session/new":
        send({"jsonrpc": "2.0", "id": message["id"], "result": {"sessionId": SESSION}})
    elif method == "session/prompt":
        text = message["params"]["prompt"][0]["text"]
        work(message["id"], json.loads(text.split("Worker completion is not acceptance.\n", 1)[1]))
