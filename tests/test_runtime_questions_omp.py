"""Qualified OMP tools across the real sandbox and ACP filesystem bridge.

The loopback inference server scripts tool calls; no model, credentials, or
external network is used. This catches OMP's pre-stat and duplicate read rules
that a fake ACP program cannot reproduce.
"""
from __future__ import annotations

import http.server
import json
import queue
import shutil
import subprocess
import threading
import time
import unittest
from pathlib import Path

from forgecommand.runtime.acp import ACPStreamDriver, OMPACPLaunch, publish_omp_acp_model_catalog, write_omp_acp_configuration
from forgecommand.runtime.omp_natives import NativesMount
from forgecommand.runtime.workspace_view import WorkspaceView
from forgecommand.runtime_questions import QUESTION_PATH, REPLY_PATH
from tests import test_runtime_questions as fixtures
from tests.private_home import user_home
from tests.test_acp_supervisor_process import SANDBOX_PROBLEM


class QualifiedOMPQuestionTests(unittest.TestCase):
    @unittest.skipIf(SANDBOX_PROBLEM is not None, 'A working bubblewrap sandbox is required')
    def test_qualified_omp_write_and_read_tools_wait_for_reply_inside_same_session(self):
        omp = shutil.which('omp')
        natives = Path(user_home()) / '.omp' / 'natives'
        if not omp or not natives.is_dir():
            self.skipTest('Installed qualified OMP and its extracted natives are required')
        if subprocess.check_output([omp, '--version'], text=True, timeout=10).strip() != 'omp/18.0.6':
            self.skipTest('The qualified OMP 18.0.6 build is required')
        world = fixtures.RuntimeQuestionTests()
        world.setUp()
        self.addCleanup(world.doCleanups)
        calls = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):  # noqa: N802
                data = json.dumps({'data': [{'id': 'probe'}]}).encode()
                self.send_response(200)
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):  # noqa: N802
                body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                index = len(calls)
                calls.append(body)
                if index < 2:
                    arguments = ({'i': 'Asking the human', 'path': QUESTION_PATH, 'content': json.dumps({'question': 'Which color?'})}
                                 if index == 0 else {'i': 'Reading human reply', 'path': REPLY_PATH})
                    delta = {'tool_calls': [{'index': 0, 'id': f'probe-{index}', 'type': 'function', 'function': {
                        'name': 'write' if index == 0 else 'read', 'arguments': json.dumps(arguments)}}]}
                    finish = 'tool_calls'
                else:
                    delta, finish = {'content': 'The reply arrived.'}, 'stop'
                self.send_response(200)
                self.send_header('Content-Type', 'text/event-stream')
                self.end_headers()
                for change, reason in ((delta, None), ({}, finish)):
                    item = {'id': 'chatprobe', 'object': 'chat.completion.chunk', 'model': 'probe',
                            'choices': [{'index': 0, 'delta': change, 'finish_reason': reason}]}
                    self.wfile.write(('data: ' + json.dumps(item) + '\n\n').encode())
                self.wfile.write(b'data: [DONE]\n\n')
                self.wfile.flush()

        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        config = write_omp_acp_configuration(root=world.root / 'config', model_identity='probe/probe',
                    inference_url=f'http://127.0.0.1:{server.server_port}', supports_developer_role=False,
                    supports_multiple_system_messages=False, context_capacity=32768, max_output_tokens=4096)
        state = world.root / 'state'
        state.mkdir()
        publish_omp_acp_model_catalog(configuration_root=config, state_dir=state)
        (world.root / 'src' / 'example.txt').write_text('sample\n')
        launch = OMPACPLaunch.build(omp_executable=Path(omp), worktree=world.root, configuration_root=config, state_dir=state,
                    model_identity='probe/probe', runtime_limit=30, read_scope=('src/**',), workspace_view=world.root / 'view',
                    network='host', natives_mount=NativesMount(natives, True))
        # The supervisor supplies only this marker in the private view, before
        # launch. The actual repository and marker never receive answer text.
        WorkspaceView.attach(world.root / 'view').write_bytes(Path(REPLY_PATH).name, b'{}\n')
        process = subprocess.Popen(launch.arguments, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=launch.environment)
        self.addCleanup(lambda: self.stop_process(process))
        lines = queue.Queue()

        def reader():
            for line in process.stdout:
                lines.put(line)
            lines.put(b'')

        threading.Thread(target=reader, daemon=True).start()
        def write(body):
            process.stdin.write(body)
            process.stdin.flush()
        driver = ACPStreamDriver(read=lambda *_: lines.get(timeout=35), write=write)
        driver.initialize()
        session = driver.new_session()
        with world.db.transaction() as connection:
            connection.execute('UPDATE runtime_runs SET session_id=?', (session,))
        world.mediator.session_id = session
        seen = []
        original = world.dispatcher.dispatch
        def dispatch(message):
            seen.append((message.get('method'), message.get('params', {}).get('path')))
            return original(message)
        world.dispatcher.dispatch = dispatch
        results, failures = [], []
        def turn():
            try:
                results.append(driver.prompt(session, f'Write a question to {QUESTION_PATH}, then read {REPLY_PATH}.', callback_dispatcher=world.dispatcher))
            except BaseException as exc:
                failures.append(exc)
        thread = threading.Thread(target=turn, daemon=True)
        thread.start()
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and not world.questions.pending(['task']) and not failures:
            time.sleep(.05)
        self.assertEqual([], failures)
        pending = world.questions.pending(['task'])
        self.assertEqual(1, len(pending))
        time.sleep(.2)
        self.assertTrue(thread.is_alive())
        self.assertLessEqual(len(calls), 2)
        world.questions.reply(pending[0]['question_id'], 'Blue', actor='operator')
        thread.join(15)
        self.assertFalse(thread.is_alive())
        self.assertEqual([], failures)
        self.assertEqual('end_turn', results[0]['stopReason'])
        self.assertIn(('fs/write_text_file', QUESTION_PATH), seen)
        self.assertGreaterEqual(seen.count(('fs/read_text_file', REPLY_PATH)), 2)
        self.assertIn('Blue', calls[2]['messages'][-1]['content'])
        self.assertEqual(b'{}\n', (world.root / 'view' / Path(REPLY_PATH).name).read_bytes())
        self.assertFalse((world.root / Path(REPLY_PATH).name).exists())
        self.assertEqual(1, len(world.db.query('SELECT * FROM runtime_runs')))

    @staticmethod
    def stop_process(process):
        if process.stdin and not process.stdin.closed:
            process.stdin.close()
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        for stream in (process.stdout, process.stderr):
            if stream:
                stream.close()
