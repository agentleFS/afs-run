import base64
import hashlib
import http.server
import json
import os
from pathlib import Path
import runpy
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from urllib.parse import parse_qsl

app = runpy.run_path('afs-run')


def jwt(age=900, ahead=0):
    now = int(time.time()) + ahead
    def part(value):
        return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip('=')
    return '.'.join([part(dict(typ='at+jwt')), part(dict(
        iat=now, exp=now+age, sub='agent', iss='https://example.org',
        aud='https://example.org', act=dict(sid='session'), afs_seat='1'
    )), secrets.token_urlsafe()])


class Security(unittest.TestCase):
    def test_only_exchanged_agent_reaches_worker(self):
        machine = [secrets.token_urlsafe(), secrets.token_urlsafe()]
        agent = jwt()
        def check(token, ttl=900):
            return app['agent_token']('https://example.org', dict(
                access_token=token, expires_in=ttl, token_type='Bearer',
                issued_token_type=app['ACCESS']), machine)
        self.assertEqual(check(agent), agent)
        for value in [*machine, jwt(901), jwt(-1), secrets.token_urlsafe()]:
            with self.assertRaises(ValueError):
                check(value)
        with self.assertRaises(ValueError):
            check(agent, 901)
        machine.append(agent)
        with self.assertRaises(ValueError):
            check(agent)

    def test_origin(self):
        for url in ['http://example.org', 'https://host@evil', 'https://host/path',
                    'http://localhost.evil', 'http://127.0.0.1@evil']:
            with self.assertRaises(ValueError):
                app['origin'](url)

    def test_storage(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'state'
            app['save'](path, dict(n=1))
            app['save'](path, dict(n=2))
            self.assertEqual(app['read'](path), dict(n=2))
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                app['read'](path)
            link = Path(d)/'link'
            link.symlink_to(path)
            path.chmod(0o600)
            with self.assertRaises(OSError):
                app['read'](link)
            os.chmod(d, 0o755)
            with self.assertRaises(ValueError):
                app['private'](Path(d))

    def test_hook_name(self):
        self.assertEqual(app['encoded']('../a/~é'), '%2E%2E%2Fa%2F%7E%C3%A9')

    def test_delegation_reads_rotated_file_and_fails_closed(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'token'
            parent = jwt()
            with patch.dict(os.environ, AFS_TOKEN_FILE=str(path), AFS_TOKEN=parent):
                with self.assertRaises(FileNotFoundError):
                    app['parent_token']('https://example.org')
                app['save'](path, parent)
                with self.assertRaises(ValueError):
                    app['parent_token']('https://another.example.org')
                rotated = jwt()
                app['save'](path, rotated)
                self.assertEqual(app['parent_token']('https://example.org'), rotated)
                app['save'](path, jwt(-1))
                with self.assertRaises(ValueError):
                    app['parent_token']('https://example.org')

    def test_server_clock_may_be_slightly_ahead(self):
        for ahead in (0, 2, 30, 55):
            app['check_agent']('https://example.org', jwt(ahead=ahead))
        for token in (jwt(ahead=120), jwt(ahead=-901), jwt(901, ahead=30)):
            with self.assertRaises(ValueError):
                app['check_agent']('https://example.org', token)


MOTHER = '00000000-0000-4000-8000-000000000001'


class Server:
    """An AgentleFS server and sign-in issuer that answer as told, over real HTTP."""

    def __init__(self):
        self.calls = []       # (path, body)
        self.exchanges = []   # statuses for the next exchanges, then 200
        self.refresh = 200
        self.lifetime = 900
        self.seat = '7'
        self.rows = []
        self.refuse = lambda ask: False   # which /api/claim calls to refuse
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                raw = self.rfile.read(int(self.headers['Content-Length'])).decode()
                body = json.loads(raw) if self.path.startswith('/api') else dict(parse_qsl(raw))
                outer.calls.append((self.path, body))
                status, reply = outer.answer(self.path, body)
                data = json.dumps(reply).encode()
                self.send_response(status)
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.http = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.url = 'http://127.0.0.1:%d' % self.http.server_port
        threading.Thread(target=self.http.serve_forever, daemon=True).start()

    def token(self, agent=MOTHER):
        now = int(time.time())
        part = lambda v: base64.urlsafe_b64encode(json.dumps(v).encode()).decode().rstrip('=')
        return '.'.join([part(dict(typ='at+jwt')), part(dict(
            iat=now, exp=now + self.lifetime, sub=agent, iss=self.url, aud=self.url,
            act=dict(sid='session'), afs_seat=self.seat)), secrets.token_urlsafe()])

    def answer(self, path, body):
        if path == '/oauth/token':
            status = self.exchanges.pop(0) if self.exchanges else 200
            return status, dict(access_token=self.token(), issued_token_type=app['ACCESS'],
                                token_type='Bearer', expires_in=self.lifetime) if status == 200 else {}
        if path == '/refresh':
            return self.refresh, {}
        if path == '/api/whoami':
            return 200, dict(me=dict(kind='agent', id=MOTHER))
        if path == '/api/fetch':
            return 200, dict(my_rows=self.rows)
        return (403, {}) if self.refuse(body) else (200, {})

    def paths(self, path):
        return [body for p, body in self.calls if p == path]


def alive(pid):
    try:
        return Path('/proc/%d/stat' % pid).read_text().rsplit(')', 1)[1].split()[0] != 'Z'
    except (FileNotFoundError, ProcessLookupError):
        return False


# Runs main() with the second connection's first address hanging and a second address to try.
HANG = '''
import os, runpy, socket, sys, time
app = runpy.run_path('afs-run')
real, count = socket.create_connection, 0
class Slow(socket.socket):
    def connect(self, address):
        if address[1] == 1:
            open(os.environ['MARK'], 'w').close()
            time.sleep(4)
            raise TimeoutError()
        super().connect(address)
def connect(address, *args, **kwargs):
    global count
    count += 1
    if count != 2:
        return real(address, *args, **kwargs)
    lookup, plain = socket.getaddrinfo, socket.socket
    entry = lambda port: (socket.AF_INET, socket.SOCK_STREAM, 6, '', (address[0], port))
    socket.getaddrinfo, socket.socket = lambda *_: [entry(1), entry(address[1])], Slow
    try:
        return real(address, *args, **kwargs)
    finally:
        socket.getaddrinfo, socket.socket = lookup, plain
socket.create_connection = connect
sys.exit(app['main']())
'''


@unittest.skipUnless(sys.platform == 'linux', 'afs-run supports Linux only')
class Worker(unittest.TestCase):
    def setUp(self):
        self.server = Server()
        self.addCleanup(self.server.http.server_close)
        self.addCleanup(self.server.http.shutdown)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name)
        self.sign_in()

    def sign_in(self, valid=3600):
        folder = self.home / '.afs-run' / hashlib.sha256(self.server.url.encode()).hexdigest()
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        folder.parent.chmod(0o700)
        app['save'](folder / 'session', dict(
            issuer=self.server.url, endpoint=self.server.url + '/refresh', client='c', server=self.server.url,
            mother=MOTHER, access='machine', refresh='rotating', until=time.time() + valid))

    def start(self, script, *options, program=('afs-run',), agent=MOTHER, **env):
        process = subprocess.Popen(
            [sys.executable, *program, '--server', self.server.url, 'run', *options, agent, '--', 'sh', '-c', script],
            env=dict(PATH=os.environ['PATH'], HOME=str(self.home), **env),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            preexec_fn=lambda: os.umask(0o027))
        self.addCleanup(process.communicate)
        self.addCleanup(process.kill)
        return process

    def launch(self, script, *options, **kwargs):
        process = self.start(script, *options, **kwargs)
        out, _ = process.communicate(timeout=20)
        return process.returncode, out

    def gone(self, pid, seconds=2):
        deadline = time.monotonic() + seconds
        while alive(pid) and time.monotonic() < deadline:
            time.sleep(0.02)
        return not alive(pid)

    def test_exit_status(self):
        for code in (0, 7, 143):
            self.assertEqual(self.launch('exit %d' % code)[0], code)
        for sig in (signal.SIGTERM, signal.SIGKILL, signal.SIGINT):
            self.assertEqual(self.launch('kill -%d $$' % sig)[0], 128 + sig)

    def test_worker_keeps_callers_umask_and_token_file_stays_private(self):
        _, out = self.launch('umask; stat -c %a "$AFS_TOKEN_FILE"')
        self.assertEqual(out.split(), ['0027', '600'])

    def test_background_process_ends_with_the_command(self):
        code, out = self.launch('sleep 60 >/dev/null 2>&1 & echo $!')
        self.assertEqual(code, 0)
        self.assertTrue(self.gone(int(out)))

    # Stopping (AgentleFS 879)

    def test_stop_during_a_connect_with_another_address_to_try(self):
        mark = self.home / 'mark'
        process = self.start('echo $$; exec sleep 60', '--renew-every', '1', program=('-c', HANG), MARK=str(mark))
        pid = int(process.stdout.readline())
        deadline = time.monotonic() + 5
        while not mark.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(mark.exists())
        process.terminate()
        self.assertEqual(process.wait(timeout=3), 1)
        self.assertTrue(self.gone(pid))

    def test_stop_signals_together(self):
        stops = [signal.SIGTERM, signal.SIGHUP, signal.SIGINT]
        for turn in range(15):
            process = self.start('trap "" TERM HUP INT; echo $$; while :; do sleep 1; done')
            pid = int(process.stdout.readline())
            # Held still while they arrive, so all are pending at once when it goes on.
            process.send_signal(signal.SIGSTOP)
            for i in range(3):
                process.send_signal(stops[(turn + i) % 3])
            process.send_signal(signal.SIGCONT)
            self.assertEqual(process.wait(timeout=5), 1)
            self.assertTrue(self.gone(pid))

    # Renewal (AgentleFS 881)

    CHANGED = 'while [ "$(cat "$AFS_TOKEN_FILE")" = "$AFS_TOKEN" ]; do sleep 0.05; done; echo renewed'

    def test_brief_failures_are_retried(self):
        for status in (429, 500, 503):
            self.server.exchanges = [200, status]
            self.server.calls.clear()
            self.assertEqual(self.launch(self.CHANGED, '--renew-every', '1'), (0, 'renewed\n'))
            self.assertEqual(len(self.server.paths('/oauth/token')), 3)

    def test_retries_stop_at_expiry(self):
        self.server.lifetime = 4
        self.server.exchanges = [200] + [503] * 50
        start = time.monotonic()
        self.assertEqual(self.launch('sleep 60', '--renew-every', '1')[0], 1)
        self.assertLess(time.monotonic() - start, 7)
        self.assertLess(len(self.server.paths('/oauth/token')), 7)

    def test_refusal_or_changed_seat_stops_at_once(self):
        for status in (400, 401, 403, 404):
            self.server.exchanges = [200, status]
            self.server.calls.clear()
            self.assertEqual(self.launch('sleep 60', '--renew-every', '1')[0], 1)
            self.assertEqual(len(self.server.paths('/oauth/token')), 2)
        process = self.start('echo; sleep 60', '--renew-every', '1')
        process.stdout.readline()
        self.server.seat = '8'
        self.assertEqual(process.wait(timeout=5), 1)

    def test_machine_refresh_is_not_repeated(self):
        self.sign_in(valid=31.5)
        self.server.refresh = 503
        self.assertEqual(self.launch('sleep 60', '--renew-every', '2')[0], 1)
        self.assertEqual(len(self.server.paths('/refresh')), 1)

    # Giving back (AgentleFS 880)

    def held(self, *numbers):
        return [dict(thing=dict(id='row' + n), claims=[dict(column='worker', claim_number=n)]) for n in numbers]

    def released(self):
        return [(c['target'], c['claim_number'], 'reason' in c) for c in self.server.paths('/api/claim')]

    def test_tasks_then_seat_are_given_back(self):
        self.server.rows = [*self.held('41', '42'), dict(thing=dict(id='mine, not held'))]
        self.assertEqual(self.launch('exit 3')[0], 3)
        self.assertEqual(self.released(), [('row41', '41', True), ('row42', '42', True), (MOTHER, '7', False)])
        self.assertEqual(self.server.paths('/api/fetch')[0], dict(target='me', mark=False))

    def test_given_back_after_a_stop(self):
        self.server.rows = self.held('41')
        process = self.start('echo; sleep 60')
        process.stdout.readline()
        process.terminate()
        self.assertEqual(process.wait(timeout=5), 1)
        self.assertEqual(self.released(), [('row41', '41', True), (MOTHER, '7', False)])

    def test_given_back_when_the_command_cannot_start(self):
        process = subprocess.run([sys.executable, 'afs-run', '--server', self.server.url, 'run', MOTHER, '--', '/missing'],
                                 env=dict(HOME=str(self.home)), capture_output=True, timeout=20)
        self.assertEqual(process.returncode, 1)
        self.assertEqual(self.released(), [(MOTHER, '7', False)])

    def test_refused_reason_and_refused_task(self):
        self.server.rows = self.held('41', '42')
        self.server.refuse = lambda c: 'reason' in c or c['claim_number'] == '41'
        self.assertEqual(self.launch('exit 0')[0], 0)
        self.assertEqual(self.released(), [('row41', '41', True), ('row41', '41', False),
                                           ('row42', '42', True), ('row42', '42', False), (MOTHER, '7', False)])

    def test_seat_shared_on_this_machine_outlives_the_first_exit(self):
        first, second = (self.start('echo; sleep 60') for _ in range(2))
        for process in (first, second):
            process.stdout.readline()
        first.terminate()
        first.wait(timeout=5)
        self.assertEqual(self.released(), [])
        second.terminate()
        second.wait(timeout=5)
        self.assertEqual(self.released(), [(MOTHER, '7', False)])
        self.assertEqual([p for p in self.home.rglob(MOTHER)], [])

    def test_hook_leaves_the_seat_alone(self):
        folder = self.home / '.afs' / 'agents'
        folder.mkdir(mode=0o700, parents=True)
        app['save'](folder / 'one.json', dict(agent='@a', access_token=self.server.token(),
                                              expires_at='2099-01-01T00:00:00.000Z'))
        self.assertEqual(self.launch('exit 0', '--hook', 'one', agent='@a')[0], 0)
        self.assertEqual(self.released(), [])


class Requests(unittest.TestCase):
    def failure(self, serve):
        listener = socket.create_server(('127.0.0.1', 0))
        self.addCleanup(listener.close)
        threading.Thread(target=serve, args=(listener,), daemon=True).start()
        base = 'http://127.0.0.1:%d' % listener.getsockname()[1]
        with self.assertRaises(app['Transient']) as caught:
            app['request'](base, base + '/x', {})
        return caught.exception

    def test_total_time_limit(self):
        def trickle(listener):
            conn, _ = listener.accept()
            try:
                conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n')
                while True:
                    conn.sendall(b' ')
                    time.sleep(0.05)
            except OSError:
                pass
        limits = app['request'].__globals__
        before, limits['REQUEST_SECONDS'] = limits['REQUEST_SECONDS'], 0.5
        self.addCleanup(limits.__setitem__, 'REQUEST_SECONDS', before)
        start = time.monotonic()
        self.assertTrue(self.failure(trickle).sent)
        self.assertLess(time.monotonic() - start, 2)

    def test_unreachable_server_got_nothing(self):
        with socket.create_server(('127.0.0.1', 0)) as listener:
            base = 'http://127.0.0.1:%d' % listener.getsockname()[1]
        with self.assertRaises(app['Transient']) as caught:
            app['request'](base, base + '/x', {})
        self.assertFalse(caught.exception.sent)
