import base64
import json
import os
from pathlib import Path
import runpy
import secrets
import tempfile
import time
import unittest

app = runpy.run_path('afs-run')


def jwt(age=900):
    now = int(time.time())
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
