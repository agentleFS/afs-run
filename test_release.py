import contextlib
import io
import json
import unittest

import release


class GitHub:
    """Answers the gh commands release.py sends, and keeps the changes it asks for."""

    def __init__(self, tags=(), main='c' * 40, tests='success', protected=True):
        self.tags, self.main, self.tests, self.protected = dict(tags), main, tests, protected
        self.releases, self.runs, self.changes = [], [], []
        self.approve = 'success'

    def __call__(self, *a):
        path = a[-1] if a[0] == 'api' and '-f' not in a and '--jq' not in a else ''
        if '--jq' in a:
            return ''.join('%s %s\n' % t for t in self.tags.items())
        if path.endswith('/heads/main'):
            return json.dumps(dict(object=dict(sha=self.main)))
        if 'check-runs' in path:
            done = self.tests in ('success', 'failure')
            return json.dumps(dict(check_runs=[] if not self.tests else [
                dict(status='completed' if done else 'in_progress', conclusion=self.tests if done else None)]))
        if path.endswith('/environments'):
            rules = [dict(type='required_reviewers')] if self.protected else []
            return json.dumps(dict(environments=[dict(name='release', protection_rules=rules)]))
        if path.endswith('/rulesets'):
            return json.dumps([dict(target='tag', enforcement='active')])
        if path.endswith('/releases'):
            return json.dumps([self.releases])
        if a[:2] == ('run', 'list'):
            return json.dumps(self.runs)
        self.changes.append(a)
        if '-f' in a:
            tag = a[a.index('-f') + 1].rsplit('/', 1)[1]
            assert tag not in self.tags
            self.tags[tag] = self.main
        if a[:2] == ('workflow', 'run'):
            self.runs = [dict(databaseId=len(self.changes), status='completed', conclusion=self.approve, url='run')]
            if self.approve == 'success':
                self.draft(a[-1])
        if a[:2] == ('release', 'edit'):
            self.releases[0]['draft'] = False
        return ''

    def draft(self, tag, assets=release.ASSETS):
        self.releases = [dict(tag_name=tag, draft=True, html_url='url', assets=[dict(name=n) for n in assets])]


class Release(unittest.TestCase):
    def setUp(self):
        for key, value in dict(gh=release.gh, WAIT=0, STEP=0).items():
            self.addCleanup(setattr, release, key, getattr(release, key))
            setattr(release, key, value)

    def on(self, github, action, size='patch'):
        release.gh = github
        with contextlib.redirect_stdout(io.StringIO()):
            getattr(release, action)(size)
        return github

    def test_next_version(self):
        old = {'v0.9.0': 'a', 'v0.10.2': 'b', 'v0.2.0': 'a', 'v9': 'a', 'v1.0.0-rc1': 'a', 'nightly': 'a'}
        for tags, size, expected in (({}, 'patch', 'v0.1.0'), (old, 'patch', 'v0.10.3'),
                                     (old, 'minor', 'v0.11.0'), (old, 'major', 'v1.0.0')):
            github = self.on(GitHub(tags), 'bump', size)
            self.assertEqual(set(github.tags) - set(tags), {expected})
            self.assertEqual(github.tags[expected], github.main)

    def test_an_unchanged_main_keeps_its_version(self):
        github = self.on(GitHub({'v0.1.0': 'c' * 40}), 'bump')
        self.assertEqual(github.changes, [])

    def test_nothing_is_tagged_unless_main_passed_its_tests(self):
        for tests in ('failure', 'running', None):
            github = GitHub(tests=tests)
            with self.assertRaises(SystemExit):
                self.on(github, 'bump')
            self.assertEqual(github.changes, [])

    def test_publish_tags_signs_and_publishes_once(self):
        github = self.on(GitHub({'v0.1.0': 'a'}), 'publish')
        self.assertIn('v0.1.1', github.tags)
        self.assertFalse(github.releases[0]['draft'])
        changes = len(github.changes)
        self.on(github, 'publish')
        self.assertEqual(len(github.changes), changes)

    def test_publish_after_bump_keeps_the_version(self):
        github = self.on(self.on(GitHub(), 'bump'), 'publish')
        self.assertEqual(set(github.tags), {'v0.1.0'})

    def test_publish_changes_nothing_without_protection(self):
        github = GitHub(protected=False)
        with self.assertRaises(SystemExit):
            self.on(github, 'publish')
        self.assertEqual(github.changes, [])

    def test_signing_can_be_tried_again(self):
        github = GitHub()
        github.approve = 'failure'
        with self.assertRaises(SystemExit):
            self.on(github, 'publish')
        github.approve = 'success'
        self.on(github, 'publish')
        self.assertEqual(set(github.tags), {'v0.1.0'})
        self.assertFalse(github.releases[0]['draft'])

    def test_refused_signing_or_wrong_files_are_not_published(self):
        refused, odd = GitHub(), GitHub({'v0.1.0': 'c' * 40})
        refused.approve = 'failure'
        odd.draft('v0.1.0', ['afs-run'])
        for github in (refused, odd):
            with self.assertRaises(SystemExit):
                self.on(github, 'publish')
            self.assertFalse(any(c[:2] == ('release', 'edit') for c in github.changes))
