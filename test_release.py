import contextlib
import io
import json
import subprocess
import unittest
from unittest import mock

import release

MAIN = 'c' * 40


def ruleset(**changes):
    return dict(dict(id=1, target='tag', enforcement='active', bypass_actors=[],
                     conditions=dict(ref_name=dict(include=['refs/tags/v*'], exclude=[])),
                     rules=[dict(type='update'), dict(type='deletion')]), **changes)


def run(number, status='completed', conclusion='success', commit=MAIN, job='success'):
    return dict(databaseId=number, status=status, conclusion=conclusion, headSha=commit, job=job)


class GitHub:
    """Answers the gh commands release.py sends, and keeps the changes it asks for."""

    def __init__(self, tags=(), tests='success', rulesets=None, runs=(), after=None, immutable=True):
        self.tags, self.tests, self.runs, self.immutable = dict(tags), tests, list(runs), immutable
        self.main, self.released = MAIN, True
        self.rulesets = [ruleset()] if rulesets is None else rulesets
        self.after = [[run(50)]] if after is None else after  # What is listed at each look, once signing starts.
        self.changes, self.started = [], 0

    def __call__(self, *a):
        if a[:2] == ('run', 'list'):
            if self.started and self.after:
                self.runs = self.after.pop(0)
            return json.dumps(self.runs)
        if a[:2] == ('workflow', 'run'):
            assert a[-1].startswith('refs/tags/')
            self.started += 1
        elif '-f' in a:
            tag = a[a.index('-f') + 1].rsplit('/', 1)[1]
            assert tag not in self.tags
            self.tags[tag] = a[-1].removeprefix('sha=')
        elif '--jq' in a:
            return ''.join('%s %s\n' % t for t in self.tags.items())
        else:
            return json.dumps(self.read(a[-1].removeprefix(release.API)))
        self.changes.append(a)
        return ''

    def read(self, path):
        if path == '/git/ref/heads/main':
            return dict(object=dict(sha=self.main))
        if path == '/commits/%s/check-runs?check_name=test' % MAIN:
            done = self.tests in ('success', 'failure')
            return dict(check_runs=[] if not self.tests else [
                dict(status='completed' if done else 'in_progress', conclusion=self.tests if done else None)])
        if path == '/immutable-releases':
            return dict(enabled=self.immutable)
        if path.startswith('/releases/tags/'):
            if not self.released:
                raise SystemExit('release: gh api failed: Not Found')
            assert path.rsplit('/', 1)[1] in self.tags
            return dict(html_url='url')
        if path == '/rulesets':
            return [dict(id=r['id']) for r in self.rulesets]
        if path.startswith('/rulesets/'):
            return next(r for r in self.rulesets if r['id'] == int(path.rsplit('/', 1)[1]))
        number = int(path.split('/')[3])
        job = next(r['job'] for r in self.runs if r['databaseId'] == number)
        return dict(jobs=[dict(name='test', conclusion='success'), dict(name='release', conclusion=job)])


class Release(unittest.TestCase):
    def on(self, github, action, size='patch', looks=5):
        """Runs an action. Time moves only when it sleeps, one step a look."""
        clock = [0]
        time = mock.Mock(monotonic=lambda: clock[0], sleep=lambda s: clock.__setitem__(0, clock[0] + s))
        with mock.patch.multiple(release, gh=github, time=time, STEP=1, WAIT=looks), \
                contextlib.redirect_stdout(io.StringIO()):
            getattr(release, action)(size)
        return github

    def refused(self, github, action='publish', **options):
        with self.assertRaises(SystemExit) as stop:
            self.on(github, action, **options)
        self.assertIsInstance(stop.exception.code, str)
        return stop.exception.code

    def test_next_version(self):
        old = {'v0.9.0': 'a', 'v0.10.2': 'b', 'v0.2.0': 'a', 'v9': 'a', 'v1.0.0-rc1': 'a', 'nightly': 'a'}
        for tags, size, expected in (({}, 'patch', 'v0.1.0'), ({}, 'major', 'v1.0.0'), (old, 'patch', 'v0.10.3'),
                                     (old, 'minor', 'v0.11.0'), (old, 'major', 'v1.0.0')):
            github = self.on(GitHub(tags), 'bump', size)
            self.assertEqual(set(github.tags) - set(tags), {expected})

    def test_a_larger_step_after_a_merge_is_honoured_once(self):
        for size, expected in (('patch', set()), ('minor', {'v0.2.0'}), ('major', {'v1.0.0'})):
            tags = {'v0.1.0': 'a', 'v0.1.1': MAIN}
            github = self.on(self.on(GitHub(tags), 'bump', size), 'bump', size)
            self.assertEqual(set(github.tags) - set(tags), expected)
            self.assertEqual(self.on(github, 'bump').tags, github.tags)

    def test_what_others_do_while_the_tests_run_is_seen(self):
        for moved in (False, True):
            github = GitHub({'v0.1.0': 'a'}, tests='running')
            read = github.read

            def later(path):
                found = read(path)
                if 'check-runs' in path:
                    github.tests = 'success'
                    github.tags['v0.2.0'] = 'b'
                    github.main = 'b' if moved else MAIN
                return found
            github.read = later
            if moved:  # Older code must not get a higher version than the newer code just tagged.
                self.assertIn('moved', self.refused(github, 'bump'))
                self.assertEqual(github.changes, [])
            else:
                self.assertEqual(self.on(github, 'bump').tags.get('v0.2.1'), MAIN)

    def test_a_failed_test_in_the_signing_run_does_not_block_a_retry(self):
        github = GitHub({'v0.1.0': MAIN}, tests='failure', runs=[run(1, conclusion='failure', job='skipped')])
        self.assertEqual(self.on(github, 'publish').started, 1)

    def test_a_release_deleted_since_is_not_reported_as_published(self):
        github = GitHub({'v0.1.0': MAIN}, runs=[run(1)])
        github.released = False
        self.refused(github)

    def test_nothing_is_tagged_unless_main_passed_its_tests(self):
        for tests in ('failure', 'running', None):
            github = GitHub(tests=tests)
            self.refused(github, 'bump')
            self.assertEqual(github.changes, [])

    def test_publish_tags_and_signs_once(self):
        github = self.on(GitHub({'v0.1.0': 'a'}), 'publish')
        self.assertEqual((github.tags['v0.1.1'], github.started), (MAIN, 1))
        self.on(github, 'publish')
        self.assertEqual((len(github.tags), github.started), (2, 1))

    def test_publish_carries_on_with_a_run_already_started(self):
        github = GitHub({'v0.1.0': MAIN}, runs=[run(1, 'in_progress', None)])
        self.assertIn('Run this again', self.refused(github))
        github.runs = [run(1)]
        self.assertEqual(self.on(github, 'publish').changes, [])

    def test_a_retry_is_not_judged_by_the_failure_before_it(self):
        failed, waiting = run(1, conclusion='failure'), run(2, 'queued', None)
        for last, works in ((run(2), True), (run(2, conclusion='failure'), False)):
            github = GitHub({'v0.1.0': MAIN}, runs=[failed], after=[[failed], [waiting, failed], [last, failed]])
            self.on(github, 'publish') if works else self.assertIn('failed', self.refused(github))
            self.assertEqual(github.started, 1)

    def test_a_failed_duplicate_does_not_hide_the_run_that_published(self):
        github = GitHub({'v0.1.0': MAIN}, runs=[run(2, conclusion='failure'), run(1)])
        self.assertEqual(self.on(github, 'publish').changes, [])

    def test_only_a_release_job_on_the_tagged_commit_counts(self):
        for other in (run(9, commit='d' * 40), run(9, job='skipped')):
            github = GitHub({'v0.1.0': MAIN}, runs=[other], after=[[other]])
            self.refused(github)
            self.assertEqual(github.started, 1)

    def test_publish_changes_nothing_while_a_version_tag_can_move(self):
        def names(*include, exclude=()):
            return dict(ref_name=dict(include=include, exclude=exclude))
        for rulesets in ([], [ruleset(target='branch')], [ruleset(enforcement='disabled')],
                         [ruleset(enforcement='evaluate')], [ruleset(bypass_actors=[dict(actor_id=5)])],
                         [{k: v for k, v in ruleset().items() if k != 'bypass_actors'}],
                         [ruleset(rules=[dict(type='creation'), dict(type='deletion')])],
                         [ruleset(conditions=names('refs/tags/nightly*'))],
                         [ruleset(conditions=names('refs/tags/v*', exclude=['refs/tags/v1*']))]):
            github = GitHub(rulesets=rulesets)
            self.assertIn('protect', self.refused(github))
            self.assertEqual(github.changes, [])

    def test_publish_changes_nothing_while_released_files_can_change(self):
        github = GitHub(immutable=False)
        self.assertIn('immutable', self.refused(github))
        self.assertEqual(github.changes, [])

    def test_protection_may_come_from_several_rulesets(self):
        everything = dict(ref_name=dict(include=['~ALL'], exclude=[]))
        github = GitHub(rulesets=[ruleset(rules=[dict(type='update')]),
                                  ruleset(id=2, rules=[dict(type='deletion')], conditions=everything)])
        self.assertEqual(self.on(github, 'publish').started, 1)

    def test_a_github_that_fails_or_never_answers_stops_it(self):
        for result in (dict(side_effect=subprocess.TimeoutExpired('gh', 60)),
                       dict(return_value=mock.Mock(returncode=1, stderr='no'))):
            with mock.patch.object(release.subprocess, 'run', **result), self.assertRaises(SystemExit):
                release.gh('api', 'x')
