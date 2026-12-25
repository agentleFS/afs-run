#!/usr/bin/env python3
"""Version and publish afs-run, for an admin of the repository or an agent they direct. Needs the GitHub CLI,
signed in as them.

  release.py bump [patch|minor|major]     tag main with the next version
  release.py publish [patch|minor|major]  the same if main needs one, then sign and publish

The latest vX.Y.Z tag is the version. Nothing in the code repeats it.
"""
import json
import re
import subprocess
import sys
import time

REPO = 'agentleFS/afs-run'
API = 'repos/' + REPO
WAIT, STEP = 600, 10


def gh(*args):
    try:
        done = subprocess.run(['gh', *args], capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        sys.exit('release: GitHub did not answer. Run this again to carry on.')
    if done.returncode:
        sys.exit('release: gh %s failed: %s' % (' '.join(args[:3]), done.stderr.strip()))
    return done.stdout


def wait_for(what, check):
    deadline = time.monotonic() + WAIT
    while True:
        found = check()
        if found:
            return found
        if time.monotonic() >= deadline:
            sys.exit('release: still waiting for %s. Run this again to carry on.' % what)
        time.sleep(STEP)


def versions():
    """Every version, oldest first, as ((major, minor, patch), commit)."""
    lines = gh('api', '--paginate', API + '/tags', '--jq', '.[] | .name + " " + .commit.sha').splitlines()
    found = [re.fullmatch(r'v(\d+)\.(\d+)\.(\d+) (\w+)', line) for line in lines]
    return sorted((tuple(int(n) for n in m.groups()[:3]), m[4]) for m in found if m)


def following(version, size):
    major, minor, patch = version
    return {'major': (major + 1, 0, 0), 'minor': (major, minor + 1, 0), 'patch': (major, minor, patch + 1)}[size]


def name(version):
    return 'v%d.%d.%d' % version


def tested(commit):
    runs = json.loads(gh('api', API + '/commits/%s/check-runs?check_name=test' % commit))['check_runs']
    if any(run['status'] == 'completed' and run['conclusion'] != 'success' for run in runs):
        sys.exit('release: the tests failed on main at %s. Nothing was tagged.' % commit[:7])
    return bool(runs) and all(run['status'] == 'completed' for run in runs)


def head():
    return json.loads(gh('api', API + '/git/ref/heads/main'))['object']['sha']


def plan(main, size):
    """The version main has, and the one it should have: the step asked for above the code before it."""
    known = versions()
    before = max((v for v, commit in known if commit != main), default=(0, 0, 0))
    here = max((v for v, commit in known if commit == main), default=(0, 0, 0))
    return here, max(here, following(before, size), (0, 1, 0))


def bump(size):
    main = head()
    here, wanted = plan(main, size)
    if here == wanted:
        print('main is already', name(here))
        return name(here), main
    wait_for('the tests on main', lambda: tested(main))
    # Others may have merged or tagged meanwhile. Older code must not get the higher version.
    if head() != main:
        sys.exit('release: main has moved on. Nothing was tagged. Run this again.')
    wanted = plan(main, size)[1]
    # Refused if the tag exists, so two people at once cannot both take a version.
    gh('api', API + '/git/refs', '-f', 'ref=refs/tags/' + name(wanted), '-f', 'sha=' + main)
    print('tagged main at', main[:7], 'as', name(wanted))
    return name(wanted), main


def require_protection():
    """A moved tag would be signed as if it were the version, and changed files taken for the signed ones."""
    fixed = set()
    for listed in json.loads(gh('api', API + '/rulesets')):
        rules = json.loads(gh('api', API + '/rulesets/%d' % listed['id']))
        names = (rules.get('conditions') or {}).get('ref_name', {})
        if (rules['target'] == 'tag' and rules['enforcement'] == 'active'
                and rules.get('bypass_actors') == []  # Left out when the caller may not see it.
                and {'refs/tags/v*', '~ALL'} & set(names.get('include', [])) and not names.get('exclude')):
            fixed |= {rule['type'] for rule in rules['rules']}
    if not {'update', 'deletion'} <= fixed:
        sys.exit('release: not published. First protect v* tags from being moved or deleted (see README, Develop).')
    if not json.loads(gh('api', API + '/immutable-releases'))['enabled']:
        sys.exit('release: not published. First turn on immutable releases (see README, Develop).')


def publish(size):
    require_protection()
    tag, commit = bump(size)

    def runs():
        found = json.loads(gh('run', 'list', '-R', REPO, '--workflow', 'release.yml', '--branch', tag, '--event',
                              'workflow_dispatch', '--json', 'databaseId,headSha,status,conclusion'))
        return [run for run in found if run['headSha'] == commit]

    def published(run):
        # A run on a branch named like the tag passes too, but skips the release job.
        jobs = json.loads(gh('api', API + '/actions/runs/%d/jobs' % run['databaseId']))['jobs']
        return any(job['name'] == 'release' and job['conclusion'] == 'success' for job in jobs)

    def outcome(ignored=()):
        """True once a run has published the tag, False if every run failed, None while that is not known."""
        found = [run for run in runs() if run['databaseId'] not in ignored]
        ended = [run for run in found if run['status'] == 'completed']
        if any(run['conclusion'] == 'success' and published(run) for run in ended):
            return True
        return False if found and len(ended) == len(found) else None

    def signed():
        done = outcome(earlier)
        if done is False:
            sys.exit('release: signing %s failed, see https://github.com/%s/actions' % (tag, REPO))
        return done

    earlier = [run['databaseId'] for run in runs() if run['status'] == 'completed']
    if not outcome():
        if len(earlier) == len(runs()):
            gh('workflow', 'run', 'release.yml', '-R', REPO, '--ref', 'refs/tags/' + tag)
        wait_for('%s to be signed and published' % tag, signed)
    # Fails if the release has been deleted since.
    print('published', json.loads(gh('api', API + '/releases/tags/' + tag))['html_url'])


if __name__ == '__main__':
    action, size = (sys.argv[1:] + ['patch'])[:2] if len(sys.argv) in (2, 3) else ('', '')
    if action not in ('bump', 'publish') or size not in ('patch', 'minor', 'major'):
        sys.exit(__doc__)
    {'bump': bump, 'publish': publish}[action](size)
