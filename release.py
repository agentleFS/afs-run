#!/usr/bin/env python3
"""Version and publish afs-run, for a maintainer or an agent they direct. Needs the GitHub CLI, signed in.

  release.py bump [patch|minor|major]     tag main with the next version
  release.py publish [patch|minor|major]  the same if main has moved on, then sign and publish

The latest vX.Y.Z tag is the version. Nothing in the code repeats it.
"""
import json
import re
import subprocess
import sys
import time

REPO = 'agentleFS/afs-run'
API = 'repos/' + REPO
ASSETS = {'afs-run', 'SHA256SUMS', 'SHA256SUMS.sigstore'}
WAIT, STEP = 600, 10


def gh(*args):
    done = subprocess.run(['gh', *args], capture_output=True, text=True)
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


def bump(size):
    main = json.loads(gh('api', API + '/git/ref/heads/main'))['object']['sha']
    known = versions()
    if known and known[-1][1] == main:
        print('main is already', name(known[-1][0]))
        return name(known[-1][0])
    wait_for('the tests on main', lambda: tested(main))
    tag = name(following(known[-1][0], size) if known else (0, 1, 0))
    # Refused if the tag exists, so two people at once cannot both take a version.
    gh('api', API + '/git/refs', '-f', 'ref=refs/tags/' + tag, '-f', 'sha=' + main)
    print('tagged main at', main[:7], 'as', tag)
    return tag


def require_protection():
    environments = json.loads(gh('api', API + '/environments'))['environments']
    rules = [r['type'] for e in environments if e['name'] == 'release' for r in e['protection_rules']]
    rulesets = json.loads(gh('api', API + '/rulesets'))
    if 'required_reviewers' not in rules or not any(
            r['target'] == 'tag' and r['enforcement'] == 'active' for r in rulesets):
        sys.exit('release: not published. Version tags must be protected and the release environment must require '
                 'a reviewer first (see README, Develop).')


def publish(size):
    require_protection()
    tag = bump(size)

    def release():
        found = json.loads(gh('api', '--paginate', '--slurp', API + '/releases'))
        return next((r for page in found for r in page if r['tag_name'] == tag), None)

    def latest_run():
        runs = json.loads(gh('run', 'list', '-R', REPO, '--workflow', 'release.yml', '--branch', tag, '--event',
                             'workflow_dispatch', '--limit', '1', '--json', 'databaseId,status,conclusion,url'))
        return runs[0] if runs else None

    earlier = None
    if not release():
        run = latest_run()
        if not run or run['status'] == 'completed':
            earlier = run and run['databaseId']
            gh('workflow', 'run', 'release.yml', '-R', REPO, '--ref', tag)
        print('A reviewer must approve signing', tag, 'at https://github.com/%s/actions' % REPO, flush=True)

    def signed():
        run = latest_run()
        # The new run takes a moment to be listed. Until then, do not judge it by the one before.
        if run and run['databaseId'] != earlier and run['status'] == 'completed' and run['conclusion'] != 'success':
            sys.exit('release: signing %s failed: %s' % (tag, run['url']))
        return release()

    found = wait_for('%s to be approved and signed' % tag, signed)
    if {a['name'] for a in found['assets']} != ASSETS:
        sys.exit('release: %s does not hold exactly the signed files. Not published.' % tag)
    if found['draft']:
        gh('release', 'edit', tag, '-R', REPO, '--draft=false', '--latest')
    print('published', found['html_url'] if not found['draft'] else 'https://github.com/%s/releases/tag/%s' % (REPO, tag))


if __name__ == '__main__':
    action, size = (sys.argv[1:] + ['patch'])[:2] if len(sys.argv) in (2, 3) else ('', '')
    if action not in ('bump', 'publish') or size not in ('patch', 'minor', 'major'):
        sys.exit(__doc__)
    {'bump': bump, 'publish': publish}[action](size)
