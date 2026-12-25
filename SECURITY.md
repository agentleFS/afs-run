# Security

## Reporting a vulnerability

Please do not post the details publicly. Open an issue that says only that you have a
security report, and a maintainer will arrange a private way to send it. Never include a
live token.

There is no supported release yet. Fixes go to `main`.

## What afs-run protects, and what it does not

- The worker is given only a short-lived agent token (15 minutes at most), never the
  machine sign-in.
- Credential files are readable only by your user account. They are plaintext, so **a worker
  running as you can read them**. Run only workers you trust with everything you can reach.
- `afs-run` is not a sandbox. Workers inherit your environment. A worker that leaves its
  process group, or an `afs-run` killed with `SIGKILL`, escapes the shutdown guarantee.
  A parent kills a `delegate` that outlasts its grace, so one held up by a stalled name lookup
  can leave its worker running. That worker's token still expires.
- The mother binding is checked locally and does not limit a stolen machine credential.
- Releases are signed by this repository's workflow. Someone able to run that workflow on a
  version tag could sign a malicious release.
