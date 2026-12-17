# afs-run

A Linux executable for trusted workers, using only the Python 3.11+ standard library.
The executable is the source. Run `python3 -m unittest` to test it.

## Before deployment

AgentleFS #48 serves RFC 8693 at `/oauth/token`. It accepts verified provider
sign-ins and agent JWTs. It does **not** ship a device issuer or rotating machine
sessions. Deployment needs a registered public client, RFC 8414 metadata at the
issuer origin, same-origin RFC 8628 endpoints and approval page, and rotating
refresh tokens. Access tokens must be accepted for this resource and keep the
same session id through rotation. Confirm the issuer, allowed reach, revocation
and isolation with the operator before enabling this. Never substitute a personal
sign-in or copy a machine login to another machine.

## Usage

Supply the trusted origins and public client id provided by your operator.
Only HTTPS is accepted except for tests on 127.0.0.1.

```sh
afs-run --server "$resource" login --issuer "$issuer" --client-id "$client" --mother "$mother_id"
afs-run --server "$resource" run "$mother_id" -- mother-command
# From inside mother-command, once per worker:
afs-run --server "$resource" delegate "$worker_id" -- worker --flag
# Separately, for a credential already prepared by a plugin hook:
afs-run --server "$resource" run --hook "$subagent_id" @reviewer -- worker
```

Create the mother in the project and use its permanent agent UUID as
`mother_id`. Complete the device code once. The launcher binds the stored
session to that UUID locally. An older unbound login needs a fresh sign-in.
To start another project with a different mother on this resource, sign in again.

Have the mother create a **different agent under each ordinary work folder**
and use the returned agent id as `worker_id`. Use a fresh agent without extra
grants. The server grants access at creation and checks the full actor chain.
Each worker has its own home and its grants, capped by the mother and the
person. Delegation cannot narrow an existing agent's broader grants by naming
a directory. Do not create workers at the project root for sibling-only work.

`delegate` reopens the parent's private token file on each exchange and checks
the parent identity, session and seat. It never reads the machine session.
It fails closed when the parent token expires or disappears. The child's
environment replaces both token variables with its own credentials. Keep
launchers attached to their parent process group for shutdown propagation.

### Trust boundary

V1 defers broker and proxy isolation. The launcher checks the mother binding.
The issuer must independently enforce any
machine-level limit on a stolen credential.

Login stores one session per resource in
`~/.afs-run` (0700, files 0600). Launchers serialize refresh and replace the
file atomically. If rotation fails or a crash loses the response, sign in again.
These files are plaintext. Unix permissions protect against other users only.
A worker running under your account can read them. Treat it as trusted with your
full reach (decision 0022). Never run untrusted code or pass other secrets via
the inherited environment. This supervisor is not a sandbox.

Each run exchanges separately. `AFS_TOKEN` is the initial agent JWT only.
Long-running workers must reopen `AFS_TOKEN_FILE` for each call (raw JWT).
The supervisor exchanges again every 300 seconds or halfway to expiry, whichever
comes first. `--renew-every SECONDS` sets the interval cap (1–450). Send SIGUSR1 to request immediate renewal in run or delegate mode. It kills the
worker process group on refusal, failed renewal or interruption. Workers escaping
the group or a supervisor killed with SIGKILL are outside this guarantee.
Hook mode reads the plugin's prepared agent file and checks it with the server.
It stops at expiry because the hook gives no authority to renew.

## Releases and installation

A maintainer must accept GitHub Actions OIDC and Sigstore's public transparency
log as the signing trust root, protect version tags and restrict the release
environment to approved reviewers. Run Test and sign manually on a reviewed
`vX.Y.Z` tag. It creates a draft with the executable, checksums and keyless
signature bundle. Publication is a separate human action. No private signing
key is stored. A compromised authorized workflow can sign malicious code.

After publication, check out the trusted tag and run `sh install.sh vX.Y.Z`
with curl, GNU coreutils, cmp and cosign 3 installed. The installer pins the
workflow identity and tag, verifies the signed manifest and compares the entire
checksum line before replacing `~/.local/bin/afs-run`. The AgentleFS take-a-shift
skill pins the bootstrap script for one-command installation.
