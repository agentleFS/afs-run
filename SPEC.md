# afs-run specification

What `afs-run` does on the wire and on disk, for anyone reviewing it, running it or
writing a compatible client. **Status: draft, before the first release.** It may change
until v1.0.0. MUST, SHOULD and MAY are used as in RFC 2119. The server's own rules are
the server's to define; this describes only what the client relies on.

## Terms

- **Resource**: the AgentleFS server's origin, given as `--server`.
- **Issuer**: the origin that signs a person's machine in, given as `--issuer`.
- **Mother**: the agent, named by UUID, that a machine sign-in is bound to.
- **Worker**: the command `afs-run` starts, acting as one agent.
- **Seat**: the server's lease that lets one session drive an agent.

## Origins and requests

- The resource and issuer MUST be bare origins (scheme, host, optional port). They MUST
  use `https`, except `http` on `127.0.0.1` for tests.
- Every request goes directly to its origin. Redirects and proxy variables are not
  followed. Each network step may take 5 seconds and a whole request 10. A response over 64
  KiB is refused (16 MiB when listing tasks), as is a token request form over 16 KiB.
- A name lookup cannot be interrupted. A stalled resolver can hold up any time limit here,
  and a stop, until it gives up.

## Machine sign-in (`login`)

1. Read `<issuer>/.well-known/oauth-authorization-server` (RFC 8414). Its `issuer` MUST
   equal `--issuer`, and the endpoints used MUST be on that origin.
2. Start the device flow (RFC 8628) with the public `client_id`. `verification_uri` MUST
   be on the issuer's origin. Print it with the user code to standard error.
3. Poll, honouring `interval` and `slow_down`, for at most 30 minutes.
4. The reply MUST be a bearer token with `expires_in` and a refresh token. Each refresh
   MUST return a new refresh token.

The mother's UUID is stored with the sign-in and checked locally. This is a guard against
mistakes, not a limit on a stolen credential; the issuer or resource must enforce that.

## Token exchange

`POST <resource>/oauth/token`, form-encoded (RFC 8693):

| Parameter | Value |
| --- | --- |
| `grant_type` | `urn:ietf:params:oauth:grant-type:token-exchange` |
| `subject_token_type` | `urn:ietf:params:oauth:token-type:access_token` |
| `subject_token` | `run`: the machine access token. `delegate`: the parent agent's current token |
| `agent` | The agent to act as |

The response MUST carry a bearer `access_token`, the access-token `issued_token_type`,
`expires_in` from 1 to 900, and no refresh token. The token MUST differ from the
credentials used to get it.

The agent token is a JWT with `typ` `at+jwt`, `iss` and `aud` equal to the resource, and
`sub`, `act.sid`, `afs_seat`, `iat` and `exp`. Its lifetime MUST be at most 900 seconds. An
`iat` up to 60 seconds ahead of the local clock is accepted; an expired token is not. These
are sanity checks. **The client does not verify the signature**: only the resource can.

For `delegate`, `act.sub` MUST be the parent's UUID as unpadded base64url of its 16 bytes,
`act.sid` MUST be the parent's session, `act.act` MUST be present, and the token MUST NOT
outlive the parent's.

## Worker contract

- `AFS_TOKEN` is the agent token at launch. It is never the machine credential.
- `AFS_TOKEN_FILE` is the absolute path of a file (mode 0600) holding the current raw agent
  token, replaced atomically. A long-running worker MUST reopen it for each call.
- The worker inherits the rest of the environment and the caller's umask, and runs in its
  own session and process group.
- The token is exchanged again every `--renew-every` seconds (1 to 450, default 300) or
  halfway to expiry, whichever is sooner, and on `SIGUSR1`. The new token MUST keep the same
  `sub`, `afs_org`, `act` and `afs_seat`.
- If a renewal gets no usable answer (no connection, a timeout, a 429 or a 5xx), it is tried
  again after growing, randomized waits of up to 60 seconds, never past the token's expiry. A
  machine refresh that may have reached the issuer is not repeated by that launch, because its
  token rotates. A later launch does send it again, and may need a new sign-in.
- On refusal, a changed seat, expiry or interruption, and also when the command exits, the
  process group gets `SIGTERM` and then `SIGKILL`, after a grace of 0.6 seconds for `run`,
  halved for each level of `delegate`.
  Background processes left in the group do not outlive the command.
- Once the command is dead, `afs-run` uses the worker's token to give back what it holds:
  each claim in `my_rows` (`POST <resource>/api/fetch` for `me`), with a reason, or without
  one if the reason is refused; then the agent's seat, even if giving back a task failed
  (`POST <resource>/api/claim`, action `release`). This takes at most 6 seconds. Whatever
  cannot be given back lapses on the server.
- Launches of one agent on one machine share its seat, hook mode included. Only the last to
  exit gives anything back, and not if it is in hook mode. When a parent is stopped, a `delegate` beneath it may be killed before it finishes.
- `delegate` reads only the parent's `AFS_TOKEN` and `AFS_TOKEN_FILE`. It never falls back to
  the machine sign-in.

The exit status is the worker's own, or 128 plus the signal number if a signal ended it.
A failure of `afs-run` itself exits 1 with one fixed message, because server replies and
exception text can carry credentials. Bad arguments exit 2 with a usage message. `login` and
`run` refuse to start when `AFS_TOKEN_FILE` is set: inside a worker, use `delegate`.

## Hook mode (`run --hook ID`)

Reads `<data>/agents/<ID>.json`, where `<data>` is `CLAUDE_PLUGIN_DATA`, else `~/.afs`. Bytes
of the ID outside `A-Z a-z 0-9 _ -` are written `%XX`. The file holds `agent`,
`access_token` and `expires_at` (ISO 8601). The token is confirmed with
`POST <resource>/api/whoami`. It is never renewed; the worker stops when it expires.
The hook took the seat, and other sub-agents may share it, so nothing is given back.

## Storage

- `~/.afs-run/<SHA-256 of the resource origin>/session` holds one sign-in per resource, as
  plaintext JSON.
- `~/.afs-run/<same hash>/agents/<agent UUID>` is an empty lock file, held by each launch of
  that agent and removed by the last to exit. A launch killed with `SIGKILL` can leave it behind.
- Folders MUST be mode 0700 and files 0600, owned by the current user, and not symbolic
  links; anything else is refused. Refresh is serialized with a lock on the folder.
