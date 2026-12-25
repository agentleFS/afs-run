# afs-run

Runs a command as an [AgentleFS](https://agentlefs.com) agent. It signs a machine in once,
gives each worker its own short-lived credential, renews it, and stops the worker when
renewal is refused.

One file, using only the Python standard library. **Linux only**, Python 3.11 or later.

> **Not ready for use.** There is no release yet, and `login` needs a sign-in issuer that
> supports the device flow and rotating refresh tokens. AgentleFS does not offer one yet.

- [SPEC.md](SPEC.md): the protocol, the worker contract and storage.
- [SECURITY.md](SECURITY.md): the trust boundary, and how to report a vulnerability.

## Usage

Your operator supplies the server, the issuer and the public client id.

```sh
# Once per machine: sign in, bound to one agent, the "mother".
afs-run --server "$server" login --issuer "$issuer" --client-id "$client" --mother "$mother_id"

# Run a command as the mother.
afs-run --server "$server" run "$mother_id" -- mother-command

# From inside mother-command: run each worker as its own agent.
afs-run --server "$server" delegate "$worker_id" -- worker --flag

# Or use a credential an AgentleFS plugin hook has already prepared.
afs-run --server "$server" run --hook "$subagent_id" @reviewer -- worker
```

Create the mother in your project and use its permanent UUID as `mother_id`. One sign-in is
kept per server, so using a different mother means signing in again. Do not copy a sign-in
to another machine.

Give each worker a **new agent, made in its own work folder**, with no extra grants. A worker
can reach what its agent was granted, capped by the mother and the person. `delegate` does
not narrow an agent that already has wider grants.

A worker that runs for more than a few minutes must reopen `AFS_TOKEN_FILE` for each call.
`AFS_TOKEN` is only the first token. If a refresh is lost in a crash, sign in again.

## Install

Once a release is published, check out its tag and run:

```sh
sh install.sh vX.Y.Z
```

This needs curl, GNU coreutils, cmp and cosign 3. It checks the signature and the checksum
before replacing `~/.local/bin/afs-run`.

## Develop

The executable is the source. Run the tests on Linux with `python3 -m unittest`.

The latest `vX.Y.Z` tag is the version. With the GitHub CLI signed in, a maintainer runs:

```sh
python3 release.py bump      # tag main with the next version, once its tests pass
python3 release.py publish   # the same if main needs one, then sign and publish
```

Add `minor` or `major` for a larger step. The workflow signs with GitHub Actions OIDC and Sigstore's public
transparency log, so no signing key is stored, and publishes the files it signed. Before
the first release, set the repository so that only its admins can merge to `main` or create a `v*` tag, no one
can move or delete one, and releases are immutable. `publish` checks the last two and refuses to run without
them. Anyone with write access can publish a release page by hand, so give it to no one else.

## License

[MIT](LICENSE)
