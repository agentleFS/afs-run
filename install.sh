#!/bin/sh
set -eu
umask 077
version=${1:?supply the release tag}
case "$version" in *[!v0-9.]*) exit 1;; esac
printf '%s\n' "$version" | grep -Exq 'v[0-9]+\.[0-9]+\.[0-9]+'
/usr/bin/python3 -I -c 'import sys; sys.exit(sys.version_info < (3, 11))'
repo=agentleFS/afs-run
base=https://github.com/$repo/releases/download/$version
target=$HOME/.local/bin
mkdir -p "$target"
dir=$(mktemp -d "$target/.afs-install.XXXXXXXX")
trap 'rm -rf "$dir"' EXIT
cd "$dir"
for asset in afs-run SHA256SUMS SHA256SUMS.sigstore; do
  curl -qfsSL --proto '=https' "$base/$asset" -o "$asset"
done
cosign verify-blob --bundle SHA256SUMS.sigstore \
  --certificate-identity "https://github.com/$repo/.github/workflows/release.yml@refs/tags/$version" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
sha256sum afs-run > actual
cmp actual SHA256SUMS
chmod 755 afs-run
mv -fT afs-run "$target/afs-run"
