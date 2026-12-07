#!/usr/bin/env bash
# Install the pinned Bicep CLI for CI. Keep the version and SHA256 aligned
# with BICEP_VERSION and BICEP_SHA256 in src/azcheck.js.
# GitHub-hosted ubuntu-latest is linux-x64.
set -euo pipefail

version="0.49.2"
sha256="0ab9de90c2493f206f8281bae74f9ee2d5ed3605548dab1adf41fef185e1f7c5"
dest="${HOME}/.azcheck/bicep"

verify() {
  echo "${sha256}  ${1}" | sha256sum -c -
}

if [[ -x "${dest}" ]]; then
  verify "${dest}"
  "${dest}" --version
  exit 0
fi

mkdir -p "${HOME}/.azcheck"
tmp="$(mktemp)"
curl -fsSL -o "${tmp}" "https://github.com/Azure/bicep/releases/download/v${version}/bicep-linux-x64"
verify "${tmp}"
chmod +x "${tmp}"
mv "${tmp}" "${dest}"
"${dest}" --version
