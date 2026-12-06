#!/usr/bin/env bash
# Install the pinned Bicep CLI for CI. Keep the version aligned with
# BICEP_VERSION in src/azcheck.js. GitHub-hosted ubuntu-latest is linux-x64.
set -euo pipefail

version="0.49.2"
dest="${HOME}/.azcheck/bicep"

if [[ -x "${dest}" ]]; then
  "${dest}" --version
  exit 0
fi

mkdir -p "${HOME}/.azcheck"
tmp="$(mktemp)"
curl -fsSL -o "${tmp}" "https://github.com/Azure/bicep/releases/download/v${version}/bicep-linux-x64"
chmod +x "${tmp}"
mv "${tmp}" "${dest}"
"${dest}" --version
