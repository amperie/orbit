#!/bin/bash
# Build the downloadable test VM bundle from this checkout.
set -euo pipefail
cd "$(dirname "$0")/.."
version="${1:?Usage: bash vm-setup/build.sh VERSION [OUTPUT_DIRECTORY]}"
output="${2:-$PWD/dist}"
mkdir -p "$output"
output=$(cd "$output" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

env -u ORBIT_UPDATE_PUBLIC_KEY -u ORBIT_UPDATE_SEQUENCE -u ORBIT_UPDATE_MANIFEST_URL \
  bash packaging/build.sh "$version" "$work/package"
bundle="$work/Orbit-Test-VM"
mkdir -p "$bundle/dev" "$bundle/server"
ditto -x -k "$work/package/Orbit-Installer.zip" "$bundle"
cp vm-setup/setup.sh vm-setup/README.md "$bundle/"
cp dev/https_server.py "$bundle/dev/"
cp server/{server.py,index.html,app.js,style.css} "$bundle/server/"
ditto -c -k --keepParent "$bundle" "$output/Orbit-Test-VM.zip"
(cd "$output" && shasum -a 256 Orbit-Test-VM.zip > Orbit-Test-VM.zip.sha256)
