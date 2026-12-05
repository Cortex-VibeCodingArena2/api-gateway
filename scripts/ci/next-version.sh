#!/usr/bin/env bash
set -euo pipefail

# Compute next patch semver from the latest vX.Y.Z tag (or 0.1.0 if none).
latest_tag="$(git tag --list 'v*' --sort=-v:refname | awk '/^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/ && !found { print; found = 1 }')"

if [ -z "$latest_tag" ]; then
  echo "v0.1.0"
  exit 0
fi

version="${latest_tag#v}"
IFS='.' read -r major minor patch <<< "$version"
patch=$((patch + 1))
echo "v${major}.${minor}.${patch}"
