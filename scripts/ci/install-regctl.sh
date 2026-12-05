#!/usr/bin/env bash
set -euo pipefail

install_dir="${1:?usage: install-regctl.sh <temporary directory>}"

if existing=$(command -v regctl 2>/dev/null); then
  ln -sf "$existing" "$install_dir/regctl"
  exit 0
fi

arch="$("$(dirname "${BASH_SOURCE[0]}")/detect-arch.sh" regctl)"
version=v0.11.7
case "$arch" in
  amd64) checksum=3737fbbdd791e04e7a831640b681f3397a376498e80e2ad9b1b2d27296f239bc ;;
  arm64) checksum=9f349bab5c407ac04f3dabf99c7c7a6b0f9e9723c23f2775380e804d02c6dbb9 ;;
esac

curl -fsSL "https://github.com/regclient/regclient/releases/download/${version}/regctl-linux-${arch}" \
  -o "$install_dir/regctl"
printf '%s  %s\n' "$checksum" "$install_dir/regctl" | sha256sum --check --status
chmod +x "$install_dir/regctl"
