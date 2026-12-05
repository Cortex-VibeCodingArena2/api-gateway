#!/usr/bin/env bash
set -euo pipefail

# Bootstrap jobs run before the private CI runner image is available.
version=3.76.4
case "$(uname -m)" in
  x86_64) arch=amd64; checksum=6a3640467f1365028b8bd41679384dad1ab72a40cb0b027d371e7e39e4a29d9b ;;
  aarch64|arm64) arch=arm64; checksum=87c80d4e44dfd7b25012c8545b69203ed166a58e5b3d7b43bb7de90f5651efea ;;
  *) echo 'Unsupported architecture for the Doppler CLI.' >&2; exit 1 ;;
esac

: "${GITHUB_PATH:?GITHUB_PATH is required}"
install_dir=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/doppler.XXXXXXXX")
archive="$install_dir/doppler.tar.gz"
trap 'rm -f -- "$archive"' EXIT
curl --fail --silent --show-error --location --proto '=https' --max-time 60 \
  "https://github.com/DopplerHQ/cli/releases/download/${version}/doppler_${version}_linux_${arch}.tar.gz" \
  --output "$archive"
printf '%s  %s\n' "$checksum" "$archive" | sha256sum --check --status
tar -xzf "$archive" -C "$install_dir" doppler
"$install_dir/doppler" --version
printf '%s\n' "$install_dir" >> "$GITHUB_PATH"
