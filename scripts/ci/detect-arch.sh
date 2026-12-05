#!/usr/bin/env bash
set -euo pipefail

tool="${1:?usage: detect-arch.sh <gitleaks|trivy|hadolint|regctl>}"
machine="$(uname -m)"

case "$machine" in
  x86_64|amd64) arch="amd64" ;;
  aarch64|arm64) arch="arm64" ;;
  *)
    echo "Unsupported architecture: $machine" >&2
    exit 1
    ;;
esac

case "$tool" in
  gitleaks)
    [ "$arch" = "amd64" ] && echo "x64" || echo "arm64"
    ;;
  trivy)
    [ "$arch" = "amd64" ] && echo "64bit" || echo "ARM64"
    ;;
  hadolint)
    [ "$arch" = "amd64" ] && echo "x86_64" || echo "arm64"
    ;;
  regctl)
    echo "$arch"
    ;;
  *)
    echo "Unknown tool: $tool" >&2
    exit 1
    ;;
esac
