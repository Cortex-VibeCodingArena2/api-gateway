#!/usr/bin/env bash
set -euo pipefail

# Pulls candidate image over the resolved OCI registry (HTTP/TLS via regctl)
# and loads it into the local Docker daemon under a local-only tag so
# Compose never performs a registry login or TLS probe against Tailscale.

tag="${1:?usage: load-candidate-images.sh <tag>}"

# shellcheck source=scripts/ci/resolve-registry.sh
source "$(dirname "${BASH_SOURCE[0]}")/resolve-registry.sh"
resolve_oci_registry

registry_host="$OCI_REGISTRY_HOST"
owner_lower="$(printf '%s' "${GITEA_OWNER:?}" | tr '[:upper:]' '[:lower:]')"
repo_lower="$(printf '%s' "${GITEA_REPO_NAME:?}" | tr '[:upper:]' '[:lower:]')"
registry_username="${DOCKER_USERNAME:-${GITEA_REGISTRY_USERNAME:-$GITEA_OWNER}}"
: "${GITEA_TOKEN:?GITEA_TOKEN is required}"

registry_tmp=$(mktemp -d)
export REGCTL_CONFIG="$registry_tmp/config.json"
trap 'rm -rf "$registry_tmp"' EXIT

"$(dirname "${BASH_SOURCE[0]}")/install-regctl.sh" "$registry_tmp"
regctl="$registry_tmp/regctl"

if [ "$OCI_REGISTRY_TLS" = "enabled" ]; then
  "$regctl" registry set "$registry_host" --tls enabled --skip-check
else
  "$regctl" registry set "$registry_host" --tls disabled --skip-check
fi
printf '%s' "$GITEA_TOKEN" | "$regctl" registry login "$registry_host" --user "$registry_username" --pass-stdin

remote_ref="${registry_host}/${owner_lower}/${repo_lower}:${tag}"
local_ref="cortex-api-gateway:${tag}"
"$regctl" image export --name "$local_ref" "$remote_ref" | docker load
