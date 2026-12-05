#!/usr/bin/env bash
set -euo pipefail

# Usage: push-oci-image.sh <local_image> <primary_tag> [additional_tag...]
local_image="${1:?usage: push-oci-image.sh <local_image> <primary_tag> [additional_tag...]}"
primary_tag="${2:?usage: push-oci-image.sh <local_image> <primary_tag> [additional_tag...]}"
shift 2

# shellcheck source=scripts/ci/resolve-registry.sh
source "$(dirname "${BASH_SOURCE[0]}")/resolve-registry.sh"
resolve_oci_registry

registry_host="$OCI_REGISTRY_HOST"
owner_lower="$(printf '%s' "${GITEA_OWNER:?}" | tr '[:upper:]' '[:lower:]')"
repo_lower="$(printf '%s' "${GITEA_REPO_NAME:?}" | tr '[:upper:]' '[:lower:]')"
image="${registry_host}/${owner_lower}/${repo_lower}"
registry_username="${DOCKER_USERNAME:-${GITEA_REGISTRY_USERNAME:-$GITEA_OWNER}}"
: "${GITEA_TOKEN:?GITEA_TOKEN is required}"

registry_tmp=$(mktemp -d)
export REGCTL_CONFIG="$registry_tmp/config.json"
archive="$registry_tmp/image.tar"
trap 'rm -rf "$registry_tmp"' EXIT

"$(dirname "${BASH_SOURCE[0]}")/install-regctl.sh" "$registry_tmp"
regctl="$registry_tmp/regctl"

if [ "$OCI_REGISTRY_TLS" = "enabled" ]; then
  "$regctl" registry set "$registry_host" --tls enabled --blob-max 52428800 --blob-chunk 52428800 --skip-check
else
  "$regctl" registry set "$registry_host" --tls disabled --skip-check
fi
printf '%s' "$GITEA_TOKEN" | "$regctl" registry login "$registry_host" --user "$registry_username" --pass-stdin

docker save "$local_image" --output "$archive"
"$regctl" image import --name "${local_image#*:}" "${image}:${primary_tag}" "$archive"

for extra_tag in "$@"; do
  "$regctl" image copy "${image}:${primary_tag}" "${image}:${extra_tag}"
done

digest=$("$regctl" image digest "${image}:${primary_tag}")
echo "Pushed ${image}:${primary_tag}@${digest}"
