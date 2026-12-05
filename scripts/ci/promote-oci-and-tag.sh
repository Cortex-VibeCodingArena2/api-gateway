#!/usr/bin/env bash
set -euo pipefail

# Promotes rc-<sha12> to prod-<sha12>, <semver>, and latest, then pushes annotated git tag <semver>.
rc_tag="rc-${GITHUB_SHA::12}"
prod_tag="prod-${GITHUB_SHA::12}"

# shellcheck source=scripts/ci/resolve-registry.sh
source "$(dirname "${BASH_SOURCE[0]}")/resolve-registry.sh"
resolve_oci_registry

registry_host="$OCI_REGISTRY_HOST"
owner_lower="$(printf '%s' "${GITEA_OWNER:?}" | tr '[:upper:]' '[:lower:]')"
repo_lower="$(printf '%s' "${GITEA_REPO_NAME:?}" | tr '[:upper:]' '[:lower:]')"
image="${registry_host}/${owner_lower}/${repo_lower}"
registry_username="${DOCKER_USERNAME:-${GITEA_REGISTRY_USERNAME:-$GITEA_OWNER}}"
: "${GITEA_TOKEN:?GITEA_TOKEN is required}"

git fetch --tags --force
semver="$("$(dirname "${BASH_SOURCE[0]}")/next-version.sh")"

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

"$regctl" image copy "${image}:${rc_tag}" "${image}:${prod_tag}"
"$regctl" image copy "${image}:${rc_tag}" "${image}:${semver}"
"$regctl" image copy "${image}:${rc_tag}" "${image}:latest"
digest=$("$regctl" image digest "${image}:${prod_tag}")
echo "Published ${image}:${prod_tag}@${digest}"

git config user.name "gitea-actions[bot]"
git config user.email "actions@${registry_host}"
if ! git rev-parse -q --verify "refs/tags/${semver}" >/dev/null; then
  git tag -a "$semver" -m "Release $semver"
fi

origin_url=$(git remote get-url origin)
auth_header="Authorization: Basic $(printf 'x-access-token:%s' "$GITEA_TOKEN" | base64 -w 0)"
git -c "http.${origin_url%%://*}://.extraheader=${auth_header}" push origin "refs/tags/${semver}"
