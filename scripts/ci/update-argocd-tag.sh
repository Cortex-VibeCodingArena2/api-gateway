#!/usr/bin/env bash
set -euo pipefail

# Updates the Kustomize image newTag in the Anja super-repo for ArgoCD (dev or prod).
# Usage: update-argocd-tag.sh <dev|prod> <new_tag>
env_name="${1:?usage: update-argocd-tag.sh <dev|prod> <new_tag>}"
new_tag="${2:?usage: update-argocd-tag.sh <dev|prod> <new_tag>}"

case "$env_name" in
  dev)
    default_branch="develop"
    kustomize_rel="deploy/overlays/dev/apps/kustomization.yaml"
    ;;
  prod)
    default_branch="main"
    kustomize_rel="deploy/overlays/prod/apps/kustomization.yaml"
    ;;
  *)
    echo "Unsupported environment '$env_name' (expected dev or prod)." >&2
    exit 1
    ;;
esac

if [[ ! $new_tag =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$ ]]; then
  echo "Invalid image tag '$new_tag'." >&2
  exit 1
fi

owner_lower="$(printf '%s' "${GITEA_OWNER:?GITEA_OWNER is required}" | tr '[:upper:]' '[:lower:]')"
repo_lower="$(printf '%s' "${GITEA_REPO_NAME:?GITEA_REPO_NAME is required}" | tr '[:upper:]' '[:lower:]')"
registry_host="${GITEA_OCI_REGISTRY_HOST:-gitea.mac-ops.dev}"
registry_host="${registry_host#http://}"
registry_host="${registry_host#https://}"
registry_host="${registry_host%%/*}"
image_name="${ANJA_IMAGE_NAME:-${registry_host}/${owner_lower}/${repo_lower}}"

target_branch="${ANJA_TARGET_BRANCH:-$default_branch}"
tailscale_http=false
if [ -n "${ANJA_REPO_URL:-}" ]; then
  repo_url="$ANJA_REPO_URL"
  if [[ "$repo_url" != /* && -d "$repo_url" ]]; then
    repo_url="$PWD/$repo_url"
  fi
elif [ -n "${TAILSCALE_GITEA_IP:-}" ]; then
  # HTTP is allowed only directly to a Tailnet address, not over a proxy or redirect.
  server=$(python3 - <<'PYEOF'
import ipaddress
import os
import sys
from urllib.parse import urlsplit

raw = os.environ["TAILSCALE_GITEA_IP"].strip()
port = None
try:
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        endpoint = urlsplit(raw if "://" in raw else f"http://{raw}")
        if (
            endpoint.scheme != "http" or endpoint.username is not None
            or endpoint.path not in ("", "/") or endpoint.query or endpoint.fragment
        ):
            raise ValueError
        address = ipaddress.ip_address(endpoint.hostname or "")
        port = endpoint.port
    tailnet_range = "100.64.0.0/10" if address.version == 4 else "fd7a:115c:a1e0::/48"
    if address not in ipaddress.ip_network(tailnet_range) or getattr(address, "scope_id", None) or port == 0:
        raise ValueError
except ValueError:
    sys.exit("TAILSCALE_GITEA_IP must be a Tailscale IP, optionally with an HTTP port.")

host = f"[{address}]" if address.version == 6 else str(address)
print(f"http://{host}" + (f":{port}" if port is not None else ""))
PYEOF
  )
  repo_url="${server}/${GITEA_OWNER}/Anja.git"
  tailscale_http=true
else
  server="${GITEA_SERVER:?GITEA_SERVER, TAILSCALE_GITEA_IP or ANJA_REPO_URL is required}"
  repo_url="${server%/}/${GITEA_OWNER}/Anja.git"
fi

git_extra=()
if [[ "$repo_url" == http://* && "$tailscale_http" != true ]]; then
  echo 'Use TAILSCALE_GITEA_IP for an HTTP connection to Anja.' >&2
  exit 1
fi
if [[ "$repo_url" == https://* || "$tailscale_http" == true ]]; then
  git_token="${ANJA_GIT_TOKEN:-${GITEA_TOKEN:?GITEA_TOKEN or ANJA_GIT_TOKEN is required}}"
  ANJA_AUTH_HEADER="Authorization: Basic $(printf 'x-access-token:%s' "$git_token" | base64 | tr -d '\n')"
  export ANJA_AUTH_HEADER
  git_extra=(
    -c "http.${repo_url}.extraHeader="
    --config-env="http.${repo_url}.extraHeader=ANJA_AUTH_HEADER"
    -c "http.${repo_url}.followRedirects=false"
  )
  if [[ "$tailscale_http" == true ]]; then
    git_extra+=(-c "http.${repo_url}.proxy=")
  fi
fi

workdir=$(mktemp -d)
trap 'rm -rf "$workdir"' EXIT
cd "$workdir"

# Keep the runner's Git configuration (including URL rewrites) out of this checkout.
unset GIT_CONFIG GIT_CONFIG_COUNT GIT_CONFIG_PARAMETERS GIT_DIR GIT_WORK_TREE GIT_COMMON_DIR GIT_INDEX_FILE
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0
export GIT_CEILING_DIRECTORIES="${PWD%/*}"
git "${git_extra[@]}" clone --template= --depth 1 --branch "$target_branch" -- "$repo_url" repo || {
  status=$?
  echo "Could not clone Anja branch '$target_branch'. Check the repository URL and branch." >&2
  if [[ -n "${ANJA_AUTH_HEADER:-}" ]]; then
    echo 'Check that Doppler ANJA_GIT_TOKEN (or GITEA_TOKEN) has access to Anja, not just the OCI registry.' >&2
  fi
  exit "$status"
}
cd repo

git config user.name "${GIT_BOT_NAME:-gitea-actions[bot]}"
git config user.email "${GIT_BOT_EMAIL:-actions@${registry_host}}"

update_tag() {
  python3 - "$kustomize_rel" "$image_name" "$new_tag" <<'PYEOF'
import pathlib, re, sys

kustomize_path = pathlib.Path(sys.argv[1])
image_name = sys.argv[2]
new_tag = sys.argv[3]

if not kustomize_path.is_file():
    sys.stderr.write(f"Missing {kustomize_path}\n")
    sys.exit(1)

lines = kustomize_path.read_text(encoding="utf-8").splitlines(keepends=True)
matched = False
in_target = False
target_re = re.compile(r"^(\s*-\s*name:\s*)(\S+)(\s*(?:#.*)?\r?\n?)$")
tag_re = re.compile(r"^(\s*newTag:\s*)(\S+)(\s*(?:#.*)?\r?\n?)$")
next_item_re = re.compile(r"^\s*-\s|^\S")

out = []
for line in lines:
    m_name = target_re.match(line)
    if m_name:
        in_target = (m_name.group(2).strip("'\"") == image_name)
        out.append(line)
        continue
    if in_target:
        m_tag = tag_re.match(line)
        if m_tag:
            out.append(f"{m_tag.group(1)}{new_tag}{m_tag.group(3)}")
            matched = True
            in_target = False
            continue
        if next_item_re.match(line):
            in_target = False
    out.append(line)

if not matched:
    sys.stderr.write(f"Image '{image_name}' with newTag not found in {kustomize_path}\n")
    sys.exit(1)

kustomize_path.write_text("".join(out), encoding="utf-8")
PYEOF
}

max_attempts=5
for attempt in $(seq 1 "$max_attempts"); do
  update_tag
  if git diff --quiet -- "$kustomize_rel"; then
    echo "ArgoCD tag already up to date (${image_name}:${new_tag} in ${kustomize_rel})."
    exit 0
  fi

  git add -- "$kustomize_rel"
  git commit -m "chore(deploy): bump ${repo_lower} ${env_name} image to ${new_tag}"

  if git "${git_extra[@]}" push -- "$repo_url" "HEAD:refs/heads/${target_branch}"; then
    echo "Updated ${kustomize_rel}: ${image_name} -> ${new_tag} on ${target_branch}"
    exit 0
  fi

  if [ "$attempt" -eq "$max_attempts" ]; then
    echo "Failed to push ArgoCD tag update after ${max_attempts} attempts." >&2
    exit 1
  fi

  echo "Push rejected (attempt ${attempt}/${max_attempts}), fetching ${target_branch} from Anja..." >&2
  git "${git_extra[@]}" fetch --depth 1 -- "$repo_url" "refs/heads/${target_branch}"
  git reset --hard FETCH_HEAD
done
