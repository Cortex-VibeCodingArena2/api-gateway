#!/usr/bin/env bash
set -euo pipefail

# Verifies:
# 1. Every target commit is cryptographically signed & verified in Gitea.
# 2. For a merge to main, requires the main PR QA gate on the merged PR head.

GITEA_SERVER="${GITEA_SERVER:-${GITHUB_SERVER_URL:-}}"
GITEA_REPO="${GITEA_REPO:-${GITHUB_REPOSITORY:-}}"
TARGET_SHA="${TARGET_SHA:-${GITHUB_SHA:-$(git rev-parse HEAD)}}"
BASE_SHA="${BASE_SHA:-}"
BEFORE_SHA="${BEFORE_SHA:-}"
REQUIRE_PR_CHECKS="${REQUIRE_PR_CHECKS:-false}"

if [ -z "$GITEA_SERVER" ] || [ -z "$GITEA_REPO" ]; then
  echo "GITEA_SERVER and GITEA_REPO must be set." >&2
  exit 1
fi

GITEA_SERVER="${GITEA_SERVER%/}"

if [[ ! $TARGET_SHA =~ ^[0-9a-f]{40}$ ]] || { [ -n "$BASE_SHA" ] && [[ ! $BASE_SHA =~ ^[0-9a-f]{40}$ ]]; }; then
  echo "ERROR: Expected full commit SHA(s)." >&2
  exit 1
fi

commits="$TARGET_SHA"
if [ -n "$BASE_SHA" ]; then
  commits="$(git rev-list "${BASE_SHA}..${TARGET_SHA}")"
  test -n "$commits"
fi

GITEA_API_TOKEN="${GITEA_TOKEN:-${GITHUB_TOKEN:-}}" \
  python3 - "$GITEA_SERVER" "$GITEA_REPO" "$REQUIRE_PR_CHECKS" "$TARGET_SHA" "$BEFORE_SHA" "$commits" <<'PYEOF'
import json
import os
import sys
import urllib.error
import urllib.request

server, repo, require_pr_checks, head_sha, before_sha, commits_raw = sys.argv[1:]
commits = commits_raw.splitlines()
headers = {"Accept": "application/json"}
if token := os.environ["GITEA_API_TOKEN"]:
    headers["Authorization"] = f"token {token}"


def api_get(path: str):
    req = urllib.request.Request(f"{server}/api/v1{path}", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        sys.exit(f"ERROR: Gitea API {path} returned HTTP {exc.code}.")


failed = False
for sha in commits:
    data = api_get(f"/repos/{repo}/git/commits/{sha}")
    verif = (data.get("commit") or {}).get("verification") or {}
    verified = verif.get("verified") is True
    reason = verif.get("reason") or "unsigned"
    print(f"[sig-check] {sha[:12]} verified={verified} reason={reason}")
    if not verified:
        failed = True

if failed:
    print("ERROR: At least one commit is missing a verified cryptographic signature.", file=sys.stderr)
    sys.exit(1)

if require_pr_checks == "true":
    parents = data.get("parents") or []
    if len(parents) != 2 or not before_sha or parents[0].get("sha") != before_sha:
        sys.exit("ERROR: Expected a merge commit whose first parent is the previous main HEAD.")
    pr_sha = parents[1]["sha"]
    context = "Pull Request Validation / Required QA (main) (pull_request)"
    status_path = f"/repos/{repo}/commits/{pr_sha}/status"
    page = 1
    while statuses := api_get(f"{status_path}?limit=50&page={page}").get("statuses"):
        matches = [status.get("status") for status in statuses if status.get("context") == context]
        if matches:
            if matches != ["success"]:
                sys.exit(f"ERROR: {context} is not successful on PR head {pr_sha[:12]}: {matches}.")
            print(f"[pr-gate] {context} passed on {pr_sha[:12]}.")
            break
        page += 1
    else:
        sys.exit(f"ERROR: Missing {context} on PR head {pr_sha[:12]}.")
PYEOF
