#!/usr/bin/env bash
set -euo pipefail

# Verifies:
# 1. Every target commit is cryptographically signed & verified in Gitea.
# 2. For a merge to main, requires a merged PR to main, verified signatures on
#    all merged commits, and a provenance-checked Actions Required QA status.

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

if [ -n "$BASE_SHA" ]; then
  commits="$(git rev-list "${BASE_SHA}..${TARGET_SHA}")"
  test -n "$commits"
elif [ "$REQUIRE_PR_CHECKS" = "true" ] && [[ $BEFORE_SHA =~ ^[0-9a-f]{40}$ ]] && [[ ! $BEFORE_SHA =~ ^0{40}$ ]]; then
  commits="$(git rev-list "${BEFORE_SHA}..${TARGET_SHA}")"
  test -n "$commits"
else
  commits="$TARGET_SHA"
fi

GITEA_API_TOKEN="${GITEA_TOKEN:-${GITHUB_TOKEN:-}}" \
  python3 - "$GITEA_SERVER" "$GITEA_REPO" "$REQUIRE_PR_CHECKS" "$TARGET_SHA" "$BEFORE_SHA" "$commits" <<'PYEOF'
import json
import os
import re
import sys
import urllib.error
import urllib.request
from urllib.parse import urlsplit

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
head_commit_data = None
for sha in commits:
    data = api_get(f"/repos/{repo}/git/commits/{sha}")
    if sha == head_sha:
        head_commit_data = data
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
    parents = (head_commit_data or {}).get("parents") or []
    if len(parents) != 2 or not before_sha or parents[0].get("sha") != before_sha:
        sys.exit("ERROR: Expected a merge commit whose first parent is the previous main HEAD.")
    pr_sha = parents[1]["sha"]

    # 1. Verify a closed, merged PR targeting main produced this exact merge commit.
    matched_pr = None
    page = 1
    while pulls := api_get(f"/repos/{repo}/pulls?state=closed&limit=50&page={page}"):
        for pr in pulls:
            if (
                pr.get("merged") is True
                and pr.get("merge_commit_sha") == head_sha
                and (pr.get("base") or {}).get("ref") == "main"
                and (pr.get("head") or {}).get("sha") == pr_sha
            ):
                matched_pr = pr
                break
        if matched_pr or len(pulls) < 50:
            break
        page += 1
    if not matched_pr:
        sys.exit(f"ERROR: No merged pull request to main found for merge {head_sha[:12]} (PR head {pr_sha[:12]}).")
    print(f"[pr-check] Verified merged PR #{matched_pr.get('number')} -> main ({pr_sha[:12]}).")

    # 2. Verify Required QA (main) status on pr_sha and its Gitea Actions run provenance.
    context = "Pull Request Validation / Required QA (main) (pull_request)"
    status_path = f"/repos/{repo}/commits/{pr_sha}/status"
    matched_statuses = []
    page = 1
    while statuses := api_get(f"{status_path}?limit=50&page={page}").get("statuses"):
        matched_statuses.extend(s for s in statuses if s.get("context") == context)
        if len(statuses) < 50:
            break
        page += 1

    if not matched_statuses:
        sys.exit(f"ERROR: Missing {context} on PR head {pr_sha[:12]}.")

    latest = matched_statuses[0]
    if latest.get("status") != "success":
        sys.exit(f"ERROR: {context} is not successful on PR head {pr_sha[:12]}: {latest.get('status')}.")

    target_path = urlsplit(latest.get("target_url") or "").path
    run_match = re.fullmatch(rf"/{re.escape(repo)}/actions/runs/([1-9][0-9]*)/?", target_path)
    if not run_match:
        sys.exit(f"ERROR: {context} does not reference a Gitea Actions run for {repo}.")

    run_id = int(run_match.group(1))
    run_path = f"/repos/{repo}/actions"
    workflow_runs = f"{run_path}/workflows/pull-request.yaml/runs?event=pull_request&head_sha={pr_sha}"

    def list_items(path: str, key: str):
        separator = "&" if "?" in path else "?"
        page = 1
        while True:
            response = api_get(f"{path}{separator}limit=50&page={page}")
            items = response.get(key) if isinstance(response, dict) else None
            if not isinstance(items, list):
                sys.exit(f"ERROR: Missing {key} in the Gitea Actions API response.")
            yield from items
            if len(items) < 50:
                break
            page += 1

    run = next((item for item in list_items(workflow_runs, "workflow_runs") if item.get("id") == run_id), None)
    if not run or (
        run.get("head_sha") != pr_sha or run.get("event") != "pull_request"
        or run.get("status") != "completed" or run.get("conclusion") != "success"
    ):
        sys.exit(f"ERROR: Actions run #{run_id} is not a successful pull-request.yaml run for {pr_sha[:12]}.")

    attempt = run.get("run_attempt")
    if type(attempt) is not int or attempt < 1:
        sys.exit(f"ERROR: Actions run #{run_id} has no verifiable attempt number.")
    jobs = list_items(f"{run_path}/runs/{run_id}/attempts/{attempt}/jobs", "jobs")
    qa = [job for job in jobs if job.get("name") == "Required QA (main)"]
    if len(qa) != 1 or (
        qa[0].get("run_id") != run_id or qa[0].get("head_sha") != pr_sha
        or qa[0].get("status") != "completed" or qa[0].get("conclusion") != "success"
    ):
        sys.exit(f"ERROR: Required QA (main) is not verified for Actions run #{run_id} attempt {attempt}.")
    print(f"[pr-gate] {context} passed on {pr_sha[:12]} (Actions run #{run_id} attempt {attempt}).")
PYEOF
