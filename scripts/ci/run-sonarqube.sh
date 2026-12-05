#!/usr/bin/env bash
set -euo pipefail

: "${SONAR_HOST_URL:?SONAR_HOST_URL is required}" "${SONAR_TOKEN:?SONAR_TOKEN is required}"
: "${GITEA_REPO_NAME:?GITEA_REPO_NAME is required}"

sonar_host_url="$SONAR_HOST_URL"
case "$sonar_host_url" in
  http://*|https://*) ;;
  *) sonar_host_url="http://${sonar_host_url}" ;;
esac

args=(
  "-Dsonar.host.url=${sonar_host_url}"
  "-Dsonar.token=${SONAR_TOKEN}"
  "-Dsonar.projectKey=${GITEA_REPO_NAME}"
  "-Dsonar.projectName=${GITEA_REPO_NAME}"
)

if [ -f coverage/lcov.info ]; then
  args+=("-Dsonar.javascript.lcov.reportPaths=coverage/lcov.info")
fi
if [ -f ci-external-reports/semgrep.sarif ]; then
  args+=("-Dsonar.sarifReportPaths=ci-external-reports/semgrep.sarif")
fi
if [ -f ci-external-reports/hadolint.json ]; then
  args+=("-Dsonar.externalIssuesReportPaths=ci-external-reports/hadolint.json")
fi
if [ -n "${SONAR_WAIT_GATE:-}" ]; then
  args+=("-Dsonar.qualitygate.wait=${SONAR_WAIT_GATE}")
fi

if command -v sonar >/dev/null 2>&1; then
  sonar_cmd=(sonar)
elif command -v sonar-scanner-npm >/dev/null 2>&1; then
  sonar_cmd=(sonar-scanner-npm)
elif npx --no-install @sonar/scan --help >/dev/null 2>&1; then
  sonar_cmd=(npx --no-install @sonar/scan)
else
  echo "ERROR: Sonar scanner not found in prebuilt CI image." >&2
  exit 1
fi

exec "${sonar_cmd[@]}" "${args[@]}"
