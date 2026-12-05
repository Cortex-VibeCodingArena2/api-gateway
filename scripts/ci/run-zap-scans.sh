#!/usr/bin/env bash
set -euo pipefail

TARGET_URL="${ZAP_TARGET_URL:-http://127.0.0.1:8080/healthz}"
mkdir -p zap-reports

zap_vol="zap_wrk_${GITHUB_RUN_ID:-local}_$$_${RANDOM}"
zap_id=""
cleanup() {
  if [ -n "$zap_id" ]; then
    docker rm -f "$zap_id" >/dev/null 2>&1 || true
  fi
  docker volume rm -f "$zap_vol" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker volume create "$zap_vol" >/dev/null
docker run --rm --user 0 -v "${zap_vol}:/zap/wrk:rw" --entrypoint chown \
  ghcr.io/zaproxy/zaproxy:stable 1000:1000 /zap/wrk

zap_id=$(docker create --network host -v "${zap_vol}:/zap/wrk:rw" \
  ghcr.io/zaproxy/zaproxy:stable \
  zap-baseline.py -t "$TARGET_URL" -J zap-report.json -r zap-report.html -I)

# ZAP baseline exits 0 (pass), 2 (warnings only), 1/3 (fail/error)
set +e
docker start -a "$zap_id"
rc=$?
set -e

docker cp "${zap_id}:/zap/wrk/zap-report.json" zap-reports/zap-report.json 2>/dev/null || true
docker cp "${zap_id}:/zap/wrk/zap-report.html" zap-reports/zap-report.html 2>/dev/null || true

if [ "$rc" -eq 2 ]; then
  echo "[zap] Completed with warnings (non-fatal)."
  exit 0
fi
exit "$rc"
