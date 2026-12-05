#!/usr/bin/env bash
set -euo pipefail

TARGET_URL="${ZAP_TARGET_URL:-http://127.0.0.1:8080/healthz}"
mkdir -p zap-reports

zap_id=$(docker create --network host \
  ghcr.io/zaproxy/zaproxy:stable \
  zap-baseline.py -t "$TARGET_URL" -J zap-report.json -r zap-report.html -I)
trap 'docker rm -f "$zap_id" >/dev/null 2>&1 || true' EXIT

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
