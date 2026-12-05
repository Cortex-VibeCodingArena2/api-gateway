#!/usr/bin/env bash
set -euo pipefail

# Starts an ephemeral stack using the pre-built candidate gateway image and a mock auth upstream.
# shellcheck source=scripts/ci/ephemeral-compose.sh
source "$(dirname "${BASH_SOURCE[0]}")/ephemeral-compose.sh"

: "${GATEWAY_IMAGE:?}"

rm -f .env.ci
(
  umask 077
  set -o noclobber
  cat > .env.ci <<EOF
GATEWAY_IMAGE=${GATEWAY_IMAGE}
BETTER_AUTH_URL=http://127.0.0.1:8080
FRONTEND_URL=http://127.0.0.1:5173
JWT_AUDIENCE=cortex-api
EOF
)

compose_ci up -d --wait auth-mock api-gateway

binding=$(compose_ci port api-gateway 8080)
[[ $binding =~ ^127\.0\.0\.1:[0-9]+$ ]]
ci_api_url="http://${binding}"
smoke_url="$ci_api_url"
runner_id=$(ci_runner_container)
if [[ -n $runner_id ]]; then
  # A bridged runner cannot use the Docker host's loopback. Keep the
  # published binding unchanged and use the private endpoint for smoke only.
  network=$(ci_private_network)
  docker network connect "$network" "$runner_id"
  gateway_id=$(compose_ci ps -q api-gateway)
  gateway_ip=$(docker inspect --type container --format \
    "{{(index .NetworkSettings.Networks \"$network\").IPAddress}}" "$gateway_id")
  test -n "$gateway_ip"
  smoke_url="http://${gateway_ip}:8080"
fi

for _ in $(seq 1 30); do
  if curl -fsS --noproxy '*' --max-time 5 "$smoke_url/healthz" >/dev/null \
    && curl -fsS --noproxy '*' --max-time 5 "$smoke_url/readyz" >/dev/null \
    && curl -fsS --noproxy '*' --max-time 5 "$smoke_url/api/auth/ok" >/dev/null; then
    if [ -n "${GITHUB_ENV:-}" ]; then
      printf 'CI_API_URL=%s\nCI_SMOKE_API_URL=%s\n' \
        "$ci_api_url" "$smoke_url" >> "$GITHUB_ENV"
    fi
    echo "[ci-stack] API Gateway is healthy at $smoke_url."
    exit 0
  fi
  sleep 2
done

echo "[ci-stack] Stack failed health checks." >&2
compose_ci logs --tail=80 > .ci-stack.log || true
exit 1
