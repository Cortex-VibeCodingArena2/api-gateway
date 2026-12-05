#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=scripts/ci/ephemeral-compose.sh
source "$(dirname "${BASH_SOURCE[0]}")/ephemeral-compose.sh"

if [ -f .env.ci ]; then
  compose_ci logs --no-color > .ci-stack.log 2>&1 || true
  network=$(ci_private_network)
  if runner_id=$(ci_runner_container) && [[ -n $runner_id ]] &&
    endpoint=$(docker network inspect --format \
      "{{with index .Containers \"$runner_id\"}}{{.Name}}{{end}}" "$network" 2>/dev/null) && [[ -n $endpoint ]]; then
    docker network disconnect "$network" "$runner_id"
  fi
  compose_ci down -v --remove-orphans
  rm -f .env.ci
fi
