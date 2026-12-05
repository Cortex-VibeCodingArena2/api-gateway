#!/usr/bin/env bash
# Shared by the CI stack entrypoints.
ci_project() {
  printf '%s\n' "${COMPOSE_PROJECT_NAME:-cortex_gw_ci_${GITHUB_RUN_ID:-local}_${GITHUB_RUN_ATTEMPT:-1}}"
}

ci_private_network() {
  printf '%s_cortex_gw_private\n' "$(ci_project)"
}

ci_runner_container() {
  # Host-network jobs may inherit the host's hostname, which is not a
  # container ID. Leave the runner ID empty and let the loopback probes
  # verify access to the published gateway.
  [[ -f /.dockerenv ]] || return 0
  docker inspect --type container --format \
    '{{if ne .HostConfig.NetworkMode "host"}}{{.Id}}{{end}}' "$(hostname)" 2>/dev/null || true
}

# Only .env.ci supplies Compose interpolation values; the runner
# environment is not inherited.
compose_ci() (
  local name
  local -a docker_env=("PATH=$PATH" "HOME=$HOME")
  for name in DOCKER_CONFIG DOCKER_HOST DOCKER_CONTEXT DOCKER_TLS DOCKER_TLS_VERIFY DOCKER_CERT_PATH XDG_RUNTIME_DIR SSH_AUTH_SOCK; do
    if [[ -v $name ]]; then
      docker_env+=("$name=${!name}")
    fi
  done
  env -i "${docker_env[@]}" docker compose --project-name "$(ci_project)" \
    --env-file .env.ci -f docker-compose.ci.yml "$@"
)
