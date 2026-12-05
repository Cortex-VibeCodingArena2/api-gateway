#!/usr/bin/env bash
# Resolves OCI registry host and TLS mode from TAILSCALE_GITEA_IP (Doppler)
# with fallback to GITEA_OCI_REGISTRY_HOST.
resolve_oci_registry() {
  local raw="${TAILSCALE_GITEA_IP:-${GITEA_OCI_REGISTRY_HOST:-}}"
  if [ -z "$raw" ]; then
    echo "Neither TAILSCALE_GITEA_IP nor GITEA_OCI_REGISTRY_HOST is set." >&2
    return 1
  fi

  local tls="enabled"
  case "$raw" in
    http://*)
      tls="disabled"
      raw="${raw#http://}"
      ;;
    https://*)
      tls="enabled"
      raw="${raw#https://}"
      ;;
    *)
      if [ -n "${TAILSCALE_GITEA_IP:-}" ]; then
        tls="${TAILSCALE_GITEA_TLS:-disabled}"
      fi
      ;;
  esac

  raw="${raw%%/*}"
  OCI_REGISTRY_HOST="$raw"
  OCI_REGISTRY_TLS="$tls"
  export OCI_REGISTRY_HOST OCI_REGISTRY_TLS
}
