#!/usr/bin/env bash
set -euo pipefail

: "${DISCORD_WEBHOOK_URL:?DISCORD_WEBHOOK_URL is required (via Doppler)}"

python3 - <<'PYEOF'
import json
import os
import urllib.request
from urllib.parse import quote

webhook_url = os.environ["DISCORD_WEBHOOK_URL"]
repo = os.environ.get("GITHUB_REPOSITORY", "inconnu")
branch = os.environ.get("GITHUB_HEAD_REF") or os.environ.get("GITHUB_REF_NAME") or "inconnue"
sha = os.environ.get("GITHUB_SHA", "")[:12] or "inconnu"
actor = os.environ.get("GITHUB_ACTOR", "CI")
server_url = os.environ.get("CI_PUBLIC_URL", "https://gitea.mac-ops.dev").rstrip("/")
run_id = os.environ.get("GITHUB_RUN_ID", "")
run_number = os.environ.get("GITHUB_RUN_NUMBER") or run_id
workflow = os.environ.get("DEPLOY_ENV", "CI")
image_status = os.environ.get("IMAGE_STATUS", "")

# Keep labels readable and ordered by pipeline stage rather than by key name.
labels = {
    "SIGNATURES": "Signature des commits",
    "SIGNATURE_PR_GATE": "Signature et contrôles requis de la PR",
    "REQUIRED_QA": "Contrôles requis pour fusionner sur main",
    "QUICK_CHECKS": "Lint, typage et tests unitaires",
    "LINT_TYPES": "Lint et vérification des types",
    "UNIT_TESTS": "Tests unitaires",
    "INTEGRATION_DB": "Intégration PostgreSQL et migrations",
    "BUILD_PUBLISH": "Build, scan et publication de l’image",
    "BUILD_TRIVY": "Build et scan Trivy de l’image",
    "DOCKER_TRIVY": "Build et scan Trivy de l’image",
    "BUILD_SMOKE_ZAP": "Build, scan Trivy, smoke tests Bruno et OWASP ZAP",
    "DEPLOY_DEV": "Mise à jour du tag de développement dans Anja",
    "BRUNO_ZAP": "Tests API Bruno et contrôle OWASP ZAP",
    "NIGHTLY_SMOKE_ZAP": "Smoke tests Bruno et OWASP ZAP nocturnes",
    "GITLEAKS": "Gitleaks · recherche de secrets",
    "SEMGREP": "Semgrep · analyse statique",
    "TRIVY_FS": "Trivy · dépendances et fichiers",
    "HADOLINT": "Hadolint · qualité du Dockerfile",
    "CHECKOV": "Checkov · configuration de l’infrastructure",
    "SONARQUBE": "SonarQube · qualité du code",
    "PROMOTE_PROD": "Promotion de l’image et tag de production",
}
sections = {
    "failure": ("❌ En échec", "en échec", "en échec"),
    "cancelled": ("🚫 Annulés", "annulé", "annulés"),
    "skipped": ("⏭️ Non exécutés", "non exécuté", "non exécutés"),
    "unknown": ("⚠️ Statut inconnu", "à vérifier", "à vérifier"),
    "success": ("✅ Terminés sans erreur", "terminé", "terminés"),
}
checks = {status: [] for status in sections}
for key, label in labels.items():
    status = os.environ.get(f"CI_CHECK_{key}", "").strip().lower()
    if status:
        checks[status if status in checks else "unknown"].append(f"• {label}")

if checks["failure"]:
    verdict, color = "❌ Échec", 0xE74C3C
elif checks["cancelled"]:
    verdict, color = "🚫 Interrompu", 0xF39C12
elif checks["skipped"] or checks["unknown"]:
    verdict, color = "⚠️ Incomplet", 0xF39C12
elif checks["success"]:
    verdict, color = "✅ Réussi", 0x2ECC71
else:
    verdict, color = "ℹ️ Aucun résultat", 0x3498DB

summary = " · ".join(
    f"**{len(checks[status])}** {singular if len(checks[status]) == 1 else plural}"
    for status, (_, singular, plural) in sections.items()
    if checks[status]
) or "Aucun résultat n’a été transmis."


def code(value):
    text = " ".join(value.replace("`", "").split())[:150]
    return f"`{text or '—'}`"


fields = [
    {"name": heading, "value": "\n".join(checks[status])}
    for status, (heading, _, _) in sections.items()
    if checks[status]
]
if image_status:
    fields.append({"name": "Artefacts / Déploiement", "value": image_status[:1024]})

context = f"{code(repo)} · branche {code(branch)}\nCommit {code(sha)} · lancé par {code(actor)}"
if run_id.isascii() and run_id.isdigit() and server_url.startswith("https://"):
    run_url = f"{server_url}/{quote(repo, safe='/')}/actions/runs/{run_id}"
    context += f"\n[Ouvrir le run Gitea et ses logs ↗](<{run_url}>)"

embed = {
    "title": f"{verdict} — {workflow}"[:256],
    "description": f"{summary}\n\n{context}",
    "color": color,
    "fields": fields,
    "footer": {"text": f"Gitea Actions · Exécution #{run_number}" if run_number else "Gitea Actions"},
}
if os.environ.get("CI_ADVISORY_SCANS") == "true":
    embed["footer"]["text"] += " · Un scan non bloquant peut remonter des constats."

payload = json.dumps({
    "username": "Cortex CI/QA",
    "allowed_mentions": {"parse": []},
    "embeds": [embed],
}).encode()
req = urllib.request.Request(
    webhook_url,
    data=payload,
    headers={"Content-Type": "application/json", "User-Agent": "Cortex-CI/1.0"},
    method="POST",
)
with urllib.request.urlopen(req, timeout=15) as resp:
    if resp.status >= 300:
        raise RuntimeError(f"Discord webhook returned HTTP {resp.status}")
print("Discord notification sent successfully.")
PYEOF
