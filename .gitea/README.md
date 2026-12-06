# CI API Gateway sur Gitea

## Périmètre du MVP

Seuls `ci-cd-dev.yaml` (push sur `develop`) et `qa-nightly.yaml` sont actifs. La publication sur `develop` attend `quick-checks` et le scan de secrets de l’image. Les fichiers dans [`workflow-drafts/`](workflow-drafts/) sont conservés pour référence et ne sont pas exécutés par Gitea.

## Protection de `main` (avant activation des brouillons)

Avant d’activer les workflows PR et production, isoler les jobs PR du runner privilégié et retirer les notifications PR qui nécessitent un secret. Le contrôle de production devra refuser toute exécution sans preuve que le job QA attendu a réussi dans le run Gitea de la PR correspondante.

Dans la protection de branche Gitea, interdire les pushes directs sur `main`, exiger des commits signés et rendre obligatoire le statut `Pull Request Validation / Required QA (main) (pull_request)` affiché par Gitea après une exécution de PR. Ce job n’est obligatoire que sur `main` et agrège les jobs de QA bloquants, hors notifications.

Utiliser **Create merge commit** (pas squash, rebase ni fast-forward) et un merge signé. Le workflow post-merge vérifie que le premier parent est l’ancien `main` et que le second parent, le HEAD de la PR, a obtenu ce statut précis avec la valeur `success`. Sans ce statut, aucune promotion n’a lieu. La protection Gitea, et non le contrôle post-push, empêche la fusion elle-même.

## Runner et secrets

- Le label `ubuntu-arm64` doit correspondre à un runner dédié et de confiance, avec Docker et Docker Compose **2.24.4+**. Le daemon Docker doit être local au runner. Les smoke tests / ZAP joignent le `127.0.0.1` de l’hôte Docker : pour ces jobs, régler `container.network: host` dans `act_runner` puis redémarrer le runner.
- La publication, la promotion et la récupération des images utilisent par défaut `TAILSCALE_GITEA_IP` depuis Doppler (`CI-CD` / `CI`) via [`scripts/ci/resolve-registry.sh`](../scripts/ci/resolve-registry.sh) (sinon fallback sur `GITEA_OCI_REGISTRY_HOST: gitea.mac-ops.dev` en HTTPS avec chunks de 50 Mio pour Cloudflare). Sur l’IP Tailscale en HTTP, configurer `"insecure-registries"` dans `/etc/docker/daemon.json` sur les runners et nœuds K3s.
- Les jobs qui utilisent les images CI de Gitea choisissent `ci/runner-base` ou `ci/runner-ci` avec le tag `CI_IMAGE_TAG`. Sur `develop`, `main` et le nightly, définir `CI_IMAGE_TAG` dans Doppler (`CI-CD` / `CI`) ; si la variable ou le token Doppler est absent, le tag reste `v0.1.0`.
- Dans les PR, `resolve-ci-registry` sélectionne l’image du runner via la variable Gitea non secrète `CI_REGISTRY_HOST` (fallback `gitea.mac-ops.dev`) et `CI_IMAGE_TAG` (repli `v0.1.0`). Ce job et `Required QA (main)` utilisent une image Python publique de Docker Hub épinglée à son digest.
- Pour une future activation des PR, ne transmettre ni `DOPPLER_CI_SERVICE_TOKEN` ni `SONAR_TOKEN` aux workflows PR. Restreindre les jobs Docker PR à un runner isolé, sans accès au runner privilégié utilisé pour publier.
- La stack éphémère de smoke test démarre l’image candidate locale `api-gateway` avec un service `auth-mock` sur le réseau privé Docker Compose et n’expose que la gateway sur un port loopback aléatoire (`127.0.0.1`). Les tests Bruno (`Health` et `Auth/Auth OK.bru`) et le scan OWASP ZAP baseline vérifient les endpoints `/healthz`, `/readyz` et `/api/auth/ok`.
- Après publication de l’image, `deploy-dev` met à jour le tag ArgoCD sur `Anja:develop`, indépendamment des smoke tests Bruno/ZAP. Ce déploiement reste bloquant : `ANJA_GIT_TOKEN` dans Doppler (ou `GITEA_TOKEN` à défaut) doit permettre de pousser sur cette branche. Un accès au registre OCI seul ne suffit pas.
- Le workflow `develop` publie les tags d’image `dev-<sha>`, `develop` et `<semver>-dev.<sha>`. Le workflow `main` vérifie la PR fusionnée, l’origine Gitea Actions du statut `Required QA (main)`, exécute le Quality Gate SonarQube, puis publie les tags d’image `prod-<sha>`, `<semver>`, `latest` et pousse le tag Git annoté.

## Rapports externes SonarQube

Sur `develop`, le job SonarQube utilise les artefacts `sonar-semgrep` et `sonar-hadolint` du même run, en plus de la couverture LCOV (`coverage/lcov.info`). Seuls les constats de sécurité Semgrep hors détection de secrets sont exportés en SARIF, sans extrait de code ni message interpolé. Hadolint est importé comme constat de maintenabilité sur `Dockerfile`. Sur `main`, SonarQube bloque la promotion en production via `-Dsonar.qualitygate.wait=true`.
