# api-gateway

Seule porte d'entrée publique du système Ajna. La gateway vérifie le JWT (EdDSA, JWKS de l'authentication-service) et relaie les requêtes vers auth, integration-service et core-service ; elle n'a ni base de données ni logique métier.

## Lancer

Utiliser Node.js 22 et le npm indiqué dans `package.json` pour appliquer le délai de sept jours à la résolution de nouvelles dépendances. `npm ci` installe les versions déjà verrouillées.

```bash
npm exec --yes --package=npm@11.21.3 -- npm ci
npm run dev      # http://localhost:8080
npm test
npm run typecheck
```

## Variables

| Variable | Rôle | Défaut |
|---|---|---|
| `PORT` | Port d'écoute de la gateway | `8080` |
| `AUTH_SERVICE_URL` | URL interne de l'authentication-service | — |
| `INTEGRATION_SERVICE_URL` | URL interne de l'integration-service | — |
| `CORE_SERVICE_URL` | URL interne du core-service | — |
| `BETTER_AUTH_URL` | Origine publique Better Auth (CORS, issuer JWT) | — |
| `FRONTEND_URL` | Origine publique du frontend (CORS) | — |
| `JWT_AUDIENCE` | Audience attendue dans les JWT | `cortex-api` |

## Routes

| Méthode | Chemin | Auth | Vers | Notes |
|---|---|---|---|---|
| GET | `/healthz` | Non | — | Liveness probe |
| GET | `/readyz` | Non | auth-service | Readiness (vérifie PostgreSQL) |
| GET/POST | `/api/auth/*` | Non | auth-service | Rate limit 120/min/IP, body ≤64 Ko, vérification Origin sur POST |
| GET | `/api/me` | JWT | — | Retourne l'ID utilisateur depuis le JWT |
| GET/POST | `/api/integrations/*` | JWT | integration-service | Body ≤16 Ko, timeout 60 s |
| GET | `/api/integrations/google/callback` | Non (state OAuth) | integration-service | Callback Google sans JWT |
| POST | `/chat` | JWT | core-service | SSE, body ≤256 Ko, timeout 120 s |
| GET/POST | `/insights/*` | JWT | core-service | treasury, bus-factor, costs, compliance, deduplicate (POST) |
| GET/POST/PUT/DELETE | `/processes`, `/processes/*` | JWT | core-service | Body ≤256 Ko, timeout 120 s |
| POST | `/processes/draft/upload` | JWT | core-service | Dépôt de document en multipart, body ≤5 Mo (+64 Ko d'enveloppe), vérifié après le JWT |
| GET/POST/PATCH | `/alerts`, `/alerts/*` ; GET `/org` | JWT | core-service | Body ≤256 Ko |

## Identité transmise

- La gateway recrée `x-user-id`, `x-user-role`, `x-user-email` depuis le JWT vérifié.
- Tout en-tête `x-user-*` envoyé par le client est ignoré.
- `/internal/*` du core n'est jamais exposé via la gateway.

## Erreurs

Codes JSON possibles : `unauthorized`, `auth_service_unavailable`, `integration_service_unavailable`, `core_service_unavailable`, `untrusted_origin`, `rate_limited`, `request_too_large`, `not_found`, `internal_error`.

Collection Bruno : `bruno/`.