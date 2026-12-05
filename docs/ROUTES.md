# Documentation des routes — API Gateway

L’API Gateway (`api-gateway`, port `8080` par défaut en local) est l’unique point d’entrée exposé aux clients.
Elle relaie les routes `/api/auth/*` vers `authentication-service` (port interne `3001`), valide les JWT via JWKS pour les routes protégées, relaie `/api/integrations/*` vers `integration-service` (port interne `3002`, via `INTEGRATION_SERVICE_URL`) et relaie `/chat`, `/challenge`, `/insights/*` vers `core-service` (port interne `3003`, via `CORE_SERVICE_URL`). Les routes `/internal/*` du core ne sont jamais exposées par la gateway.

Une collection **Bruno** prête à l’emploi est disponible dans [`api-gateway/bruno/`](../bruno/).

---

## Règles transverses

- **CORS (`/api/*`)** : Origines autorisées `BETTER_AUTH_URL` et `FRONTEND_URL`, `credentials: true`, méthodes `GET`, `POST`, `OPTIONS`, en-têtes autorisés `Authorization`, `Content-Type`.
- **Cache (`/api/*`)** : `Cache-Control: no-store` ajouté sur toutes les réponses.
- **En-têtes de sécurité** : `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, `Strict-Transport-Security` activé lorsque `BETTER_AUTH_URL` est en `https:`.
- **Contrôles spécifiques à `/api/auth/*`** :
  - **Rate limit** : 120 requêtes / minute par adresse IP TCP (`Retry-After` + HTTP `429 {"error":"rate_limited"}` en cas de dépassement).
  - **Vérification `Origin`** : Sur `POST`, si l’en-tête `Origin` est présent et ne correspond ni à `BETTER_AUTH_URL` ni à `FRONTEND_URL`, la gateway répond `403 {"error":"untrusted_origin"}`.
  - **Taille maximale du body** : `64 Ko` (`413 {"error":"request_too_large"}` au-delà).
  - **Validation du chemin** : Seuls les chemins canoniques correspondant à `^/api/auth(?:/[a-zA-Z0-9_-]+)+/?$` sont relayés (`404 {"error":"not_found"}` sinon).
  - **En-têtes transmis au service d’auth** : uniquement une liste blanche (`accept`, `accept-language`, `content-type`, `cookie`, `origin`, `referer`, `sec-fetch-*`, `user-agent`), complétée par `x-forwarded-host`, `x-forwarded-proto` et `x-forwarded-for`.

---

## 1. Santé & disponibilité (Probes)

### `GET /healthz`
- **Auth** : Aucune
- **Description** : Probe de vivacité (*liveness*) de l’API Gateway.
- **Réponse `200 OK`** :
  ```json
  { "status": "ok" }
  ```

### `GET /readyz`
- **Auth** : Aucune
- **Description** : Probe de disponibilité (*readiness*). Vérifie que la gateway n’est pas en cours d’arrêt (`SIGTERM`) et interroge `GET /readyz` sur `authentication-service` (qui teste PostgreSQL via `SELECT 1`, timeout `4 s`).
- **Réponses** :
  - `200 OK` : `{ "status": "ready" }`
  - `503 Service Unavailable` : `{ "status": "not ready" }`

---

## 2. Authentification (`/api/auth/*` — Proxy vers Better Auth)

> **Chemins désactivés** dans `authentication-service` : `/api/auth/get-access-token`, `/api/auth/refresh-token`, `/api/auth/account-info`.
> L’authentification par email/mot de passe est désactivée (`emailAndPassword.enabled = false`).

### `GET /api/auth/ok`
- **Auth** : Aucune
- **Description** : Vérification de santé de Better Auth.
- **Réponse `200 OK`** :
  ```json
  { "ok": true }
  ```

### `GET /api/auth/jwks`
- **Auth** : Aucune
- **Description** : Retourne le jeu de clés publiques JSON Web Key Set (**EdDSA / Ed25519**, rotation 30 jours, période de grâce 24 h) servant à vérifier les JWT.
- **Réponse `200 OK`** :
  ```json
  {
    "keys": [
      { "alg": "EdDSA", "crv": "Ed25519", "kty": "OKP", "x": "...", "kid": "..." }
    ]
  }
  ```

### `POST /api/auth/sign-in/social`
- **Auth** : Aucune (vérification `Origin` si présent)
- **Description** : Démarre le flux OAuth2 Google (avec PKCE) géré par Better Auth.
- **En-têtes recommandés** :
  - `Origin: http://localhost:5173`
  - `Content-Type: application/json`
- **Body JSON** :
  ```json
  {
    "provider": "google",
    "callbackURL": "http://localhost:5173/",
    "disableRedirect": true
  }
  ```
- **Réponse `200 OK`** : retourne toujours un statut HTTP `200` avec l’URL d’autorisation Google (`{"url": "https://accounts.google.com/...", "redirect": false}`) ainsi que le cookie signé d’état OAuth (`Set-Cookie: better-auth.state=...`, ou `__Secure-better-auth.state=...` en HTTPS). Sans `disableRedirect: true`, Better Auth répond également `200 OK` avec `"redirect": true` et ajoute l’en-tête `Location`.
- **Important (cookie d’état OAuth)** : Le client qui démarre `POST /api/auth/sign-in/social` reçoit le cookie `better-auth.state` et doit être le même navigateur/client qui suit le callback Google (`GET /api/auth/callback/google`), sans quoi le callback échoue pour cause de `state_mismatch`.

### `GET /api/auth/callback/google`
- **Auth** : Cookie d’état OAuth2 (`better-auth.state`) + paramètres `code` et `state` fournis par Google
- **Description** : URI de redirection OAuth2 déclarée dans Google Cloud Console (`http://localhost:8080/api/auth/callback/google` en local). Crée ou met à jour l’utilisateur en base, pose le cookie de session `HttpOnly` (`SameSite=Lax`, `Secure` en HTTPS) et redirige (`302`) vers `callbackURL`.

### `GET /api/auth/get-session`
- **Auth** : Cookie de session Better Auth (`Cookie: better-auth.session_token=...`)
- **Description** : Retourne la session active et le profil utilisateur associés au cookie, ou `null` si aucune session valide n’est présente.

### `GET /api/auth/token`
- **Auth** : Cookie de session Better Auth
- **Description** : Émet un JWT signé en **EdDSA** pour les appels API vers la gateway et les futurs microservices.
  - Claims : `sub` (ID utilisateur), `email` (adresse email), `role` (`direction`, `finance`, `tech`, `dpo`, `collaborateur`), `iss` (`BETTER_AUTH_URL`), `aud` (`JWT_AUDIENCE`, défaut `cortex-api`), `iat`, `exp`.
  - Durée de vie : **5 minutes**.
- **Réponse `200 OK`** :
  ```json
  { "token": "eyJ..." }
  ```

### `POST /api/auth/sign-out`
- **Auth** : Cookie de session Better Auth (vérification `Origin` si présent)
- **Description** : Supprime la session côté base de données et invalide le cookie de session.
  *Note : un JWT déjà émis reste valide jusqu’à son expiration (5 min max).*

---

## 3. Routes protégées

### `GET /api/me`
- **Auth** : `Authorization: Bearer <jwt>` obligatoire
- **Validation effectuée par `requireAuth`** :
  - Format `Bearer <header>.<payload>.<signature>` (taille max de l’en-tête : `8192` octets).
  - Signature vérifiée localement via le JWKS en cache (`GET /api/auth/jwks` de `authentication-service`), algorithme `EdDSA`, `issuer` = `BETTER_AUTH_URL`, `audience` = `JWT_AUDIENCE`, `maxTokenAge` = `5m`, `clockTolerance` = `5s`.
  - Tout en-tête `x-user-*` envoyé par le client est ignoré ; seul le `sub` vérifié du JWT est propagé en interne.
- **Réponses** :
  - `200 OK` :
    ```json
    { "id": "<user-id>" }
    ```
  - `401 Unauthorized` (+ `WWW-Authenticate: Bearer`) : `{ "error": "unauthorized" }`
  - `503 Service Unavailable` : `{ "error": "auth_service_unavailable" }` (JWKS inaccessible / timeout)

---

## 4. Intégrations (`/api/integrations/*` — Proxy vers `integration-service`)

Routes relayées vers `INTEGRATION_SERVICE_URL` (timeout `60 s`, corps limité à `16 Ko`, chemins canoniques `^/api/integrations(?:/[a-zA-Z0-9_-]+)+/?$` uniquement).
Toutes les routes exigent `Authorization: Bearer <jwt>` vérifié par la gateway avant relais, sauf `GET /api/integrations/google/callback` (appelé par Google, protégé côté `integration-service` par `state` + cookie HttpOnly `cortex_google_oauth`). Les cookies ne sont transmis que sur les routes `.../callback`.

| Méthode | Route | Rôle |
|---|---|---|
| `GET` | `/api/integrations/connectors` | Liste des connecteurs et statut de connexion de l'utilisateur |
| `GET` | `/api/integrations/events?connector&source&limit≤200` | Événements au format canonique |
| `GET` | `/api/integrations/quarantine` | Événements bloqués par le Data Cleaner (PII, injection de prompt) |
| `GET` | `/api/integrations/google/status` | État de la connexion Google |
| `POST` | `/api/integrations/google/connect` `{sources}` | Démarre la connexion Google (`mock` ou URL OAuth PKCE S256) |
| `GET` | `/api/integrations/google/callback` | Retour Google → redirige vers `FRONTEND_URL/integrations?provider=google&status=connected\|error&reason=` |
| `POST` | `/api/integrations/google/sync` `{sources, sinceDays≤90, maxItemsPerSource≤100}` | Synchronise Gmail / Drive / Calendar et pousse vers `core-service` |
| `POST` | `/api/integrations/google/disconnect` | Révoque le token et supprime les données (local + core) |

Si `INTEGRATION_SERVICE_URL` n’est pas configuré, la gateway répond `503 {"error":"integration_service_unavailable"}` (après contrôle JWT).

---

## 5. Cerveau & Challenger (`/chat`, `/challenge`, `/insights/*` — Proxy vers `core-service`)

Routes relayées vers `CORE_SERVICE_URL` (timeout `120 s` pour supporter le streaming SSE, corps limité à `256 Ko`).
Toutes ces routes exigent `Authorization: Bearer <jwt>`. Tout en-tête `x-user-*` envoyé par le client est supprimé et remplacé exclusivement par l’identité vérifiée du JWT : `x-user-id`, `x-user-role`, `x-user-email`.
Les routes `/internal/*` ne sont jamais relayées (`404`).

| Méthode | Route | Rôle |
|---|---|---|
| `POST` | `/chat` | Conversation SSE avec le Cerveau (événements `token`, `citations`, `challenge`, `done`) |
| `POST` | `/challenge` | Audit indépendant par le Challenger (OpenAI / fake) avec alerte/escalade DPO éventuelle |
| `GET` | `/insights/treasury` | Synthèse trésorerie (réservée aux rôles `direction` et `finance`, `403` sinon) |
| `GET` | `/insights/bus-factor` | Détection des savoirs critiques concentrés sur une personne (ex. Marc Lefèvre sur SEPA) |
| `GET` | `/insights/deduplicate` | Détection des tâches / tickets en double (ex. `TECH-042`) |
| `GET` | `/insights/compliance` | Vérification de conformité réglementaire (RGPD, CNIL, AI Act, Code du travail) |

Si `CORE_SERVICE_URL` n’est pas configuré, la gateway répond `503 {"error":"core_service_unavailable"}` (après contrôle JWT).

## Récapitulatif des codes d’erreur Gateway

| Code | Corps JSON | Cause |
| :--- | :--- | :--- |
| `401` | `{"error":"unauthorized"}` | JWT absent, invalide, expiré ou claims invalides |
| `403` | `{"error":"untrusted_origin"}` | En-tête `Origin` non autorisé sur `POST /api/auth/*` |
| `404` | `{"error":"not_found"}` | Chemin `/api/auth/*` ou `/api/integrations/*` non canonique, ou route inconnue |
| `413` | `{"error":"request_too_large"}` | Corps > 64 Ko sur `/api/auth/*` ou > 16 Ko sur `/api/integrations/*` |
| `429` | `{"error":"rate_limited"}` | Limite de 120 req/min/IP atteinte sur `/api/auth/*` |
| `500` | `{"error":"internal_error"}` | Erreur interne non gérée |
| `502` | `{"error":"auth_service_unavailable"}` / `{"error":"integration_service_unavailable"}` | Service amont injoignable |
| `503` | `{"status":"not ready"}` / `{"error":"auth_service_unavailable"}` / `{"error":"integration_service_unavailable"}` | Service non prêt (`/readyz`), JWKS indisponible ou `INTEGRATION_SERVICE_URL` absent |
| `504` | `{"error":"auth_service_unavailable"}` / `{"error":"integration_service_unavailable"}` | Timeout du proxy vers le service amont |

---

## Utilisation de la collection Bruno

1. Ouvre **Bruno** → **Open Collection** → sélectionne le dossier [`api-gateway/bruno`](../bruno).
2. Choisis l’environnement **`local`** (`http://localhost:8080`).
3. Teste la santé avec `Health / Healthz` et `Health / Readyz`, puis `Auth / Auth OK` et `Auth / JWKS`.
4. `Auth / Google Sign-In` permet de vérifier le proxy et la génération de l’URL Google + du cookie `better-auth.state`. **Attention** : le cookie d’état OAuth2 étant stocké dans Bruno et non dans votre navigateur, ouvrir cette URL dans le navigateur échouera au callback (`state_mismatch`).
5. Pour tester le parcours authentifié complet :
   - Lance la connexion Google depuis le navigateur (via le frontend `http://localhost:5173`) afin que le navigateur conserve le cookie `better-auth.state` jusqu’au callback,
   - Récupère la valeur du cookie `better-auth.session_token` (ou `__Secure-better-auth.session_token` en HTTPS) dans les DevTools et renseigne la variable secrète **`sessionCookie`** de l’environnement Bruno,
   - Exécute `Auth / Get Session` puis `Auth / Get JWT Token` (son script post-réponse renseigne automatiquement `jwtToken`),
   - Exécute `Protected / Get Me` qui utilise `Bearer {{jwtToken}}`.
