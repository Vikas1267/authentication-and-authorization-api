# Authentication & Authorization API

Centralized authentication and authorization service built with Spring Boot 3.5, Spring Security 6.5, PostgreSQL, and asymmetric JWTs (`RS256`, `PS256`, or `ES384`).

Designed to sit between **any frontend** (React, Next.js, Vue, Angular, mobile apps) and **any backend or API gateway** (Spring Boot, Node.js, Python, Go, Nginx, Traefik). Backends can verify tokens offline using public JWKS keys or call online policy/introspection endpoints.

---

## Live Deployment (Free Tier: Render + Neon)

| Link | URL | What it does |
|---|---|---|
| **Interactive Swagger UI** | https://universal-auth-api-rhm4.onrender.com/swagger-ui/index.html | Test every endpoint directly in your browser |
| **API Overview** | https://universal-auth-api-rhm4.onrender.com/ | Service metadata and discovery URLs |
| **Health Check** | https://universal-auth-api-rhm4.onrender.com/health | App, PostgreSQL (`POSTGRESQL`), and signing key status |
| **OIDC Discovery** | https://universal-auth-api-rhm4.onrender.com/.well-known/openid-configuration | Standard OpenID / OAuth 2.0 metadata |
| **Public JWKS Keys** | https://universal-auth-api-rhm4.onrender.com/.well-known/jwks.json | Public RSA keys for backend JWT verification |

> **First-load note:** This demo runs on Render's Free tier (`0.15` CPU / `512 MB` RAM) backed by Neon Serverless PostgreSQL (`ap-southeast-1`). If nobody has used the API for 15 minutes, Render puts the container to sleep — the first request wakes it up, and warm requests respond in ~150 ms. See [Keeping the Live API Warm (24/7 Free)](#keeping-the-live-api-warm-247-free) below to avoid sleep delays on all devices.

---

## How to Use Swagger UI (Step-by-Step for Beginners)

Demo dev accounts are disabled in production, so start by creating your own user:

1. **Open Swagger UI**
   Go to https://universal-auth-api-rhm4.onrender.com/swagger-ui/index.html.

2. **Register a new user (`POST /auth/register`)**
   - Scroll to **Authentication & Sessions** and click **`POST /auth/register`**.
   - Click **`Try it out`**.
   - Edit the request body (passwords need at least 8 characters with uppercase, lowercase, a number, and a special character):
     ```json
     {
       "username": "vikas_demo",
       "email": "vikas.demo@example.com",
       "password": "Strong@Password1",
       "fullName": "Vikas Indla"
     }
     ```
   - Click **`Execute`**. You will get **`201 Created`**.

3. **Log in to get your JWT token (`POST /auth/login`)**
   - Click **`POST /auth/login`** -> **`Try it out`**.
   - Send:
     ```json
     {
       "usernameOrEmail": "vikas_demo",
       "password": "Strong@Password1"
     }
     ```
   - Click **`Execute`** -> **`200 OK`**.
   - In the response JSON under `data`, copy the value of **`accessToken`** (keep **`refreshToken`** too if you want to test `/auth/refresh` later).

4. **Paste your token into Swagger's `Authorize` button**
   - Scroll to the top right of the Swagger page and click **`Authorize`**.
   - Under **`BearerAuthentication (http, Bearer)`**, paste **only your raw `accessToken`** into the `Value` box (do not type `Bearer` — Swagger adds it automatically).
   - Click **`Authorize`**, then click **`Close`**.

5. **Call protected endpoints**
   - Open **`GET /auth/me`** (or **`GET /user/profile`**) -> click **`Try it out`** -> **`Execute`**.
   - You will get **`200 OK`** with your profile, assigned role (`ROLE_USER`), and permissions (`profile:read`, `profile:write`, `sessions:manage`).
   - From here you can also test **`GET /auth/sessions`**, **`POST /auth/refresh`**, **`POST /auth/mfa/setup`** (authenticator app 2FA), **`POST /auth/logout`**, or **`POST /auth/logout-all`**.

---

## Core Features

- **User Auth & Session Lifecycle**: Registration, username/email login, strong password rules, brute-force account lockout, multi-device refresh sessions, refresh token rotation with reuse family revocation, immediate access-token `jti` revocation on logout, `logout-all` via `tokenVersion`, and self-service deactivation (`DELETE /user/account`).
- **Two-Step TOTP MFA**: RFC 6238 6-digit authenticator app enrollment (`otpauth://` URI), AES-256-GCM encrypted secrets at rest, time-step replay protection, pre-auth `mfa_challenge` token isolation, and SHA-256 hashed single-use recovery codes.
- **OAuth 2.0 & OIDC**: Discovery metadata (`/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server`), public key distribution (`/.well-known/jwks.json`), Authorization Code + mandatory PKCE (`S256`), Client Credentials (`client_credentials`), RFC 8693 Token Exchange (delegated `act` claim with scope downscoping), RFC 7662 Introspection, and RFC 7009 Revocation.
- **Gateway & Polyglot Backend Support**:
  - Offline verification via `GET /.well-known/jwks.json`
  - Online policy check via `POST /auth/authorize-check`
  - Reverse-proxy ForwardAuth via `GET /auth/verify` (returns `X-Auth-User-Id`, `X-Auth-Username`, `X-Auth-Roles`, `X-Auth-Permissions`)
  - Scoped backend API keys (`X-Api-Key`) alongside HTTP Basic client credentials
- **RBAC & Governance**: Hierarchical roles (`ROLE_ADMIN > ROLE_MODERATOR > ROLE_USER`), granular permission authorities, admin user/role/client/API-key endpoints, zero-downtime key rotation, and security audit logs.

---

## Running Locally

### Option 1: Zero-Config Run (Maven Wrapper)

```powershell
.\mvnw.cmd spring-boot:run
```

On startup (`dev` profile by default):
1. `SmartDataSourceConfig` tries connecting to PostgreSQL at `jdbc:postgresql://localhost:5432/authdb` with username `root` and password `root` (and creates `authdb` automatically if it doesn't exist yet).
2. If PostgreSQL is not running locally, the app falls back to an embedded in-memory H2 database (`MODE=PostgreSQL`), so anyone cloning the repo can run it immediately with zero database setup.

Local URLs:
- Service overview: http://localhost:8080/
- Health & active DB engine: http://localhost:8080/health
- Swagger UI: http://localhost:8080/swagger-ui/index.html
- OIDC Discovery: http://localhost:8080/.well-known/openid-configuration
- Public JWKS: http://localhost:8080/.well-known/jwks.json
- H2 Console (dev only): http://localhost:8080/h2-console

### Option 2: Docker Compose (App + PostgreSQL)

```bash
docker compose up -d --build
```

### Seeded Development Accounts & Clients (`dev` profile only)

| Kind | Identifier | Password / Secret | Notes |
|---|---|---|---|
| User | `admin` (`admin@authservice.local`) | `Admin@123456!` | `ROLE_ADMIN` with all permissions |
| User | `user` (`user@authservice.local`) | `User@123456!` | `ROLE_USER` (`profile:read`, `profile:write`, `sessions:manage`) |
| Client | `demo-gateway` | `gateway-dev-secret-change-me` | Confidential client (`client_credentials`, scopes `introspect authorize`) |
| Client | `demo-spa` | - | Public PKCE client (`http://localhost:3000/callback`, `http://localhost:5173/callback`) |
| Client | `demo-backend` | `backend-dev-secret-change-me` | Confidential client (`authorization_code`, `refresh_token`, `client_credentials`, `token-exchange`) |

---

## Connecting Your Frontend & Backend

### 1. Frontend (React / Next.js / Vue / Mobile)
- Add your frontend's exact origin (for example `https://my-app.vercel.app`) to `CORS_ALLOWED_ORIGINS` in Render **Environment** (`http://localhost:3000`, `http://localhost:5173`, and `http://localhost:4200` can be listed comma-separated).
- **JSON Bearer mode (works on every browser & mobile app out of the box)**:
  Call `POST /auth/login` -> read `data.accessToken` & `data.refreshToken` -> send `Authorization: Bearer <accessToken>` to your backend -> refresh with `POST /auth/refresh`.
- **HttpOnly Cookie mode (optional for SPAs)**:
  Send header `X-Token-Transport: cookie` on `/auth/login` and `/auth/refresh`. If your frontend and auth API are on different domains (e.g. `vercel.app` -> `onrender.com`), set `AUTH_COOKIES_SAME_SITE=None` and keep `AUTH_COOKIES_SECURE=true`.

### 2. Spring Boot Resource Server (`application.yml`)
```yaml
spring:
  security:
    oauth2:
      resourceserver:
        jwt:
          issuer-uri: https://universal-auth-api-rhm4.onrender.com
```

### 3. Node.js / Express Backend (`jose`)
```js
import { createRemoteJWKSet, jwtVerify } from "jose";

const ISSUER = "https://universal-auth-api-rhm4.onrender.com";
const JWKS = createRemoteJWKSet(new URL(`${ISSUER}/.well-known/jwks.json`));

export async function requireAuth(req, res, next) {
  const token = req.headers.authorization?.replace(/^Bearer\s+/i, "");
  if (!token) return res.status(401).json({ error: "Missing token" });

  const { payload } = await jwtVerify(token, JWKS, {
    issuer: ISSUER,
    algorithms: ["RS256"],
  });
  req.user = payload;
  next();
}
```

### 4. Nginx Reverse Proxy (`auth_request`)
```nginx
location = /_auth_verify {
    internal;
    proxy_pass https://universal-auth-api-rhm4.onrender.com/auth/verify;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Api-Key "ak_live_your_gateway_api_key";
    proxy_set_header Authorization $http_authorization;
}
```

---

## Keeping the Live API Warm (24/7 Free)

Render Free gives **750 free instance hours/month** per workspace (a 31-day month is 744 hours), and spins down free containers after 15 minutes with zero traffic. To keep warm ~150 ms responses on all devices without cold starts:

1. Create a free monitor on **UptimeRobot** (5-minute interval) or **cron-job.org** (5–10 minute interval).
2. Point an HTTP `GET` check to:
   `https://universal-auth-api-rhm4.onrender.com/actuator/health/liveness`
3. Ping **`/actuator/health/liveness`** rather than `/health` — it checks JVM/web liveness without querying PostgreSQL, keeping Render warm while allowing Neon Serverless Postgres to scale to zero when idle so you stay well within Neon's 100 CU-hours/month free tier. *(Make sure no other Render services in your workspace are active at the same time so you stay inside 750 hours/month.)*

---

## API Endpoints Reference

### Discovery & Health
| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/` | Public | Service metadata and discovery URLs |
| `GET` | `/health` | Public | Database connectivity, `databaseEngine`, and JWK key readiness |
| `GET` | `/actuator/health/liveness` | Public | Lightweight container liveness probe (no DB query) |
| `GET` | `/.well-known/jwks.json` | Public | Public asymmetric signing keys |
| `GET` | `/.well-known/openid-configuration` | Public | OIDC discovery document |
| `GET` | `/.well-known/oauth-authorization-server` | Public | OAuth 2.0 server metadata |

### Authentication, Sessions & Recovery
| Method | Path | Auth | Description |
|---|---|---|---|
| `POST` | `/auth/register` | Public | Create a new `ROLE_USER` account |
| `POST` | `/auth/login` | Public | Login with username or email (`X-Token-Transport: cookie` optional) |
| `POST` | `/auth/refresh` | Public | Rotate refresh token (JSON body or `HttpOnly` cookie) |
| `POST` | `/auth/logout` | `ROLE_USER`+ | Revoke current session and access token `jti` |
| `POST` | `/auth/logout-all` | `ROLE_USER`+ | Revoke all sessions and invalidate existing access tokens |
| `GET` | `/auth/me` | `ROLE_USER`+ | Current user profile, roles, and permissions |
| `GET` / `DELETE` | `/auth/sessions`, `/auth/sessions/{familyId}` | `ROLE_USER`+ | View active sessions or revoke a specific session |
| `POST` | `/auth/change-password` | `ROLE_USER`+ | Change password and revoke all active sessions |
| `POST` | `/auth/forgot-password` | Public | Request a single-use password reset token |
| `POST` | `/auth/reset-password` | Public | Complete password reset |
| `POST` | `/auth/verify-email` | Public | Confirm email verification token |
| `POST` | `/auth/resend-verification` | `ROLE_USER`+ | Re-send email verification |

### Multi-Factor Authentication (TOTP)
| Method | Path | Auth | Description |
|---|---|---|---|
| `POST` | `/auth/mfa/setup` | `ROLE_USER`+ | Generate pending Base32 secret and `otpauth://` URI |
| `POST` | `/auth/mfa/enable` | `ROLE_USER`+ | Verify password + 6-digit TOTP; returns 8 recovery codes once |
| `POST` | `/auth/mfa/verify` | `mfaToken` | Complete login using 6-digit TOTP or a single-use recovery code |
| `POST` | `/auth/mfa/disable` | `ROLE_USER`+ | Disable MFA (requires password + TOTP/recovery code) |
| `POST` | `/auth/mfa/recovery-codes/regenerate` | `ROLE_USER`+ | Rotate recovery codes (requires password + TOTP) |

### OAuth 2.0, Gateway & User/Admin
| Method | Path | Auth | Description |
|---|---|---|---|
| `POST` | `/oauth2/authorize` | `ROLE_USER`+ | Issue authorization code (PKCE `S256` required) |
| `POST` | `/oauth2/token` | Client | `authorization_code`, `refresh_token`, `client_credentials`, `token-exchange` |
| `POST` | `/oauth2/introspect` | Confidential Client | RFC 7662 token introspection |
| `POST` | `/oauth2/revoke` | Confidential Client | RFC 7009 token revocation |
| `GET` | `/oauth2/userinfo` | `ROLE_USER`+ | OIDC UserInfo claims |
| `POST` | `/auth/introspect` | Client / `X-Api-Key` | Form or JSON token introspection |
| `POST` | `/auth/authorize-check` | Client / `X-Api-Key` | Verify token, audience, roles, permissions, and scopes |
| `GET` | `/auth/verify` | Gateway / `X-Api-Key` | ForwardAuth check returning `X-Auth-*` headers or `401`/`403` |
| `GET` / `PATCH` | `/user/profile` | `ROLE_USER`+ | Read or update own profile |
| `DELETE` | `/user/account` | `ROLE_USER`+ | Deactivate own account (requires password) |
| `GET` / `POST` / `PUT` / `PATCH` / `DELETE` | `/admin/**` | `ROLE_ADMIN` | Users, roles, permissions, clients, `/admin/api-keys`, `/admin/keys/rotate`, audit logs |

---

## Project Structure

```text
src/main/java/com/vikas/authservice/
├── config/       # Properties, DataSource auto-fallback, async executor, seed data, OpenAPI
├── controller/   # Auth, AccountRecovery, Mfa, OAuth2, Gateway, WellKnown, User, Admin, Health
├── dto/          # Validated request/response models and ApiResponse envelope
├── entity/       # User, Role, Permission, RefreshToken, RevokedToken, VerificationToken, MfaRecoveryCode, ServiceClient, AuthorizationCode, ApiKey, AuditLog
├── exception/    # Typed HTTP exceptions and GlobalExceptionHandler
├── repository/   # Spring Data JPA repositories and scalar auth-state projections
├── security/     # Filter chain, JWT & JWK key strategies, Bucket4j limiter, CORS, cookies, AES-GCM
└── service/      # Auth, MFA/TOTP, OAuth2 grant handlers, introspection, caching, audit, mail
```

---

## Production Configuration & Tests

In `prod` profile (`SPRING_PROFILES_ACTIVE=prod`), H2 fallback, H2 console, and seed accounts are disabled, and startup requires persistent PostgreSQL credentials, RSA/EC PEM keys, and an AES-256 `MFA_ENCRYPTION_KEY`:

```bash
# Generate 2048-bit PKCS#8 RSA keypair
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out private.pem
openssl rsa -pubout -in private.pem -out public.pem

# Generate 32-byte Base64 MFA encryption key
openssl rand -base64 32
```

Deployment files: [.env.example](.env.example), [Dockerfile](Dockerfile), [docker-compose.yml](docker-compose.yml), and [render.yaml](render.yaml).

Run the test suite locally:

```powershell
.\mvnw.cmd test
```

## Author

**Vikas Indla**
