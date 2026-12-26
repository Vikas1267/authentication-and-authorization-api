# Authentication & Authorization API

Centralized authentication and authorization microservice built with Spring Boot 3.5, Spring Security 6.5, PostgreSQL, and asymmetric JWTs (`RS256`, `PS256`, or `ES384`).

Built to sit between any frontend (React, Next.js, Vue, mobile apps) and any backend or API gateway (Spring Boot, Node.js, Python, Go, Nginx, Traefik), supporting both offline JWKS signature verification and online token introspection / policy checks.

## Tech Stack

- **Java 17+** / **Spring Boot 3.5.9** / **Spring Security 6.5**
- **PostgreSQL** (with automatic in-memory **H2** fallback in PostgreSQL compatibility mode when cloned locally without Postgres)
- **Nimbus JOSE + JWT** (`RS256` / `PS256` / `ES384`, JWKS discovery, key rotation)
- **Bucket4j + Caffeine** (bounded token-bucket rate limiting and token-state caching)
- **Spring Mail** (async email verification and password reset delivery when SMTP is configured)
- **Springdoc OpenAPI 3** (Swagger UI)

## Core Features

- **User Auth & Session Lifecycle**: Registration, username/email login, strong password rules, per-account lockout, multi-device refresh sessions, refresh token rotation with reuse family revocation, immediate access-token `jti` revocation on logout, `logout-all` via `tokenVersion`, and self-service deactivation (`DELETE /user/account`).
- **Two-Step TOTP MFA**: RFC 6238 6-digit authenticator app enrollment (`otpauth://` URI), AES-256-GCM encrypted secrets at rest, time-step replay prevention, pre-auth `mfa_challenge` token isolation, and SHA-256 hashed single-use recovery codes.
- **OAuth 2.0 & OIDC**: Discovery metadata (`/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server`), public key distribution (`/.well-known/jwks.json`), Authorization Code + mandatory PKCE (`S256`), Client Credentials (`client_credentials`), RFC 8693 Token Exchange (delegated `act` claim with strict scope downscoping), RFC 7662 Introspection, and RFC 7009 Revocation.
- **Gateway & Polyglot Backend Support**:
  - Offline verification via `GET /.well-known/jwks.json`
  - Online policy evaluation via `POST /auth/authorize-check`
  - Reverse-proxy ForwardAuth via `GET /auth/verify` (returns `X-Auth-User-Id`, `X-Auth-Username`, `X-Auth-Roles`, `X-Auth-Permissions`)
  - Scoped backend API keys (`X-Api-Key`) alongside HTTP Basic client credentials
- **RBAC & Governance**: Hierarchical roles (`ROLE_ADMIN > ROLE_MODERATOR > ROLE_USER`), granular permission authorities, admin user/role/client/API-key endpoints, zero-downtime key rotation, and security audit logging.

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

## Running Locally

### Option 1: Zero-Config Run (Maven Wrapper)

```powershell
.\mvnw.cmd spring-boot:run
```

On startup (`dev` profile by default):
1. `SmartDataSourceConfig` tries connecting to PostgreSQL at `jdbc:postgresql://localhost:5432/authdb` with username `root` and password `root` (and creates `authdb` if it does not exist).
2. If PostgreSQL is not installed or unavailable, it automatically falls back to an embedded H2 database (`MODE=PostgreSQL`), so anyone cloning the repo can run it immediately.

Useful local URLs:
- Health & active DB engine: `http://localhost:8080/health`
- Swagger UI: `http://localhost:8080/swagger-ui/index.html`
- OIDC Discovery: `http://localhost:8080/.well-known/openid-configuration`
- Public JWKS: `http://localhost:8080/.well-known/jwks.json`
- H2 Console (dev): `http://localhost:8080/h2-console`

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

## API Endpoints

### Discovery & Health
| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/health` | Public | Database connectivity, `databaseEngine`, and JWK key readiness |
| `GET` | `/actuator/health/liveness` | Public | Container liveness probe |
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

## Integrating Frontend & Backend Services

### Spring Boot Backend (`application.yml`)
```yaml
spring:
  security:
    oauth2:
      resourceserver:
        jwt:
          issuer-uri: http://localhost:8080
```

### Node.js / Express Backend (`jose`)
```js
import { createRemoteJWKSet, jwtVerify } from "jose";

const JWKS = createRemoteJWKSet(new URL("http://localhost:8080/.well-known/jwks.json"));

export async function requireAuth(req, res, next) {
  const token = req.headers.authorization?.replace(/^Bearer\s+/i, "");
  if (!token) return res.status(401).json({ error: "Missing token" });
  const { payload } = await jwtVerify(token, JWKS, {
    issuer: "http://localhost:8080",
    algorithms: ["RS256"],
  });
  req.user = payload;
  next();
}
```

### Nginx Reverse Proxy (`auth_request`)
```nginx
location = /_auth_verify {
    internal;
    proxy_pass http://auth-api:8080/auth/verify;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Api-Key "ak_live_your_gateway_api_key";
    proxy_set_header Authorization $http_authorization;
}
```

## Production & Deployment Notes

In `prod` profile (`SPRING_PROFILES_ACTIVE=prod`), H2 fallback, H2 console, Swagger UI, and seed accounts are disabled, and startup requires persistent PostgreSQL credentials, RSA/EC PEM keys, and an AES-256 `MFA_ENCRYPTION_KEY`:

```bash
# Generate 2048-bit PKCS#8 RSA keypair
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out private.pem
openssl rsa -pubout -in private.pem -out public.pem

# Generate 32-byte Base64 MFA encryption key
openssl rand -base64 32
```

See [.env.example](.env.example), [Dockerfile](Dockerfile), [docker-compose.yml](docker-compose.yml), and [render.yaml](render.yaml) for container deployment configs.

## Running Tests

```powershell
.\mvnw.cmd test
```

## Author

**Vikas Indla**
