# FortiMFA current-state audit

This document records the repository as found on 2026-09-01, before the MVP implementation in this work session. It is intentionally an audit of the starting point; the README and architecture document describe the resulting system.

> Product direction update (2026-09-08): the original audit assumed FortiGate SSL VPN. That direction is superseded. FortiMFA now targets FortiGate/FortiClient remote-access IPsec VPN, with modern IKEv2/EAP compatibility as the next P0 milestone. The existing classic RADIUS PAP implementation must not be represented as verified IKEv2 support.

## Repository and architecture found

- The repository contains 979 lines across eleven source/schema files. The directory is not a Git working tree, so there is no commit history, branch metadata, CI history, or recoverable baseline in this copy.
- The implementation language is Go 1.25.1. There is no frontend framework; the only HTTP route is `GET /health`.
- The application is a single process with a composition root in `internal/app`, a standard-library HTTP server, structured JSON logging through `slog`, PostgreSQL through `pgx`, and Redis through `go-redis`.
- Startup requires both PostgreSQL and Redis to be reachable. Graceful HTTP shutdown and dependency closure are implemented.
- The single SQL migration models directory sources, users, contacts, Telegram links, RADIUS clients, administrators, short-lived SMS/Telegram OTP transactions, notification delivery, and audit logs.

## Implemented at the starting point

- Environment loading for application, HTTP, logging, PostgreSQL, and Redis settings.
- PostgreSQL and Redis connection checks.
- JSON structured application logs.
- A dependency-aware health endpoint.
- Initial database DDL with foreign keys, checks, indexes, timestamps, and update triggers.
- A clean baseline: `go test ./...`, `go vet ./...`, and `go build ./cmd/server` pass, but there are no tests.

## Missing or non-functional

- No migration runner, Docker image, Compose stack, environment example, README, Makefile, deployment manifests, or CI pipeline.
- No administrator bootstrap, password hashing, login, sessions, CSRF protection, authorization, admin API, or admin UI.
- No user primary authentication, local password storage, LDAP connection/authentication code, or directory synchronization.
- No TOTP generation, storage, enrollment, QR presentation, confirmation, verification, replay prevention, lockout, rate limiting, or recovery codes.
- No RADIUS listener or packet processing. The `radius_clients` table is unused.
- No user self-service portal.
- No authentication/audit event writer despite the audit table.
- No Prometheus metrics and no distinct liveness/readiness endpoints.
- No SMS or Telegram provider implementation despite the schema.
- No tests or test fixtures.

## Security concerns in the starting point

- PostgreSQL defaults to the username/password `postgres` and TLS disabled; this is acceptable only as a local-development convenience and unsafe for production.
- LDAP bind passwords and RADIUS shared secrets are modeled as plaintext `TEXT` fields.
- No application encryption key or at-rest encryption abstraction exists.
- No authentication, authorization, sessions, brute-force controls, rate limiting, or audit persistence exists.
- The health response states dependencies are up before probing them, although it corrects the response after the probes.
- The application has no request-size limits, security headers, trusted-proxy policy, request IDs, or panic recovery.
- The schema defaults users to SMS and has no TOTP state, contradicting the requested MVP priority.
- The OTP transaction comment suggests Redis or hashes but does not provide an implementation or a durable TOTP credential model.

No SQL injection, XSS, CSRF, SSRF, IDOR, LDAP injection, RADIUS spoofing, or OTP race could be exercised because those paths did not yet exist. Their absence is not evidence of safety; the security design for the implemented paths is documented in `docs/security.md`.

## MVP recommendation

Retain the Go monolith, PostgreSQL, Redis, `slog`, configuration package, connection pools, and incremental SQL migrations. They are small, understandable, and suitable for an on-premise MVP.

Refactor the HTTP layer into a server-rendered admin/self-service application; add domain services for password hashing, envelope encryption, TOTP/recovery, primary authentication, sessions, audit events, and rate limiting; and add a UDP RADIUS listener in the same process. Use local users for the reproducible first-run path while supporting LDAP/AD as the intended external primary factor. FortiClient should send `primary-password,TOTP` through RADIUS PAP; the final comma is the delimiter so primary passwords may contain earlier commas.

Add only incremental migrations. Do not turn the application into microservices or require Vault/Kubernetes for the MVP.

## Postponed

- SMS and Telegram OTP delivery, provider-specific settings, and test-message workflows.
- Directory synchronization, SCIM, advanced RBAC, and multi-node distributed session management.
- RADIUS challenge/response and MS-CHAPv2. The MVP RADIUS flow requires PAP inside the protected FortiGate-to-FortiMFA network because LDAP password verification needs the clear primary password.
- Mandatory Vault Transit/HSM integration. The encryption interface is application-level AES-256-GCM with keys supplied outside the image, leaving room for a later provider.
- Kubernetes/Helm until the Docker-deployed end-to-end path is stable.
- Rich charts and high-cardinality metrics.
