# Architecture

FortiMFA is a deliberately small Go monolith. One binary serves the HTTPS-facing admin and self-service web application and the UDP RADIUS authentication endpoint. PostgreSQL owns durable identity, encrypted MFA credentials, recovery hashes, sessions, policy state, and audit data. Redis owns short-lived rate-limit counters.

## Authentication flow

```text
FortiClient
  -> FortiGate remote-access IPsec VPN (target: IKEv2)
  -> FreeRADIUS terminates EAP-TTLS/PAP
  -> FortiMFA primary-password,TOTP verification
  -> source-IP allowlist + RADIUS shared-secret validation
  -> local Argon2id or LDAP/AD primary authentication
  -> encrypted TOTP secret verification
  -> atomic replay-counter update
  -> Access-Accept or Access-Reject + durable auth event
```

The Go transport handles classic RADIUS PAP. FreeRADIUS handles EAP state, fragmentation and TLS for IKEv2. The inner PAP method gives the application the original primary password for LDAP verification. EAP-MSCHAPv2 is outside this design.

The proxy hop stays on a private Docker bridge and requires `Message-Authenticator`. The TLS server certificate belongs to FreeRADIUS. FortiClient and FortiGate versions must pass the live pilot before production rollout.

## Components

- `cmd/fortimfa`: production entry point, migration command, and safe admin bootstrap command.
- `internal/app`: dependency composition and coordinated HTTP/RADIUS lifecycle.
- `internal/auth`: primary-factor and TOTP/recovery orchestration, rate limiting, lockout, and LDAP.
- `internal/security`: Argon2id, AES-256-GCM, RFC 6238 TOTP, QR generation, session/CSRF tokens, and recovery-code primitives.
- `internal/store`: parameterized PostgreSQL persistence and atomic MFA operations.
- `internal/radius`: exact client IP allowlisting, encrypted shared-secret lookup, PAP and RADIUS request/response authentication.
- `deploy/freeradius`: EAP-TTLS listener and inner PAP proxy.
- `internal/transport/http`: server-rendered admin/self-service UI, sessions, CSRF, headers, health/readiness, and metrics.
- `migrations`: forward migrations embedded into the binary and serialized with a PostgreSQL advisory lock.

## Data and secret boundaries

TOTP, RADIUS, and LDAP bind secrets are encrypted with a version-independent AES-256-GCM envelope supplied by `ENCRYPTION_KEY`. Passwords use Argon2id. Recovery codes and opaque web-session tokens are stored only as SHA-256 hashes; both inputs have at least 80 bits of random entropy. OTP values, primary passwords, recovery plaintext, shared secrets, and encryption keys never enter logs or audit details.

HTTP audit records use the connection IP by default. A single IP in `X-Forwarded-For` is accepted only from a peer configured in `HTTP_TRUSTED_PROXIES`. RADIUS events store the peer IP separately from the reported user IP.

## Enrollment state

A pending encrypted TOTP secret is separate from the active encrypted secret. Starting re-enrollment therefore does not break the existing VPN factor. Confirmation validates a current code, atomically promotes the pending secret, resets replay state, invalidates old recovery codes, and inserts ten new recovery hashes. Recovery plaintext is rendered only in that confirmation response.

## Deliberate MVP limits

Local users are managed from the admin UI. LDAP authentication supports already-associated directory users. This milestone leaves directory management/sync, live IPsec interoperability, REST management, MS-CHAPv2, Kubernetes packaging and advanced RBAC open.
