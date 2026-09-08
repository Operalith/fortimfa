# Architecture

FortiMFA is a deliberately small Go monolith. One binary serves the HTTPS-facing admin and self-service web application and the UDP RADIUS authentication endpoint. PostgreSQL owns durable identity, encrypted MFA credentials, recovery hashes, sessions, policy state, and audit data. Redis owns short-lived rate-limit counters.

## Authentication flow

```text
FortiClient
  -> FortiGate remote-access IPsec VPN (target: IKEv2)
  -> RADIUS EAP-TTLS/PAP (target; not implemented yet)
  -> FortiMFA primary-password,TOTP verification
  -> source-IP allowlist + RADIUS shared-secret validation
  -> local Argon2id or LDAP/AD primary authentication
  -> encrypted TOTP secret verification
  -> atomic replay-counter update
  -> Access-Accept or Access-Reject + durable auth event
```

The implemented transport currently handles classic RADIUS PAP only. That path is useful for protocol smoke tests and may work with legacy IKEv1/XAuth PAP, but it is not the modern release target. FortiClient IKEv2 uses EAP; FortiMFA must add and verify EAP-TTLS with PAP as the inner method so that LDAP verification receives the original primary password. EAP-MSCHAPv2 is not interchangeable with this design.

The target architecture keeps the existing authentication service, TOTP/recovery logic, encrypted storage, and RADIUS client allowlist. The RADIUS transport will gain a stateful EAP-TTLS layer with server certificates, EAP fragmentation/reassembly, `State` and `Message-Authenticator` handling, retransmission safety, and bounded session lifetime. No production IPsec compatibility claim is valid until it passes a real FortiGate/FortiClient matrix.

## Components

- `cmd/fortimfa`: production entry point, migration command, and safe admin bootstrap command.
- `internal/app`: dependency composition and coordinated HTTP/RADIUS lifecycle.
- `internal/auth`: primary-factor and TOTP/recovery orchestration, rate limiting, lockout, and LDAP.
- `internal/security`: Argon2id, AES-256-GCM, RFC 6238 TOTP, QR generation, session/CSRF tokens, and recovery-code primitives.
- `internal/store`: parameterized PostgreSQL persistence and atomic MFA operations.
- `internal/radius`: FortiGate client allowlisting, encrypted shared-secret lookup, classic PAP request parsing, and RADIUS responses; EAP-TTLS is the next P0 extension.
- `internal/transport/http`: server-rendered admin/self-service UI, sessions, CSRF, headers, health/readiness, and metrics.
- `migrations`: forward migrations embedded into the binary and serialized with a PostgreSQL advisory lock.

## Data and secret boundaries

TOTP, RADIUS, and LDAP bind secrets are encrypted with a version-independent AES-256-GCM envelope supplied by `ENCRYPTION_KEY`. Passwords use Argon2id. Recovery codes and opaque web-session tokens are stored only as SHA-256 hashes; both inputs have at least 80 bits of random entropy. OTP values, primary passwords, recovery plaintext, shared secrets, and encryption keys never enter logs or audit details.

The application trusts `RemoteAddr`, not `X-Forwarded-For`. If a reverse proxy is used, the audit IP is the proxy IP until an explicit trusted-proxy policy is added.

## Enrollment state

A pending encrypted TOTP secret is separate from the active encrypted secret. Starting re-enrollment therefore does not break the existing VPN factor. Confirmation validates a current code, atomically promotes the pending secret, resets replay state, invalidates old recovery codes, and inserts ten new recovery hashes. Recovery plaintext is rendered only in that confirmation response.

## Deliberate MVP limits

Local users are fully operable from the admin UI. LDAP authentication is implemented for already-associated directory users, but source configuration/synchronization is postponed. SMS/Telegram tables from the original schema remain dormant. There is no EAP-TTLS transport, live IPsec interoperability proof, REST management API, MS-CHAPv2, Kubernetes chart, or advanced RBAC in this milestone.
