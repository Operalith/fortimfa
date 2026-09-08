# Security model

## Threat model

FortiMFA protects VPN authentication against stolen primary passwords by requiring a TOTP or one-time recovery code. It assumes the host, PostgreSQL, Redis, deployment secrets, FortiGate configuration, and management network are administered by trusted operators. It does not defend against a fully compromised application host, database plus encryption-key compromise, malicious endpoint software that steals both factors, or a compromised FortiGate.

Primary threats considered are credential brute force, OTP replay, enrollment hijack, database disclosure, RADIUS spoofing, LDAP injection, web session theft, CSRF, XSS, SQL injection, secret logging, and unsafe proxy headers.

## Controls

- Passwords: Argon2id (`m=64 MiB`, `t=3`, `p=2`) with independent random salts. A 12-character minimum applies to newly created accounts.
- TOTP: RFC 6238, SHA-1, six digits, 30-second period, configurable skew capped at ±2 windows. The default is ±1.
- Replay: the accepted TOTP counter advances through a conditional database update. The same or older counter cannot be consumed twice, including concurrent requests.
- Recovery: ten random 80-bit codes, SHA-256 hashes only, atomic single use, complete invalidation on regeneration, shown only once.
- Encryption: AES-256-GCM with a fresh random 96-bit nonce for TOTP, LDAP bind, and RADIUS shared secrets. The 32-byte master key is a required environment/deployment secret.
- Brute force: Redis per-username/source-IP/source counters and a durable account failure counter. The default is five failures followed by a five-minute lockout.
- RADIUS: packet validation uses the per-client shared secret selected by exact UDP source IP. Unknown or inactive client IPs are silently discarded. Secrets are never returned by the UI. The implemented classic PAP transport is not encrypted by the RADIUS shared secret; it must remain on a protected network and is not the intended modern IPsec endpoint.
- LDAP: username values pass through `ldap.EscapeFilter`; searches accept exactly one result; TLS certificate verification is enabled; custom CA roots are additive; deadlines are bounded. Plain LDAP is supported only for controlled migrations and is not recommended.
- Web: random 256-bit opaque sessions stored as hashes, `HttpOnly`, `SameSite=Strict`, production `Secure` cookies, per-session HMAC CSRF tokens, Origin checks, 1 MiB request limits, panic recovery, HSTS in production, CSP, frame denial, MIME sniffing prevention, and HTML auto-escaping.
- Database: all runtime values use parameterized pgx queries. UUID/internet-address casts happen only after binding.
- Logging: structured logs contain result metadata, username, source IP, source, method, and latency. Passwords, OTPs, TOTP URIs/secrets, recovery codes, RADIUS secrets, LDAP bind passwords, keys, cookies, and request bodies are excluded.
- Proxy headers: `X-Forwarded-For` and similar headers are ignored, preventing untrusted clients from forging audit IPs.

## Deployment assumptions

Terminate HTTPS at a reverse proxy, set `APP_ENV=production`, `PUBLIC_URL=https://...`, and `COOKIE_SECURE=true`. Restrict TCP 8080 to the proxy/management plane. Restrict UDP 1812 to FortiGate source addresses at both the host firewall and the in-application RADIUS allowlist. Keep classic PAP on a dedicated protected VLAN or an encrypted transport. The planned IKEv2 path must use a verified EAP method such as EAP-TTLS/PAP rather than assuming the classic PAP handler is compatible. Use PostgreSQL TLS for external databases, unique random service passwords, encrypted backups, and an external secret manager or Docker/Kubernetes secret mount.

Back up `ENCRYPTION_KEY` separately and securely. Losing it makes TOTP, LDAP bind, and RADIUS secrets unrecoverable. Rotating it requires a purpose-built decrypt/re-encrypt operation; simply replacing it causes authentication failure.

## Known residual risks

- The admin panel has one effective `super_admin` role in the MVP; existing role values are displayed but route-level read-only policy is not implemented.
- LDAP source creation and user synchronization are not exposed in the UI.
- Session revocation is database-backed but expired sessions are not yet cleaned by a scheduled job.
- Rate limiting depends on Redis and fails closed when Redis is unavailable.
- Audit and authentication tables need an operator-defined retention/export policy.
- Metrics and readiness endpoints are unauthenticated and should be network-restricted.
- The self-service portal uses the primary factor to reach enrollment. An organization requiring helpdesk-issued one-time enrollment links should add that control before exposing the portal broadly.
- No formal external penetration test or production FortiGate interoperability test has been performed in this local development environment.
- Modern FortiClient IKEv2/EAP is not supported by the current classic PAP-only RADIUS transport. This is a P0 compatibility gap, not a documentation-only limitation.
- A database upgraded from the original scaffold may retain dormant plaintext values in the legacy `radius_clients.shared_secret` or `directory_sources.bind_password` columns. The runtime ignores them. Rotate/re-enter those secrets into encrypted fields, verify authentication, and then blank the legacy values under a controlled change.
