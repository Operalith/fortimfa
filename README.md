# FortiMFA

FortiMFA is an on-premise TOTP MFA and RADIUS authentication service for FortiGate remote-access IPsec VPNs. The primary product target is FortiClient with standards-based IKEv2, while the application provides administrator and self-service web portals, local or LDAP/Active Directory primary authentication, and RFC 6238 TOTP.

Fortinet removed SSL VPN tunnel mode in FortiOS 7.6.3 and directs customers to IPsec VPN. FortiMFA therefore does not target SSL VPN. Google Authenticator/TOTP is the primary second factor; SMS/Telegram delivery is deliberately postponed.

> [!IMPORTANT]
> The current code implements and protocol-tests classic RADIUS PAP with a combined `primary-password,TOTP` value. Modern FortiClient IKEv2 normally uses EAP, and an external RADIUS server must support the selected end-to-end EAP method. EAP-TTLS/PAP support and live FortiOS/FortiClient interoperability are not implemented or verified yet. Treat this repository as a security-focused development MVP, not as production-ready IPsec authentication.

## Architecture

One Go binary serves:

- a server-rendered administrator panel;
- a user self-service enrollment portal;
- health, readiness, and Prometheus metrics endpoints;
- a UDP RADIUS authentication listener.

PostgreSQL stores users, Argon2id administrator/local-user password hashes, AES-256-GCM encrypted MFA/integration secrets, recovery-code hashes, sessions, and audit/authentication events. Redis provides rate limiting. See [architecture](docs/architecture.md) and the [pre-change audit](docs/current-state.md).

## Supported and MVP status

- RFC 6238 TOTP: implemented (SHA-1, six digits, 30 seconds, default ±1 window).
- QR enrollment with confirmation-before-activation: implemented.
- Recovery codes: ten high-entropy, hash-only, single-use codes; implemented.
- OTP replay prevention, rate limiting, lockout, encrypted secrets: implemented.
- Local primary users: implemented and managed in the admin panel.
- LDAP/AD primary verification: implemented for associated users; web configuration/synchronization is a next milestone.
- Classic RADIUS PAP with `password,TOTP`: implemented and protocol-tested.
- FortiClient IPsec IKEv2/EAP interoperability: not implemented or verified yet.
- SMS/Telegram and MS-CHAPv2: not supported in this MVP.

## Quick start with Docker Compose

```bash
cp .env.example .env
```

Generate two independent base64 keys and two service passwords:

```bash
openssl rand -base64 32
openssl rand -base64 32
openssl rand -base64 24
openssl rand -base64 24
```

Set `ENCRYPTION_KEY`, `SESSION_HMAC_KEY`, `POSTGRES_PASSWORD`, and `REDIS_PASSWORD` in `.env`, then:

```bash
docker compose up -d --build
curl -fsS http://localhost:8080/readyz
printf '%s\n' 'choose-a-long-unique-password' | \
  docker compose run --rm -T app admin create --username admin --password-stdin
```

Open `http://localhost:8080/admin/login`.

Detailed native/production setup is in [deployment](docs/deployment.md).

## Bootstrap, user creation, and enrollment

There is no default password. The bootstrap CLI reads the first admin password from standard input so it does not need to appear in a process argument.

1. Sign in to `/admin/login`.
2. Open **Users** and create a local user with a primary password of at least 12 characters.
3. The user opens `/portal/login` and signs in with that primary credential.
4. Click **Enable MFA**, scan the QR code, and enter the current six-digit OTP.
5. Store the ten recovery codes. They are shown only once.
6. Add the FortiGate source IP and shared secret under **RADIUS / FortiGate**.

An enrollment started for an already-active user does not replace the active secret until a valid code confirms the new one.

## IPsec target and current RADIUS flow

FortiClient users enter:

```text
primary-password,123456
```

In the currently implemented classic PAP flow, FortiGate sends that value to FortiMFA. FortiMFA verifies the exact client source IP/shared secret, primary password, account state, rate limit, TOTP/recovery code, and replay counter before returning Access-Accept.

This proves the application-level RADIUS and MFA behavior, but it does not prove compatibility with a modern IKEv2 tunnel. The production target is IKEv2 with a compatible EAP method, expected to be EAP-TTLS with PAP as the inner method after the exact FortiOS/FortiClient support matrix is selected. See the [FortiGate IPsec integration status and test plan](docs/fortigate-integration.md).

## Configuration reference

| Variable | Purpose | Default |
|---|---|---|
| `APP_ENV` | `development`, `test`, `staging`, `production` | `development` |
| `PUBLIC_URL` | External application URL | `http://localhost:8080` |
| `HTTP_HOST`, `HTTP_PORT` | Web listener | `0.0.0.0`, `8080` |
| `POSTGRES_*` | PostgreSQL host, port, credentials, DB, TLS/pool | local defaults |
| `REDIS_*` | Redis host, port, password, DB/timeouts | local defaults |
| `ENCRYPTION_KEY` | Required base64 32-byte AES key | none |
| `SESSION_HMAC_KEY` | Required independent base64 key, ≥32 bytes | none |
| `COOKIE_SECURE` | Send sessions only over HTTPS | `false` |
| `SESSION_TTL` | Web session lifetime | `8h` |
| `TOTP_ISSUER` | Authenticator label | `FortiMFA` |
| `TOTP_SKEW` | Adjacent accepted 30-second windows, max 2 | `1` |
| `MAX_FAILED_ATTEMPTS` | Durable account lock threshold | `5` |
| `LOCKOUT_DURATION` | Temporary lock duration | `5m` |
| `RATE_LIMIT_PER_MINUTE` | Per user/IP/source limit | `20` |
| `RADIUS_ENABLED`, `RADIUS_ADDR` | UDP listener | `true`, `:1812` |
| `RADIUS_PASSWORD_DELIMITER` | Primary/TOTP separator | `,` |
| `LOG_LEVEL` | JSON log threshold | `info` |

Never change `ENCRYPTION_KEY` after enrollment without a supported re-encryption procedure.

## Security and operations

Read the [security model](docs/security.md), [deployment guide](docs/deployment.md), and [troubleshooting guide](docs/troubleshooting.md). In production, terminate HTTPS, enable secure cookies, isolate UDP 1812, use PostgreSQL TLS/backups, preserve the encryption key, and network-restrict health/metrics.

## Development

Go 1.25.13 or newer in the 1.25 release line is required; earlier 1.25 patch releases contain standard-library vulnerabilities that affect the HTTP/template/TLS paths used here.

```bash
make check
```

This runs formatting, vet, race-enabled unit tests, and a build. CI also runs PostgreSQL/Redis integration tests, `govulncheck`, and a container build. Critical security primitives have direct tests; clean-database and protocol smoke tests are documented and exercised during release verification.

## Roadmap

The next P0 work is the modern IPsec authentication path: select the FortiOS/FortiClient support matrix, implement EAP-TTLS/PAP in the RADIUS layer, and pass live IKEv2 interoperability tests. LDAP/AD management, richer RADIUS administration, enrollment invitations, operator authorization, retention/telemetry, and external security review follow. SMS remains secondary. See [roadmap](docs/roadmap.md).

## Vendor references

- [FortiOS 7.6.3: SSL VPN tunnel mode replaced with IPsec VPN](https://docs.fortinet.com/document/fortigate/7.6.3/fortios-release-notes/173430/ssl-vpn-tunnel-mode-replaced-with-ipsec-vpn)
- [FortiOS EAP user authentication](https://docs.fortinet.com/document/fortigate/latest/administration-guide/913974/eap-user-authentication)
- [FortiOS remote-access guidance](https://docs.fortinet.com/document/fortigate/latest/best-practices/307697/remote-access)
