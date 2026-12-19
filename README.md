# FortiMFA

FortiMFA is a self-hosted MFA service for FortiGate. The public beta focuses on captive portal authentication with RADIUS PAP, local or LDAP/Active Directory accounts, and RFC 6238 TOTP. Users enroll their own authenticator through a web portal.

FortiClient IPsec is a pilot. See the [version and authentication matrix](docs/fortigate-integration.md#compatibility) for the observed Windows and macOS results and the remaining IKEv2 tests.

## Architecture

One Go binary serves:

- a server-rendered administrator panel;
- a user self-service enrollment portal;
- health, readiness, and Prometheus metrics endpoints;
- a UDP RADIUS authentication listener.

PostgreSQL stores users, Argon2id administrator/local-user password hashes, AES-256-GCM encrypted MFA/integration secrets, recovery-code hashes, sessions, and audit/authentication events. Redis provides rate limiting. See [architecture](docs/architecture.md) and the [pre-change audit](docs/current-state.md).

## Features

- RFC 6238 TOTP: implemented (SHA-1, six digits, 30 seconds, default ±1 window).
- QR enrollment with confirmation-before-activation: implemented.
- Recovery codes: ten high-entropy, hash-only, single-use codes; implemented.
- OTP replay prevention, rate limiting, lockout, encrypted secrets: implemented.
- Local primary users: implemented and managed in the admin panel.
- LDAP/AD with a secondary controller, connection testing, bulk user registration, and AD security group mappings to FortiGate groups.
- Signed RADIUS PAP with separate password and OTP prompts on clients that handle Access-Challenge. One-field PAP remains available for explicitly configured profiles.
- Role-based administration, audit logs with a configurable IANA time zone, and client IP attribution through a trusted proxy or a signed RADIUS attribute.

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
docker compose up -d --build --wait
curl -fsS http://localhost:8080/readyz
printf 'Initial admin password (at least 12 characters): '
IFS= read -r -s fortimfa_admin_password
printf '\n'
printf '%s\n' "$fortimfa_admin_password" | \
  docker compose exec -T app fortimfa admin create --username admin --password-stdin
unset fortimfa_admin_password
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
6. For the EAP gateway, add the gateway's internal IP and upstream shared secret under **RADIUS / FortiGate** or use the deployment command below.

If an authenticator is lost, an administrator must reset the user's MFA before the user can enroll again. Regenerating recovery codes requires a fresh code from the active authenticator.

## FortiGate captive portal

Follow the [captive portal pilot](docs/fortigate-integration.md#captive-portal-pilot). Register the actual FortiGate source IP and a dedicated shared secret under **RADIUS / FortiGate**. In the RADIUS policy choose **Password, then OTP** for a compatible captive portal, then verify both prompts with a dedicated AD user.

## Configuration reference

| Variable | Purpose | Default |
|---|---|---|
| `APP_ENV` | `development`, `test`, `staging`, `production` | `development` |
| `PUBLIC_URL` | External application URL | `http://localhost:8080` |
| `HTTP_HOST`, `HTTP_PORT` | Web listener | `0.0.0.0`, `8080` |
| `HTTP_BIND_IP` | Docker host address for the web port | `127.0.0.1` |
| `HTTP_TRUSTED_PROXIES` | Exact proxy IPs permitted to forward the client IP | none |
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
| `RADIUS_REQUIRE_MESSAGE_AUTHENTICATOR` | Require a valid Message-Authenticator on incoming RADIUS packets | `true` |
| `RADIUS_CHALLENGE` | Password followed by a separate RADIUS OTP challenge for a compatible captive portal | `false` |
| `RADIUS_REQUIRE_DIRECTORY` | Restrict RADIUS primary authentication to LDAP/AD-backed accounts | `false` |
| `LOG_LEVEL` | JSON log threshold | `info` |

Never change `ENCRYPTION_KEY` after enrollment without a supported re-encryption procedure.

## Security and operations

Read the [security model](docs/security.md), [deployment guide](docs/deployment.md), and [troubleshooting guide](docs/troubleshooting.md). In production, terminate HTTPS, enable secure cookies, isolate UDP 1812, use PostgreSQL TLS/backups, preserve the encryption key, and network-restrict health/metrics.

## Development

Use Go 1.26.12 or newer. The Docker and CI builds use the version pinned in this repository.

```bash
make check
```

This runs formatting, vet, race-enabled unit tests, and a build. CI also runs PostgreSQL/Redis integration tests, `govulncheck`, a container build, and the isolated `./scripts/test-eap.sh` integration test.

## Donate

Support FortiMFA with Bitcoin (BTC) on the Bitcoin mainnet.

`bc1qtx7e0nkcx9y0m4a07u90n06m3fguasaxmmu5kl`

<img src="internal/transport/http/static/donate-btc.png" width="180" height="180" alt="QR code for the FortiMFA Bitcoin donation address">

## License

FortiMFA is available under the [Apache License 2.0](LICENSE).

## Roadmap

See the [roadmap](docs/roadmap.md) for IKEv2 acceptance and production hardening.

## Vendor references

- [FortiOS 7.6.3: SSL VPN tunnel mode replaced with IPsec VPN](https://docs.fortinet.com/document/fortigate/7.6.3/fortios-release-notes/173430/ssl-vpn-tunnel-mode-replaced-with-ipsec-vpn)
- [FortiOS EAP user authentication](https://docs.fortinet.com/document/fortigate/latest/administration-guide/913974/eap-user-authentication)
- [FortiOS remote-access guidance](https://docs.fortinet.com/document/fortigate/latest/best-practices/307697/remote-access)
