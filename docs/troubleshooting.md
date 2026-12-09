# Troubleshooting

## Application does not start

- `ENCRYPTION_KEY is required`: generate a base64 32-byte key with `openssl rand -base64 32`.
- `SESSION_HMAC_KEY is required`: generate a different base64 32-byte key.
- PostgreSQL/Redis ping failure: verify host, port, credentials, network, and Compose health with `docker compose ps` and `docker compose logs postgres redis`.
- Migration failure: read the first failing migration from application logs; do not manually insert its ledger row.

## Admin login

Create an administrator with the documented `--password-stdin` command. User accounts and administrator accounts are separate. Ten failed admin attempts per username/source IP in one minute are rate-limited.

## Enrollment

- QR does not load: the pending enrollment may have been reset, the session may have expired, or the encryption key may differ from the key used when enrollment started.
- Confirmation fails: enter a fresh six-digit code and verify phone/server NTP. TOTP activates only after successful confirmation.
- Existing MFA still works after starting re-enrollment: this is intentional; the active secret is retained until confirmation.
- Recovery codes are unavailable later: they are intentionally displayed once. Regenerate them with a fresh TOTP; regeneration invalidates every prior recovery code.

## Account locked

Five failures lock an account for five minutes by default. A successful login after expiry clears the lock. Administrators can use **Users → Unlock**. Do not repeatedly retry from FortiGate while investigating.

## RADIUS

See `docs/fortigate-integration.md`. For the implemented classic PAP smoke path, start with source IP, UDP firewall/routing, shared secret, delimiter, and current TOTP. A wrong shared secret or unknown source IP is discarded before an authentication event is created.

For FortiClient IKEv2, check that the EAP gateway is listening, the client selects EAP-TTLS/PAP and validates the server certificate, and the gateway and application each have the correct source IP and corresponding secret. `diagnose test authserver radius ... pap` exercises only classic PAP and is expected to fail on the EAP-only listener.

## Logs and diagnostics

```bash
docker compose logs --tail=200 app
curl -fsS http://localhost:8080/readyz
curl -fsS http://localhost:8080/metrics
```

Logs are JSON. Search `component=auth`/`component=radius`, result, reason, source IP, and request ID. Never paste `.env`, cookies, QR codes, TOTP URIs, or shared secrets into support tickets.
