# Deployment

## Local Docker Compose

Requirements are Docker Engine/Colima/Docker Desktop with Compose v2, `openssl`, and available TCP 8080 plus UDP 1812.

```bash
cp .env.example .env
openssl rand -base64 32
openssl rand -base64 32
openssl rand -base64 24
openssl rand -base64 24
```

Put the first two outputs into `ENCRYPTION_KEY` and `SESSION_HMAC_KEY`; use the next two as the PostgreSQL and Redis passwords. Do not commit `.env`.

```bash
docker compose up -d --build
docker compose ps
curl -fsS http://localhost:8080/readyz
```

Migrations run automatically and are serialized/recorded in `schema_migrations`.

Create the first administrator without placing the password in shell history:

```bash
printf '%s\n' 'choose-a-long-unique-password' | \
  docker compose run --rm -T app admin create --username admin --full-name "FortiMFA Administrator" --password-stdin
```

Open `http://localhost:8080/admin/login`. Create a local test user, then ask that user to open `http://localhost:8080/portal/login`, authenticate with the local primary password, scan the QR code, confirm a current code, and save the recovery codes.

## Native process

Provide PostgreSQL and Redis, export every required variable from `.env.example` (including `POSTGRES_HOST` and `REDIS_HOST`), then:

```bash
go run ./cmd/fortimfa migrate
printf '%s\n' 'choose-a-long-unique-password' | go run ./cmd/fortimfa admin create --username admin --password-stdin
go run ./cmd/fortimfa serve
```

## Production checklist

- Put the web service behind a TLS reverse proxy; set `APP_ENV=production`, `PUBLIC_URL`, and `COOKIE_SECURE=true`.
- Keep UDP 1812 directly reachable only from allowlisted FortiGate source addresses. Do not expose it to the internet.
- Use external PostgreSQL with `POSTGRES_SSLMODE=verify-full`, tested backups, and a restore runbook.
- Run Redis on a private network with authentication and persistence appropriate to the environment.
- Store encryption, session, database, Redis, LDAP, and RADIUS secrets outside the image. Mount or inject them through the deployment secret facility.
- Preserve `ENCRYPTION_KEY` across restarts and disaster recovery.
- Run the container read-only, non-root, without Linux capabilities (the Compose file already does).
- Network-restrict `/metrics`, `/healthz`, and `/readyz`.
- Alert on process/readiness failure, authentication failure spikes, account locks, LDAP failure increases, storage capacity, and PostgreSQL backup age.
- Export/retain audit data under the organization's security policy.

## Upgrade and rollback

Back up PostgreSQL and the encryption key first. Build the new image, run it against a staging copy, and verify migrations and authentication. Migrations are forward-only in the binary. The `.down.sql` files are operator references, not automatically executed. A binary rollback after a schema-additive migration is normally safe, but database rollback must be deliberate and tested.

The original scaffold stored LDAP bind and RADIUS shared secrets in plaintext columns. The upgrade is intentionally non-destructive and leaves those dormant values in place while the new runtime ignores them. Re-enter/rotate each integration secret through the encrypted path, verify it, and only then blank the corresponding legacy column.
