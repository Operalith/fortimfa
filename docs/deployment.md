# Deployment

## Local Docker Compose

Requirements are Docker Engine/Colima/Docker Desktop with Compose v2, `openssl`, and available TCP 8080 plus UDP 18120. Compose publishes both ports on loopback by default for local setup.

```bash
cp .env.example .env
openssl rand -base64 32
openssl rand -base64 32
openssl rand -base64 24
openssl rand -base64 24
```

Put the first two outputs into `ENCRYPTION_KEY` and `SESSION_HMAC_KEY`; use the next two as the PostgreSQL and Redis passwords. Do not commit `.env`.

```bash
docker compose up -d --build --wait
docker compose ps
curl -fsS http://localhost:8080/readyz
```

Migrations run automatically and are serialized/recorded in `schema_migrations`.

Create the first administrator without placing the password in shell history:

```bash
printf 'Initial admin password (at least 12 characters): '
IFS= read -r -s fortimfa_admin_password
printf '\n'
printf '%s\n' "$fortimfa_admin_password" | \
  docker compose exec -T app fortimfa admin create --username admin --full-name "FortiMFA Administrator" --password-stdin
unset fortimfa_admin_password
```

Open `http://localhost:8080/admin/login`. Create a local test user, then ask that user to open `http://localhost:8080/portal/login`, authenticate with the local primary password, scan the QR code, confirm a current code, and save the recovery codes.

## Admin accounts and authentication policy

Use **My account** to change your admin password. A successful change revokes all sessions for that account. **Admin accounts** lets a super administrator create accounts with one of four roles.

| Role | Panel access |
| --- | --- |
| Super admin | All pages and administrative operations |
| Helpdesk | Dashboard, user list, account unlock and user MFA reset |
| Auditor | Dashboard and both audit log tables |
| Viewer | Dashboard and read-only user list |

All roles can change their own password. In **Authentication policy**, a super administrator can select **Edit policy** to set the authenticator label, accepted clock skew, lockout threshold and duration, and per-minute rate limit. Environment settings supply the defaults until a policy is saved. The saved policy applies to portal and RADIUS authentication immediately. The label is used for new enrollment, and clock skew applies when verifying codes.

In **RADIUS / FortiGate**, **Edit RADIUS policy** controls whether the listener accepts requests, the password and OTP flow, Message-Authenticator, directory-only authentication, and the optional pilot username. Saved changes apply to the next RADIUS request. Provision the UDP listener with `RADIUS_ENABLED=true` and publish its port in the deployment first. The client list and policy edits take effect without restarting the listener.

In **Audit logs**, a super administrator can set **Log time zone** to an IANA name such as `Asia/Tehran`. Audit logs and the portal's security events use the saved zone immediately, including historical timestamps. PostgreSQL retains absolute timestamps and TOTP continues to use the server clock.

To record browser IPs behind a reverse proxy, set `HTTP_TRUSTED_PROXIES` to the exact, reserved proxy IP addresses as seen by FortiMFA. Configure the proxy to overwrite `X-Forwarded-For` with its observed client IP, for example `proxy_set_header X-Forwarded-For $remote_addr;` in Nginx. RADIUS logs show the peer IP and, when FortiGate sends a signed IP-valued `Calling-Station-Id`, the reported user IP.

## Provision AD pilot users

1. Sign in as a super administrator and open **LDAP**. Select an existing source or add a new one. Use the server hostname from the TLS certificate, the AD search base, and a read-only service account. Choose **LDAP with StartTLS** (default TCP 389) or **LDAPS** (default TCP 636). Paste a verified CA certificate if the server is outside the system trust store.
2. Use **Test connection** to check a saved source. **Add AD source** and **Edit** open the directory settings in a dialog. Select **Verify connection and save** to apply edits. FortiMFA verifies the certificate, service bind and base DN before saving. To reuse a saved bind password, leave the field blank while keeping the endpoint, transport, bind account and CA the same.
3. In **Users → Browse AD users**, select a directory, search or browse its enabled accounts, and select the ones to register. Selections carry across pages and searches within that source. Review each result after clicking **Register selected users**. Use the displayed AD short username for login.
4. Ask each pilot user to sign in at `/portal/login` using that short username and their AD password, scan the QR code, confirm the authenticator code and securely store the recovery codes.
5. For an AD-only multi-user RADIUS pilot, set `RADIUS_REQUIRE_DIRECTORY=true` and leave `RADIUS_PILOT_USERNAME` empty. Keep the FortiGate policy limited to the pilot traffic. For a single-user pilot, set `RADIUS_PILOT_USERNAME` to the designated short username.

The CLI `fortimfa directory create` and `fortimfa directory add-user` commands are available for scripted provisioning.

Enter an optional **Secondary hostname** for another controller of the same domain. Both controllers use the source's port, transport, bind account, search base and trust bundle. **Test connection** verifies both controllers and compares their AD domain SIDs. FortiMFA retries through the secondary controller on a connection or service failure. A rejected user password ends that login attempt. The CLI accepts `--secondary-host` during source creation.

## EAP-TTLS pilot

1. Use a host with a stable private listener address reachable from the FortiGate. Restrict UDP 1812 at the host or upstream firewall to the FortiGate's exact source IP. Verify that the deployment preserves this IP through Docker's published UDP port.
2. Set `EAP_BIND_IP` to the listener address (`127.0.0.1` by default), `FORTIGATE_RADIUS_CLIENT_IP` to the verified firewall source address, and `RADIUS_REQUIRE_MESSAGE_AUTHENTICATOR=true` in `.env`. Check that `EAP_BACKEND_SUBNET` and its two configured addresses do not overlap an existing network.
3. Use your EAP server certificate and issuing CA or generate a dedicated pilot CA. The client must trust that CA and validate the EAP server identity. Keep the CA key offline and distribute only `ca.crt` to the pilot endpoints.

   ```sh
   EAP_SERVER_NAME=radius.example.test ./scripts/generate-eap-pki.sh
   ./scripts/generate-radius-secrets.sh
   ```

4. Start the optional gateway. The current FreeRADIUS image is Linux/amd64. An arm64 development host needs amd64 emulation.
   On Linux, set `EAP_RUN_AS` in `.env` to the numeric `UID:GID` of the owner of the mounted certificates and secrets. Keep the key and shared secrets readable only by that owner.

   ```sh
   docker compose --profile eap up -d --build --wait
   docker compose exec -T app fortimfa radius-client create \
     --name 'EAP gateway' --ip 172.30.254.3 --secret-stdin \
     < secrets/radius/fortimfa-upstream-shared-secret
   ```

5. Configure the FortiGate with the separate `fortigate-shared-secret` and the gateway's UDP port. Verify with a dedicated FortiClient profile. The [integration test](../scripts/test-eap.sh) uses disposable databases, a generated certificate and fixture credentials and does not publish network ports.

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

The public beta defaults to signed RADIUS requests and a loopback web bind for Compose. Preserve the intended `HTTP_BIND_IP` when upgrading an existing deployment. Check the effective RADIUS policy in the panel. Enable Message-Authenticator on the FortiGate and verify requests before upgrading a deployment that relied on unsigned PAP.

The original scaffold stored LDAP bind and RADIUS shared secrets in plaintext columns. The upgrade is intentionally non-destructive and leaves those dormant values in place while the new runtime ignores them. Re-enter/rotate each integration secret through the encrypted path, verify it, and only then blank the corresponding legacy column.

## Backup and restore

1. Make a PostgreSQL custom-format dump from the running deployment. For the default Compose database:

   ```sh
   (umask 077; docker compose exec -T postgres sh -c 'pg_dump -Fc -U "$POSTGRES_USER" "$POSTGRES_DB"' > fortimfa.dump)
   ```

2. Keep the dump under encrypted backup storage and preserve the original `ENCRYPTION_KEY` in your secret manager. Retain the matching app image/version and deployment configuration, including the proxy, RADIUS settings, and directory CA material. Store credentials separately from the dump.
3. Rehearse in an isolated Compose project. Configure the matching application version and original encryption key, fresh PostgreSQL and Redis credentials, and alternate web/RADIUS bind ports. Start PostgreSQL and Redis first. Replace the empty target database contents before starting the application:

   ```sh
   docker compose up -d --wait postgres redis
   docker compose exec -T postgres sh -c 'pg_restore --exit-on-error --no-owner --no-acl -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < fortimfa.dump
   docker compose up -d --build --wait
   ```

4. Check `/readyz`, sign in as an administrator, and verify an enrolled test account can authenticate with its existing authenticator. Check that the restored LDAP source can bind, the RADIUS client can authenticate, and policy and audit records are present. Point the staging configuration at test systems or explicitly approved dependencies. Start Redis fresh to clear transient limits and outstanding RADIUS challenges. Rotate the session HMAC key if existing browser sessions should be invalidated.
