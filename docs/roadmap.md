# Roadmap

## Completed security and application foundation

- TOTP-first enrollment, QR confirmation, encrypted durable credentials, replay prevention, recovery codes, lockout, rate limiting, local primary users, LDAP primary authentication core, admin sessions/UI, user self-service, audit/authentication logs, health/readiness/metrics, classic RADIUS PAP, Compose, CI, and operator documentation.

## P0: FortiGate remote-access IPsec compatibility

- Select and document the first supported FortiOS and FortiClient versions. The intended baseline is IKEv2, not SSL VPN or legacy IKEv1/XAuth.
- Implement an external RADIUS EAP method compatible with FortiClient IKEv2. The leading candidate is EAP-TTLS with PAP as the inner method because FortiMFA must receive the original password for local/LDAP verification.
- Implement EAP `State`, `Message-Authenticator`, fragmentation/reassembly, retransmission safety, TLS server certificate configuration, bounded session lifetime, and strict failure behavior.
- Add unit, malformed-packet, replay, timeout, and real RADIUS integration tests for the EAP state machine.
- Validate the exact `primary-password,TOTP` UX with real FortiClient and FortiGate appliances before declaring support.
- Test UDP/500 and UDP/4500 first; treat IPsec over TCP/443 as a separate version-gated interoperability target.
- Publish a tested FortiOS configuration only after the live matrix passes.

## Next production-hardening milestone

- LDAP/AD source configuration, connection test, group mapping, user synchronization, and a documented safe resync lifecycle.
- Admin detail page with per-user authentication history, recovery-code revoke separate from full MFA reset, pagination, and real read-only operator authorization.
- RADIUS client update/disable/secret rotation, accounting visibility, and expanded integration tests against the supported FortiOS releases.
- Enrollment invitation/token workflow so an organization can require helpdesk-issued, short-lived enrollment authorization.
- Database-backed policy configuration with encrypted secret updates, optimistic concurrency, and change audit.
- Session/audit retention jobs, OpenTelemetry traces, alert rules, and dashboards.
- Trusted-proxy configuration with explicit CIDRs.
- External penetration test, threat-model review, dependency scanning, SBOM/signing, and backup/restore exercise.

## SMS/provider milestone

SMS must not enter the TOTP path directly. Add an `SMSProvider` interface with `SendOTP`, `TestConnection`, and `ValidateConfiguration`; encrypted provider configuration; bounded HTTP clients; hostname/IP allowlists to reduce SSRF risk; message templates; delivery audit; provider health; and an admin test workflow. Preserve TOTP as the default. Do not store plaintext OTPs; use keyed hashes and strict TTL/attempt limits.

## Later options

- Vault Transit/HSM-backed encryption provider and online master-key rotation.
- Additional EAP methods or challenge/response only after FortiClient/FortiOS interoperability testing.
- Helm chart, HA deployment, distributed metrics/tracing, and optional PostgreSQL row-level security.
- WebAuthn/passkeys for administrator authentication.
