# FortiGate / FortiClient IPsec integration

## Product direction

FortiMFA targets FortiGate remote-access IPsec VPN, with FortiClient IKEv2 as the preferred modern client path. It does not target SSL VPN tunnel mode. Fortinet removed SSL VPN tunnel mode in FortiOS 7.6.3 and directs deployments to migrate to standards-based IPsec VPN.

Vendor references:

- [SSL VPN tunnel mode replaced with IPsec VPN](https://docs.fortinet.com/document/fortigate/7.6.3/fortios-release-notes/173430/ssl-vpn-tunnel-mode-replaced-with-ipsec-vpn)
- [SSL VPN tunnel mode to IPsec VPN migration](https://docs.fortinet.com/document/fortigate/latest/administration-guide/155142/ssl-vpn-tunnel-mode-to-ipsec-vpn-migration)
- [EAP user authentication](https://docs.fortinet.com/document/fortigate/latest/administration-guide/913974/eap-user-authentication)

## Current compatibility status

The application currently implements classic RADIUS PAP over UDP 1812. That handler validates an exact FortiGate source IP and shared secret, splits a combined `primary-password,TOTP` value, verifies the local or LDAP primary factor, applies lockout/rate limiting, validates TOTP or a recovery code, prevents replay, and returns Access-Accept or Access-Reject.

This classic PAP path is covered by automated and protocol-level integration tests. It is **not** proof of FortiClient IKEv2 interoperability.

Modern IKEv2 performs user authentication with EAP. Fortinet documents that FortiClient initiates EAP-MSCHAPv2 or EAP-TTLS when an external RADIUS server is used, and that EAP-TTLS/PAP must be supported by the external RADIUS server. FortiMFA does not yet implement EAP packet handling or terminate EAP-TTLS. Consequently:

- live FortiClient IKEv2 authentication is not currently supported or verified;
- `diagnose test authserver radius ... pap` success validates only the classic PAP adapter;
- legacy IKEv1/XAuth PAP may align with the current adapter, but it is not the release target and is not claimed as supported;
- EAP-MSCHAPv2 cannot satisfy the current LDAP design because FortiMFA needs the original primary password.

## Target authentication flow

```text
FortiClient remote-access IPsec
  -> IKEv2 EAP-TTLS with inner PAP
  -> FortiGate forwards EAP through RADIUS
  -> FortiMFA terminates EAP-TTLS
  -> inner username + "primary-password,TOTP"
  -> local Argon2id or LDAP/AD primary verification
  -> TOTP/recovery verification and replay protection
  -> RADIUS Access-Accept or Access-Reject
  -> IKE_AUTH succeeds or fails
```

The final configured delimiter separates the factors, so a primary password may contain earlier delimiters. A one-time recovery code may replace the TOTP value.

## P0 work required before live IPsec use

1. Select the initial FortiOS and FortiClient versions to support.
2. Confirm EAP-TTLS/PAP selection and client configuration on that exact matrix.
3. Add TLS server certificate/key configuration dedicated to EAP-TTLS.
4. Implement RADIUS EAP `State` and `Message-Authenticator` validation.
5. Implement EAP-TTLS fragmentation, reassembly, retransmission, expiry, and strict size limits.
6. Extract inner PAP credentials without logging or persisting them.
7. Reuse the existing primary-factor, TOTP, recovery, lockout, replay, audit, and metrics services.
8. Add malformed-packet, replay, timeout, concurrency, and certificate tests.
9. Test directly against a real FortiGate and FortiClient before publishing a supported configuration.

## Classic PAP smoke test

The existing path can still be used to validate FortiGate-to-FortiMFA routing, source-IP allowlisting, shared-secret configuration, and the application authentication pipeline.

Before testing:

1. Give FortiMFA a stable private address reachable from the FortiGate source interface.
2. Allow UDP 1812 only from that source IP.
3. Add the exact source IP and a random shared secret of at least 16 characters under **RADIUS / FortiGate**.
4. Synchronize FortiGate, FortiMFA, and authenticator clocks with reliable NTP.
5. Enroll a dedicated test user through `/portal/`.

Configure the RADIUS object for the classic PAP smoke test. Names and addresses are placeholders, and exact CLI options must be checked on the target FortiOS release:

```fortios
config user radius
    edit "FortiMFA-PAP-Smoke"
        set server "192.0.2.20"
        set secret <enter-interactively>
        set auth-type pap
        set radius-port 1812
        set timeout 10
        set source-ip "192.0.2.10"
    next
end
```

Test the adapter directly:

```fortios
diagnose test authserver radius FortiMFA-PAP-Smoke pap <username> '<primary-password>,<current-TOTP>'
```

The Fortinet CLI warns that this command contains the password in clear text. Do not capture it in terminal logging, tickets, screenshots, or shell history.

Expected adapter results:

- correct primary password plus a fresh TOTP: Access-Accept;
- wrong, expired, or replayed TOTP: Access-Reject;
- wrong primary password, disabled/locked user, or unenrolled user: Access-Reject;
- unknown FortiGate source IP or wrong shared secret: discard/timeout.

## Live IKEv2 acceptance gate

FortiMFA may claim support for a version pair only after all of these pass on real systems:

- successful IKEv2 connection with a fresh TOTP;
- rejection of incorrect primary password and incorrect TOTP;
- rejection of a replayed TOTP;
- disabled, locked, and unenrolled-user rejection;
- one-time recovery-code acceptance and reuse rejection;
- reconnect and rekey behavior;
- UDP/500 and UDP/4500 operation;
- IPsec-over-TCP testing only when explicitly supported by the selected versions;
- FortiGate HA/failover behavior if HA is in scope;
- durable audit events without passwords, OTPs, EAP plaintext, or shared secrets;
- authentication after FortiMFA restart;
- timeout and retransmission behavior under packet loss.

Until this gate passes, do not attach FortiMFA to a production IPsec user group.

## Troubleshooting boundaries

- No RADIUS event: verify source IP, routing/firewall, UDP 1812, and the shared secret.
- PAP smoke test rejects: verify delimiter, enrollment/account state, current TOTP, primary credentials, and NTP.
- PAP smoke test succeeds but IKEv2 fails: this is expected with the current build because EAP-TTLS is not implemented.
- EAP-MSCHAPv2 is selected: the current primary-factor design cannot recover the original password for LDAP verification.
- Repeated OTP rejection: verify NTP and wait for a fresh 30-second code; replay protection intentionally rejects a previously accepted step.

FortiOS syntax and FortiClient EAP capabilities vary by release. Record the appliance model, FortiOS build, FortiClient version/platform, EAP method, transport, and exact test result for every supported matrix entry.
