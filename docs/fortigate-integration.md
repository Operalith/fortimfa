# FortiGate RADIUS integration

## Compatibility

| Integration | Evidence and release scope |
| --- | --- |
| FortiGate captive portal, signed RADIUS PAP | Public beta target. Validate the password and OTP screens and group enforcement on the target FortiOS build. |
| IPsec IKEv1/XAuth, FortiOS 7.2.14, Windows FortiClient VPN-only 7.4.3 | Operator-confirmed pilot login with a separate OTP prompt. |
| IPsec IKEv1/XAuth, FortiOS 7.2.14, macOS FortiClient | Operator-confirmed separate OTP prompt on the pilot. |
| IPsec IKEv1/XAuth, Windows FortiClient VPN 7.4.2.1737 | The password field cleared at the MFA step and blocked submission on the tested client. |
| IPsec IKEv2, EAP-TTLS/PAP | Protocol integration tests pass. Live FortiGate and FortiClient acceptance is pending. |

Fortinet documents an IPsec/RADIUS MFA password-field fix in Windows 7.4.3 (bug 1099714). The full Windows 7.4.4 client removed IKEv1. Treat IKEv1 results as pilot compatibility for existing deployments. For new remote-access deployments, use the [IKEv2 acceptance gate](#live-ikev2-acceptance-gate). [7.4.3 resolved issues](https://docs.fortinet.com/document/forticlient/7.4.3/windows-release-notes/022791/resolved-issues) · [7.4.4 special notices](https://docs.fortinet.com/document/forticlient/7.4.4/windows-release-notes/683433/special-notices)

Vendor references:

- [SSL VPN tunnel mode replaced with IPsec VPN](https://docs.fortinet.com/document/fortigate/7.6.3/fortios-release-notes/173430/ssl-vpn-tunnel-mode-replaced-with-ipsec-vpn)
- [SSL VPN tunnel mode to IPsec VPN migration](https://docs.fortinet.com/document/fortigate/latest/administration-guide/155142/ssl-vpn-tunnel-mode-to-ipsec-vpn-migration)
- [EAP user authentication](https://docs.fortinet.com/document/fortigate/latest/administration-guide/913974/eap-user-authentication)

## Captive portal pilot

1. Use a protected, stable FortiMFA endpoint. Set `RADIUS_CLASSIC_BIND_IP` to its private address, `RADIUS_CLASSIC_PORT` to the chosen UDP port (default `18120`), `RADIUS_REQUIRE_MESSAGE_AUTHENTICATOR=true`, and `RADIUS_REQUIRE_DIRECTORY=true` for an AD-only pilot. Leave `RADIUS_PILOT_USERNAME` empty to test multiple registered AD users, or set it to one designated short username. Allow that UDP port only from the actual FortiGate source address. Confirm the deployment preserves that address through the container port mapping.
2. Register that exact source IP as a RADIUS client in FortiMFA with a dedicated random shared secret. Create a dedicated RADIUS server in the target FortiGate VDOM with the address, port and shared secret. Set **Authentication Method** to **PAP**. On the firewall, use `source-ip` to pin the outbound address when needed. If the device exposes `require-message-authenticator`, leave it enabled. Verify the FortiGate sends signed requests before using the endpoint for the pilot.
3. Create a pilot FortiGate user group with only the new RADIUS server. Leave **Include in every user group** off. Scope the test to a dedicated client/source and a limited destination. Keep the existing captive portal and user groups in place. If the captive portal is configured on the interface itself, a separate test interface or VLAN may be needed because its authentication settings apply to the interface.
4. Register the designated users in **Users** and have each activate MFA in the self-service portal. In **RADIUS / FortiGate → Edit RADIUS policy**, choose **Password, then OTP** on the dedicated, signed-PAP listener. Open the **HTTPS** captive portal from the test client and enter the username and primary password. FortiMFA sends an Access-Challenge after successful primary authentication. A compatible portal asks for the OTP and returns the original RADIUS `State`. The user enters only the OTP on that screen. Verify this rendering on the target FortiOS build. Test valid OTP, invalid OTP, and replay in separate sessions, and verify access to only the test destination.
5. Remove the pilot's policy or test interface attachment before removing the pilot group/server. Avoid changing the appliance-wide portal certificate, authentication settings, the existing production policy order or the existing LDAP profile during the pilot.

Challenge state expires after two minutes and is consumed on the first attempt. Restart login after entering an incorrect code. The FortiGate **Test User Credentials** dialog is a connectivity and credential tool, separate from the captive portal UI. Leave `RADIUS_CHALLENGE=false` for combined `primary-password,TOTP` or the current IKEv2/EAP gateway.

## Separate captive portal policies by AD group

1. Put the pilot users into the appropriate **Security** groups in AD. In FortiMFA, open **LDAP** and select **Group mappings** next to the source. Select a group from the searchable AD security group list and enter the RADIUS group name FortiGate should receive, such as `Forti-IT` or `Forti-Staff`.
2. On FortiGate, create a **User Group** for each access level. In **Remote Groups**, select the existing FortiMFA RADIUS server and match the exact mapped RADIUS group name. Use each FortiGate group in the captive portal policy for its permitted destinations and services. Use explicit group matches on protected policies and keep any catch-all test policy outside those paths.
3. Test one member of each group against its allowed and denied destinations. For users with multiple mappings, FortiMFA sends each distinct name as a separate `Fortinet-Group-Name` attribute. Verify the expected matching and policy order on the target FortiOS build.

Saving a new mapping registers its enabled AD members within the source's user search base, including nested and primary group members. Users activate their own MFA. **Users** shows the mapped groups, and **Register members** on an existing mapping registers later additions. Existing local or directory accounts are preserved. Username conflicts appear in the registration result.

FortiMFA looks up current effective AD security group membership after MFA, including nested groups, and sends the attributes in `Access-Accept`. Mappings use the AD group SID, so a group rename within the domain retains the association. An unassigned user can still authenticate without a group attribute. A mapped source requires a successful AD group membership lookup. Its bind account must be able to read `tokenGroups`, and AD must be able to resolve effective security memberships.

For troubleshooting, check the FortiGate authentication event for `user`, `group`, `srcip`, `status` and `reason`. In Forward Traffic, enable policy traffic logging for the relevant test policy and use `policyid` or `policyname` with the destination and action to verify which rule handled the session. User and group fields depend on the session's authentication context. Correlate with the FortiMFA authentication event using the username and timestamp. [FortiOS authentication success fields](https://docs.fortinet.com/document/fortigate/7.6.4/fortios-log-message-reference/43008/43008-log-id-event-auth-success) · [FortiOS Forward Traffic fields](https://docs.fortinet.com/document/fortigate/7.6.4/fortios-log-message-reference/13/13-log-id-traffic-end-forward)

## Current compatibility status

The Go application accepts RADIUS PAP. Its optional FreeRADIUS gateway accepts EAP-TTLS/PAP and proxies only the inner username and combined `primary-password,TOTP` authentication to the application. The two RADIUS hops use independent shared secrets and require `Message-Authenticator` in the EAP deployment.

The classic PAP and EAP-TTLS/PAP paths have protocol-level integration tests. The EAP test verifies successful login, invalid TOTP, replay rejection, and rejection when the server certificate identity is wrong. FortiGate and FortiClient remain part of the live acceptance gate.

Modern IKEv2 performs user authentication with EAP. FortiClient 7.4.3 introduced the documented managed EAP-TTLS/PAP setting (`eap_method=2`). Confirm that the actual client profile can select it and validate the FreeRADIUS certificate. Use a dedicated test identity and have the pilot profile prompt for `primary-password,TOTP` on connection. [Fortinet client support](https://docs.fortinet.com/document/forticlient/7.4.0/new-features/907253/eap-ttls-support-for-ipsec-vpn-7-4-3)

The FortiGate PAP credential test exercises a different path from EAP and is expected to fail on the EAP-only listener. EAP-MSCHAPv2 cannot provide the cleartext password to the LDAPS bind used by FortiMFA.

## Target authentication flow

```text
FortiClient remote-access IPsec
  -> IKEv2 EAP-TTLS with inner PAP
  -> FortiGate forwards EAP through RADIUS
  -> FreeRADIUS terminates EAP-TTLS
  -> inner username + "primary-password,TOTP"
  -> local Argon2id or LDAP/AD primary verification
  -> TOTP/recovery verification and replay protection
  -> RADIUS Access-Accept or Access-Reject
  -> IKE_AUTH succeeds or fails
```

The final configured delimiter separates the factors, so a primary password may contain earlier delimiters. A one-time recovery code may replace the TOTP value.

## Prepare a parallel IKEv2 pilot

1. Deploy the [EAP gateway](deployment.md#eap-ttls-pilot). Verify the FortiGate's exact source IP and the route in both directions. Use a stable pilot listener before binding the firewall object to it.
2. Verify a non-overlapping client pool, a test ingress interface and local gateway, and one permitted destination and service. Check existing dial-up tunnels sharing the interface/address. FortiGate Network ID requires a matching, supported client configuration.
3. Add dedicated RADIUS, user-group, IKEv2 phase-1, and phase-2 objects in the selected VDOM. Use `eap enable` and `eap-identity send-request` on the new tunnel. Limit the server object to its pilot group and restrict FortiMFA to explicitly provisioned users.
4. Apply a policy only for the test destination and service after the tunnel authentication has passed. Record the new objects and remove them in dependency order after testing if the pilot is temporary.

## Classic PAP smoke test

Use the classic handler in an isolated test network to validate the application authentication pipeline. The default Compose host mapping is loopback-only on UDP 18120. The example below assumes a separately reachable, protected classic PAP test endpoint on UDP 1812.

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
- PAP succeeds but IKEv2 fails: inspect the selected client EAP method, certificate trust/name validation, NAS source IP, and UDP routing. A PAP test cannot validate these IKEv2 requirements.
- EAP-MSCHAPv2 is selected: the current primary-factor design cannot recover the original password for LDAP verification.
- Repeated OTP rejection: verify NTP and wait for a fresh 30-second code; replay protection intentionally rejects a previously accepted step.

FortiOS syntax and FortiClient EAP capabilities vary by release. Record the appliance model, FortiOS build, FortiClient version/platform, EAP method, transport, and exact test result for every supported matrix entry.
