# Security policy

## Support status

The public beta covers FortiGate captive portal authentication with signed RADIUS PAP. Evaluate it on an isolated pilot policy with a dedicated test group. FortiClient IPsec compatibility is limited to the evidence listed in the [compatibility matrix](docs/fortigate-integration.md#compatibility). Production-supported releases require live appliance acceptance and an operator-verified restore.

## Reporting a vulnerability

Report vulnerabilities privately through this repository's GitHub Security Advisory interface. Do not open a public issue containing exploit details, credentials, logs, database contents, packet captures with authentication material, TOTP enrollment data, or configuration secrets.

Include only the minimum information needed to reproduce the issue:

- affected commit or release;
- affected component and configuration;
- reproduction steps using synthetic credentials;
- security impact;
- suggested mitigation, if known.

Never submit real passwords, OTP values, recovery codes, TOTP URIs, session cookies, LDAP bind credentials, RADIUS shared secrets, encryption keys, private certificates, internal IP inventories, or personal data.

## Coordinated disclosure

Please allow maintainers reasonable time to reproduce, remediate, test, and publish a fix before public disclosure. Acknowledgement and release timing depend on severity, reproducibility, and deployment impact.
