# Security policy

## Support status

FortiMFA does not have a production-supported release yet. The web, TOTP, recovery, storage, LDAP verification core, and classic RADIUS PAP path are development-MVP components. FortiClient IKEv2/EAP interoperability is a documented P0 gap.

Do not deploy the current build as the authentication service for a production IPsec VPN user group.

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
