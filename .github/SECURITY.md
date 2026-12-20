# Security Policy

## Supported Versions

Security fixes are provided for the latest `1.x` release line.

| Version | Supported |
| --- | --- |
| 1.x | Yes |

## Reporting a Vulnerability

Do not open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through GitHub Security Advisories for `SilexMC/MC-AuthKit`:

- Navigate to the repository **Security** tab and select **Report a vulnerability**.

Please include:

- A clear description of the vulnerability and its potential impact.
- Minimal reproduction steps or a failing test case.
- Affected crate version and enabled Cargo feature flags.

## Credential Hygiene

Never include live Microsoft OAuth tokens, refresh tokens, Xbox/XSTS tokens, Minecraft access tokens, Yggdrasil passwords, or real user credentials in vulnerability reports, issue descriptions, or log attachments. Redact all sensitive values before sharing.
