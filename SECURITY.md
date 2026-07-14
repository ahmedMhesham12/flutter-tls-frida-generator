# Security Policy

## Supported Version

Security fixes target the current `main` branch and latest release.

## Reporting A Vulnerability

Use GitHub private vulnerability reporting when available. Do not open a public issue for vulnerabilities involving arbitrary file reads, archive decompression, generated-code injection, memory corruption, or sensitive target-data exposure.

Include:

- Affected version or commit.
- Reproduction steps and minimal safe fixture.
- Expected and observed behavior.
- Security impact.
- Suggested mitigation, if known.

Do not include client binaries, client names, private IP addresses, credentials, or engagement artifacts.

## Operational Safety

Generated agents disable TLS verification. Keep them inside authorized test environments. Remove them after testing and never deploy them with production applications.
