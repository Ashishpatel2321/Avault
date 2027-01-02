# Security Policy

## Project Status

**Avault** is a personal portfolio project and has **not** undergone an independent security audit or full physical-device release validation. Do not store real high-value credentials in it without an independent review and your own risk assessment.

## Reporting a Vulnerability

Please report potential security issues privately rather than opening a public GitHub issue:

- Contact the maintainer via LinkedIn: [linkedin.com/in/ashish42patel](https://www.linkedin.com/in/ashish42patel)

## Security Boundaries Summary

- **Offline-first:** Android manifest removes network and network-state permissions and configures backup/extraction exclusions.
- **Cryptography:** Argon2id key derivation, random root key, HKDF-SHA256 snapshot keys, AES-GCM authenticated encryption, and optional Android Keystore per-use strong-biometric wrapping.
- **Never commit:** Keystore signing keys, real vault files, passwords, or production APKs.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for full threat-model boundaries and known limitations.
