# Security Policy (`Sira-Network/sion-core`)

## Supported Versions
| Release / Branch | Security Updates |
| --- | --- |
| `main` (`2.1.x`) | Actively supported |

## Reporting a Vulnerability
Please **do not** disclose security vulnerabilities in public issues or pull requests.

- **Preferred:** Use GitHub **Private Vulnerability Reporting** in this repository's Security tab.
- **Direct Security Contact:** `delhitechies@gmail.com`

We acknowledge vulnerability reports within 48 hours and prioritize patches for critical authentication, cryptographic keyslot, relay policy, path-confinement, or browser XSS findings.

## Security Automation
- Dependency advisories, banned registries, and license compliance are enforced via [deny.toml](deny.toml).
- Filesystem, RustSec, and secret scans run in [.github/workflows/security.yml](.github/workflows/security.yml).
