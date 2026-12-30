# SiON Core — Sira over Nostr

**SiON Core** is the open-source (`MIT OR Apache-2.0`) client, protocol, offline-mesh, and public-relay foundation of the Sira civic communication network.

## What's Inside
- `crates/` — 19 Rust protocol, cryptography, safety/compliance-gate, duress-storage, offline-mesh, media-scrubbing, and UniFFI/WASM bridge crates (`civic-ffi-core`).
- `apps/` — Android client (`civicPlay`, `civicFloss` for F-Droid, `civicFullOpen` for Zapstore/Obtainium), Web PWA (`web-pwa-nsite`), feature-phone captive UI (`vmn-captive-featurephone-ui`), Mini-App SDK, and verification tools.
- `services/` — Open civic relay and radio daemons (`bootstrap-cache-relay`, `guardian-cosigner`, `vmn-lora-gateway-daemon`, `rss-activitypub-failure-syndicator`).
- `firmware/` — ESP32-S3 + SX1262 `IN865` Solar LoRa Village Mesh Node firmware.
- `circuits/` — Zero-knowledge circuits (`zk_login_oidc`, `zk_residency_nullifier`).
- `deploy/` — F-Droid, Zapstore, and Obtainium distribution metadata.

## License
All code in this repository is dual-licensed under **`MIT OR Apache-2.0`**. See [LICENSING.md](LICENSING.md), [LICENSE-MIT](LICENSE-MIT), and [LICENSE-APACHE](LICENSE-APACHE).

## Security & Maintainers
Report security issues privately to **`delhitechies@gmail.com`**. See [MAINTAINERS.md](MAINTAINERS.md), [CONTRIBUTING.md](CONTRIBUTING.md), and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Quick Verification
```bash
make check
node apps/tools/verify_web_suite.mjs
```
