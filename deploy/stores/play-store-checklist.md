# Google Play Store Checklist (`SiON Horizon` — `civicPlay`)

- Application ID: `org.sira.sion.horizon` (`civicPlay` flavour only).
- `scripts/verify-apk-flavour.sh` MUST pass (`FOREGROUND_SERVICE*` and `CivicMicroRelayForegroundService` stripped via `tools:node="remove"`).
- Enable India User Choice Billing (`11%` fee tier where applicable; verify current Play Console terms).
- Zero background CDN/proxy server, zero crypto mining, INR PayU-compliant billing.
- Complete **Android Developer Verification** (Sira/Foundation org keys) before the 2027 global rollout on certified Android devices.
- Supply release keystore env vars listed in `docs/USER_CONFIG_REQUIRED.md §6`.
