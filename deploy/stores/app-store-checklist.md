# Apple App Store Checklist (`SiON Horizon` — `ios-foreground`)

- Bundle ID: `org.sira.sion.horizon` (`ios-foreground` target).
- `UIBackgroundModes` restricted strictly to `processing`, `bluetooth-central`, `bluetooth-peripheral` (checked by `scripts/verify-apk-flavour.sh`).
- Zero background CDN/proxy daemon; App Clip (`CivicAppClip`) stays under size cap for instant `<2s` QR civic voting.
- Supply Apple Developer Program signing certificate & App Store Connect API key (`docs/USER_CONFIG_REQUIRED.md §6`).
