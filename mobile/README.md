# Soban Android

Initial Android application shell (Kotlin + Jetpack Compose) and Rust JNI bridge. The app uses Android's Storage Access Framework to scan user-selected files and does not request broad storage access. ARM64 is the initial target.

Important: scanning is intentionally disabled until a trusted ClamAV HDB/HSB definitions bundle is installed. No definitions are bundled yet, so the current preview must report that signatures are missing rather than claim a clean result. This is on-demand scanning only; no device-wide real-time protection is claimed. Next engineering gates: authenticated/signed definition updates, YARA-X Android compatibility and integration, APK/DEX-specific static analysis, background scheduling, quarantine backed by Android app-private storage, and device testing.
