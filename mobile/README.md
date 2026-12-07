# Soban Mobile (Android first)

The shared Rust scanner supports authorized document buffers without requiring unrestricted filesystem access. The mobile core currently registers hash definitions and PE analysis and uses the existing archive scanner and detection policy. No Android app or APK is provided yet.

Next: Android Storage Access Framework integration, JNI bridge, signed definition distribution, APK/DEX-specific detection, background scheduling permitted by Android, and ARM64 build/testing. YARA-X is an optional dependency pending Android compatibility validation and integration. Windows-only drivers, WFP, ETW and AMSI cannot be ported directly. Do not claim device-wide protection from a document scan. No root or permission bypass is required or supported.
