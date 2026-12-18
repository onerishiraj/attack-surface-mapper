# Compatibility

| Component | Tested | Notes |
|---|---|---|
| Burp Suite Community 2025.11.6 (macOS, Apple silicon, bundled Java 24.0.2) | 2026-12-17, 1.1.0: loads cleanly, SQLite works inside Burp, passive capture through the proxy (14 requests, each recorded once, 12 endpoints, 6 edges), out-of-scope request ignored, no password/cookie/token values in endpoint data, no errors in Burp's output. The on-screen checks in `docs/bapp/pre-submit-checklist.md` (views, greyed-out AI items, unload/reload) are pending | |
| Burp Suite Professional 2025.11.6 | Not runtime-tested | Uses the same Montoya calls; scanner-issue import is Professional-only |
| Montoya API | Compiled against 2025.11 (compile-only, not bundled) | Newer API methods are not used, so older 2025.x Burp builds should load it; not verified |
| Java | Bytecode 21; built with JDK 21, runs on Burp's bundled Java 24 | |
| Windows / Linux | Not runtime-tested | sqlite-jdbc natives for Windows and Linux (x86_64, aarch64, musl) are bundled |

## Known risk: native access on future Java versions
SQLite is loaded through sqlite-jdbc's native library. Java 24 prints:

```
WARNING: java.lang.System::load has been called by org.sqlite.SQLiteJDBCLoader in an unnamed module
WARNING: Restricted methods will be blocked in a future release unless native access is enabled
```

This is a warning today. If a future Burp ships a JDK that blocks restricted native access by default (and does not launch
extensions with `--enable-native-access`), Surface Atlas – Attack Surface Mapper's storage will fail to open. Surface Atlas – Attack Surface Mapper reports this at startup (the
diagnostics line `SQLite: FAILED …`) instead of failing silently. Mitigation options at that point: Burp's JVM option
`--enable-native-access=ALL-UNNAMED`, or a pure-Java storage fallback.
