# BApp Store acceptance criteria: how Surface Atlas meets them

This page goes through PortSwigger's acceptance criteria for BApp Store extensions. For each one it says how Surface
Atlas meets it and where to check. Test names refer to `src/test/java/io/surfaceatlas/...`.

| # | Criterion | How it is met | Evidence |
|---|---|---|---|
| 1 | Performs a unique function | No existing BApp combines a live endpoint map (several graph layouts), per-endpoint × role × checklist coverage tracking, offline OWASP-mapped test ideas and snapshot comparison. Partial overlaps (logic mapping, scope monitoring, progress tracking, AI HTTP analysis) each cover one slice | `listing.md` |
| 2 | Clear, descriptive name | "Surface Atlas": a map (atlas) of the application's attack surface | — |
| 3 | Operates securely; untrusted data handled safely | Captured and imported data is untrusted: bounded parsers, XML with DTDs/external entities disabled, YAML parsed into plain data trees with alias and size limits, archive size/entry limits, no remote references fetched. The HTML report carries a no-network CSP and inserts data with `textContent` only. Model output is shown as plain text. Secrets are redacted in exports and AI prompts | `ImportTest`, `ExportTest.htmlReportIsOfflineAndInert`, `AiCoreTest.promptIsRedactedDelimitedAndExplainsUntrustedData`, `docs/privacy.md` |
| 4 | Includes all dependencies | One JAR bundling sqlite-jdbc and Jackson; Montoya is compile-only | `build.gradle.kts`, `THIRD_PARTY_NOTICES` |
| 5 | Threads keep the UI responsive; background exceptions logged | HTTP handler only copies bounded bytes into a queue. Ingest, storage, layout, imports, exports and AI calls run on dedicated threads. Background exceptions go to Burp's error output with full stack traces | `CapturePipelineTest`, `BenchmarkTest`, `Log.error` |
| 6 | Unloads cleanly | Unload handler deregisters the HTTP handler, closes windows, stops all executors (jobs, layout, AI, autosave, capture worker) and flushes/closes SQLite. A model call blocked inside Burp's AI or HTTP client can only finish on its own timeout; its thread is interrupted and its result is discarded, so nothing is written after unload | `ClassLoaderReloadTest`, `UiContext.dispose`, `AiService` |
| 7 | Uses Burp networking | The extension makes no network requests of its own. Burp AI is called through the Montoya AI API. Send to Repeater/Intruder use Montoya | `BurpAiProvider` |
| 8 | Works offline | Everything except optional Burp AI works with no network. No update checks, telemetry or remote resources | `docs/privacy.md` |
| 9 | Handles large projects; no long-lived Montoya references | Captured messages are copied into our own byte arrays at once. No fields hold Montoya message objects. History import releases each item after copying. Bodies are capped per capture settings; pruning is available | `BenchmarkTest` (50,000 endpoints), `StorageDialogTest` |
| 10 | Dialogs parented to Burp's frame | Every dialog's owner is the calling window or `SwingUtils.suiteFrame()` (`Ui.owner`). Pop-out windows are top-level frames on purpose: they must go full screen and move to a second monitor, which owned dialogs cannot do on every OS. If reviewers prefer, they can be switched to owned modeless dialogs | `DialogOwnerTest` (every dialog with no calling window is owned by Burp's frame), `WorkspaceUiTest` (pop-outs) |
| 11 | Montoya API through a build tool | Gradle, `net.portswigger.burp.extensions:montoya-api:2025.11` as `compileOnly` | `build.gradle.kts` |
| 12 | AI features use Burp AI | `enhancedCapabilities()` returns `AI_FEATURES`. Burp AI is the only provider. Nothing is sent without an explicit preview and Send. In Community, AI entries are disabled with the reason | `AiUiTest`, `AiDialogsTest` |

## Data handling summary for reviewers
- **Passive.** Nothing is intercepted, modified, replayed or scanned automatically.
- **Scope.** Capture follows Burp's target scope by default.
- **Storage.** Projects live in `~/.surface-atlas/projects/` (folders 0700, files 0600 where supported).
- **Exports.** Redacted by default.
