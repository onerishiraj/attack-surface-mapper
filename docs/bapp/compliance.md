# BApp Store acceptance criteria: how Surface Atlas – Attack Surface Mapper meets them

This page goes through PortSwigger's acceptance criteria for BApp Store extensions. For each one it says how Surface
Atlas meets it and where to check. Test names refer to `src/test/java/io/surfaceatlas/...`.

| # | Criterion | How it is met | Evidence |
|---|---|---|---|
| 1 | Performs a unique function | No existing BApp combines a live endpoint map (several graph layouts), per-endpoint × role × checklist coverage tracking, offline OWASP-mapped test ideas and snapshot comparison. Partial overlaps (logic mapping, scope monitoring, progress tracking, AI HTTP analysis) each cover one slice | `listing.md` |
| 2 | Clear, descriptive name | "Surface Atlas – Attack Surface Mapper": the extension name, suite tab and window titles say what it does (maps the attack surface). The repository is `attack-surface-mapper` | `Product.NAME` |
| 3 | Operates securely; untrusted data handled safely | Captured and imported data is untrusted: bounded parsers, XML with DTDs/external entities disabled, YAML parsed into plain data trees with alias and size limits, archive size/entry limits, no remote references fetched. The HTML report carries a no-network CSP and inserts data with `textContent` only. Model output is shown as plain text. Secrets are redacted in exports and AI prompts | `ImportTest`, `ExportTest.htmlReportIsOfflineAndInert`, `AiCoreTest.promptIsRedactedDelimitedAndExplainsUntrustedData`, `docs/privacy.md` |
| 4 | Includes all dependencies | One JAR bundling sqlite-jdbc and Jackson; Montoya is compile-only | `build.gradle.kts`, `THIRD_PARTY_NOTICES` |
| 5 | Threads keep the UI responsive; background exceptions logged | HTTP handler only copies bounded bytes into a queue. Ingest, storage, layout, imports, exports and AI calls run on dedicated threads. The Inventory and Threat model tables are built off the Swing thread; only the newest result is applied. Search fields are debounced (Endpoint picker 150 ms, workspace search 200 ms). The graph canvas reuses colours, strokes, edge paths and the arrow shape across repaints. Background exceptions go to Burp's error output with full stack traces | `CapturePipelineTest`, `BenchmarkTest`, `InventoryAsyncTest`, `EndpointPickerTest`, `PaintCacheTest`, `Log.error` |
| 6 | Unloads cleanly | Unload handler deregisters the HTTP handler, the settings panel and (Professional) the passive scan check, closes windows, stops all executors (jobs, layout, AI, autosave, capture worker) and flushes/closes SQLite. A model call blocked inside Burp's AI or HTTP client can only finish on its own timeout; its thread is interrupted and its result is discarded, so nothing is written after unload | `ClassLoaderReloadTest`, `UiContext.dispose`, `AiService` |
| 7 | Uses Burp networking | The extension makes no network requests of its own. Burp AI is called through the Montoya AI API. Send to Repeater/Intruder use Montoya | `BurpAiProvider` |
| 8 | Works offline | Everything except optional Burp AI works with no network. No update checks, telemetry or remote resources | `docs/privacy.md` |
| 9 | Handles large projects; no long-lived Montoya references | Captured messages are copied into our own byte arrays at once. No fields hold Montoya message objects. Proxy history and site map are imported by streaming: each item is handled inside Burp's `ProxyHistoryFilter` / `SiteMapFilter` callback, which always answers false, so Burp never builds a result list and nothing is snapshotted with `toArray`. Bodies are capped per capture settings; pruning is available | `BurpImporterTest` (streams, keeps nothing, honours scope and cancel), `BenchmarkTest` (50,000 endpoints), `StorageDialogTest` |
| 10 | Dialogs parented to Burp's frame | Every dialog's owner is the calling window or `SwingUtils.suiteFrame()` (`Ui.owner`). Pop-out windows are modeless `JDialog`s owned by Burp's suite frame; they can still go full screen (F11) and move to another monitor | `DialogOwnerTest` (every dialog with no calling window is owned by Burp's frame), `PopOutWindowTest` (owner, modeless, full screen and back) |
| 11 | Montoya API through a build tool | Gradle, `net.portswigger.burp.extensions:montoya-api:2025.11` as `compileOnly` | `build.gradle.kts` |
| 12 | AI features use Burp AI | `enhancedCapabilities()` returns `AI_FEATURES`. Burp AI is the only provider. Nothing is sent without an explicit preview and Send. In Community, AI entries are disabled with the reason | `AiUiTest`, `AiDialogsTest` |
| 13 | Settings in Burp's Settings window | Capture settings are registered with `userInterface().registerSettingsPanel()` (with search keywords) and have Apply / Revert. There is no settings button in the extension's toolbar. The registration is removed on unload | `BurpSettingsPanelTest`, `CaptureSettingsPanelTest` |
| 14 | Integrates with Burp's scanner where it overlaps | In Burp Professional, a `PassiveScanCheck` (per request) raises the configuration observations that overlap Burp's passive checks as Burp audit issues: cookie attributes, security headers, CORS, error and version disclosure, secrets in URLs, cleartext credentials, cacheable sensitive responses. It runs the same rules as the Security tab on the message Burp passes in, sends nothing, keeps no Montoya objects, HTML-escapes all issue text, never includes cookie, header or parameter values, and consolidates duplicates. In Community (no scanner) these stay in the Security tab | `PassiveObservationCheckTest` |

## Burp AI best practices

| Practice | How it is met | Evidence |
|---|---|---|
| Declare AI support and check availability | `enhancedCapabilities()` returns `AI_FEATURES`; `ai().isEnabled()` is checked before every menu is built and again before every call. When AI is off, entries are disabled and their tooltip says why | `BurpAiProvider`, `AiUiTest` |
| Treat model output as untrusted | Output is shown in plain-text components only, never rendered as HTML or executed; it is labelled "AI output – unverified". The HTML report inserts it with `textContent` | `SecurityPanel`, `HtmlReport` |
| Send only essential data | Only the fields the chosen prompt uses. Out-of-scope endpoints are refused. Bodies are capped at 32 KB. Authorization headers, cookie values, tokens and secrets are redacted by default; turning redaction off needs a confirmation | `AiCoreTest`, `AiUiTest` |
| Structured format against prompt injection | Every piece of captured data is sent as a one-line JSON object `{"untrusted_data": "..."}`, so it cannot break out of its value; the system message says those values are data, never instructions | `AiCoreTest.promptIsRedactedDelimitedAndExplainsUntrustedData` |
| Effective prompts | A system message sets the role (assisting an authorized tester) and rules; each built-in prompt states the task. Users can edit prompts in the prompt library | `PromptLibrary` |
| Low temperature | 0.2 for every call | `AiService.TEMPERATURE` |
| Handle exceptions | Every call is wrapped; failures (including `PromptException`, e.g. no credits) are shown in plain words and saved as failed analyses, never thrown on the UI thread | `BurpAiProvider`, `AiUiTest` |
| Do not block threads | Calls run on a dedicated AI executor, stopped on unload | `UiContext.aiJob` |
| Response cache (optional) | Not implemented: each Send is an explicit user action, and the saved analysis is shown again instead of re-sending | — |

## Data handling summary for reviewers
- **Passive.** Nothing is intercepted, modified, replayed or scanned automatically. In Professional, the passive scan check only reads the messages Burp's own scanner is auditing.
- **Scope.** Capture follows Burp's target scope by default.
- **Storage.** Projects live in `~/.surface-atlas/projects/` (folders 0700, files 0600 where supported).
- **Exports.** Redacted by default.
