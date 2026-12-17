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
- **Passive.** Nothing is intercepted, modified, replayed or scanned automatically.
- **Scope.** Capture follows Burp's target scope by default.
- **Storage.** Projects live in `~/.surface-atlas/projects/` (folders 0700, files 0600 where supported).
- **Exports.** Redacted by default.
