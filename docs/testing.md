# Testing

```
./gradlew test            # headless: model, capture, storage, import/export, layouts, offscreen UI
./gradlew test -Pgui      # adds real-window tests (pop-out windows, full screen)
./gradlew test -Pbench --tests io.surfaceatlas.bench.BenchmarkTest
```

## Suites
| Area | Tests |
|---|---|
| Normalisation, operations, parameters | `NormalizerTest`, `OperationAndParamTest` |
| Ingest and relationships | `IngestorTest` |
| Capture queue, correlation, timeouts, drops | `CapturePipelineTest` |
| Storage, recovery, reload in a fresh class loader | `ProjectStoreTest`, `ClassLoaderReloadTest`, `AtlasAppTest` |
| Layouts and scale | `LayoutTest` (includes 1k/10k/50k layout benchmark) |
| UI (offscreen, renders `build/ui-preview/*.png`) | `WorkspaceUiTest`, `GraphViewsUiTest`, `AssessmentUiTest` |
| Assessment logic | `AssessmentTest` (snapshots/diff, access matrix, recorder, rules, coverage) |
| Exports | `ExportTest`: canary secrets in 12 places must not appear in any format, plus tests for hostile-label escaping, offline HTML, PDF/PNG structure and scoping |
| Imports | `ImportTest`: bundle round trip (identical, also after reopen), byte-for-byte evidence, HAR, Burp XML with XXE and entity-expansion attempts, sitemap/URL/CSV, OpenAPI incl. YAML alias bombs, zip-slip, zip bombs, tampering, newer schema |

Fixtures are synthetic (`src/test/java/io/surfaceatlas/fixture`) and contain no real target data.

## What automated tests do not cover
The following need a person at the screen:
- Burp's native message editors, Send to Repeater/Intruder, and the extension unload/reload cycle inside Burp.
- Multi-monitor geometry.
- Screen readers.

These are tracked as DONE-NR (implemented, not runtime-verified) in `ROADMAP.md`. The runtime evidence we do have is in
`docs/evidence/`.
