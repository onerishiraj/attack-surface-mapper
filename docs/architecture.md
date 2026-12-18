# Architecture

```
Burp (Montoya) ──► BurpHttpObserver ──► CapturePipeline (bounded queue, 1 worker, correlation, timeouts)
Burp history / files ──► RecordImporter / FileImporters ─┐
                                                          ▼
                     Ingestor (normalise, operations, params, relations, recordings, roles)
                                                          ▼
                     ProjectModel (in-memory graph, RW lock, change kinds, dirty tracking)
                       │                          │
                       ▼                          ▼
          ProjectStore (SQLite, batched     UiRefresher (250 ms coalescing)
          flush every 2 s, WAL)                   ▼
                                     Workspaces (tab + ≤4 windows) → Views → GraphCanvas
                                                          ▼
                     ExportBuilder → Redactor → writers (JSON, bundle, CSV, HAR, graph, image, HTML)
```

## Packages (`io.attacksurfacemapper`)
| Package | Responsibility |
|---|---|
| `extension` | Burp entry point, `Lifecycle` (single owner of threads, listeners, windows; ordered unload), `BurpBridge` (native editors, Repeater/Intruder, theme) |
| `capture`, `capture.burp` | Capture settings, bounded non-blocking queue, request/response correlation, de-duplication, Burp history/site-map/issue import |
| `domain` | Immutable HTTP records, URL parsing, route normalisation, operation detection (GraphQL/SOAP/query-routed), parameter extraction, sensitivity and redaction rules |
| `graph` | `Ingestor`, link extraction, function-group rules, filters, projections (scene builders) |
| `model` | `ProjectModel` and entities (endpoints, edges, annotations, groups, recordings, snapshots, layouts) |
| `assessment` | Roles, checklist, test results, findings, coverage, snapshots/diff, access matrix, recorder |
| `project` | Project manager, SQLite store, schema/migrations, file permissions |
| `layout` | Scene, tidy tree / radial / cluster / layered layouts, spatial index |
| `ui` | Swing UI. **Burp-free**: depends on `HostBridge`, so it runs and is tested standalone |
| `export`, `imports` | Export pipeline and writers; file importers with input limits |
| `util`, `settings` | JSON/XML factories with limits, logging, preferences |

## Threading
- **Burp threads** only copy a bounded message and offer it to the queue; they never block. When the queue is full the
  message is dropped and counted.
- **One capture worker** correlates requests with responses and runs the `Ingestor` under the model write lock.
- **The model** is guarded by a read/write lock. Listeners are notified after the lock is released. `UiRefresher`
  coalesces change kinds and refreshes only each window's active view, on the EDT.
- **Projections and layouts** run on `attack-surface-mapper-layout`. A generation counter drops stale results.
- **Persistence** flushes dirty entities and new records in one transaction every 2 seconds, and on close.
- **Unload** runs in order: stop capture → deregister handlers → close windows → stop executors → final flush → close
  the database. Every step is covered by tests asserting that the threads stopped.

## Identity and relationships
- **Endpoint id** is a hash of origin, method, route template and operation. Templates come from conservative rules:
  numeric, UUID, hash and token segments become `{id}`, `{uuid}` and so on. Version segments and literal exceptions are
  protected, and per-project path rules can be added.
- **Edges** are typed. Each carries a confidence level (`LOW`…`CONFIRMED`, or `USER`), provenance, up to 20 evidence
  references and a state (active/rejected/hidden), plus a "confirmed by you" flag.
- **Edge sources.** Workflow edges come only from explicit recordings. Temporal and referer edges are heuristic and
  never drawn as fact.
