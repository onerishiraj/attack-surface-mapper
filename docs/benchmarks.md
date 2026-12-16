# Benchmarks

All numbers come from `LayoutTest.scaleBenchmark` (`./gradlew test --tests io.surfaceatlas.layout.LayoutTest`), which writes
`build/layout-benchmark.txt`. Data is synthetic (`fixture/Synthetic.java`: deterministic fake hosts and paths, JSON
request bodies for non-GET methods, no response bodies). Single run, warm JVM after the first size, so treat the
numbers as orders of magnitude, not guarantees.

Machine: Apple M5, 10 cores, 24 GB RAM, macOS 27.2.1, OpenJDK 21.0.13.1 (test JVM `-Xmx2g`). 2026-12-16.

| Endpoints | Ingest (normalize, params, relations) | Directory projection + layout, auto-expanded | Fully expanded | Spatial index build |
|---:|---:|---:|---:|---:|
| 1,000 | 8 ms | 3 ms (400 nodes) | 6 ms (2,167 nodes) | 1 ms |
| 10,000 | 74 ms | 22 ms (400 nodes) | 42 ms (24,221 nodes) | 5 ms |
| 50,000 | 198 ms | 66 ms (288 nodes) | 168 ms (117,204 nodes) | 11 ms |

What this shows:
- Layout is linear and runs on a background thread, so even a fully expanded 50k map does not block the UI.
- By default the directory view stays readable by collapsing folders once ~400 nodes are visible; collapsed folders show
  how many endpoints they hold.

## End-to-end (`BenchmarkTest`, run with `-Pbench`)
Same machine and JVM, 2026-12-17. Synthetic data with one record per endpoint, ingested in batches of 500. Paint time is
the median of 7 frames at 1600×900 after 3 warm-up frames, with level-of-detail and culling active. "Bundle export"
covers a redacted project bundle without evidence.

| Endpoints | Ingest | Records/s | Heap after ingest | First SQLite flush | DB size | Paint, fit (auto-expanded) | Paint, fit (fully expanded) | Paint, 1:1 (fully expanded) | Bundle export |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1,000 | 115 ms | 8,696 | 2 MB | 88 ms | <1 MB | 3.1 ms | 5.5 ms | 11.2 ms | 100 ms |
| 10,000 | 338 ms | 29,586 | 23 MB | 240 ms | 17 MB | 7.5 ms | 8.7 ms | 3.8 ms | 371 ms |
| 50,000 | 1,289 ms | 38,790 | 116 MB | 1,346 ms | 89 MB | 1.7 ms | 19.3 ms | 5.1 ms | 1,783 ms |

What this shows:
- The model costs about 2.3 KB of heap per endpoint.
- Frames stay far below 16 ms except for the fully expanded 50k map at fit-to-screen (about 19 ms). There, LOD draws
  117k nodes as dots, which is still interactive.
- The first flush of 50k new endpoints takes about 1.3 s. It runs on the autosave thread, not the UI thread. Later
  flushes only write what changed.

Not measured: capture-queue throughput under sustained real proxy load, and these runs inside Burp on its Java 24
runtime.

### With security analysis (M10, 2026-12-17)
Same benchmark after security facts were added to ingestion. "Threat model" evaluates every rule for every endpoint
(`ThreatModelView.build`) on the layout thread, never the UI thread.

| Endpoints | Ingest | Heap after ingest | DB size | Threat model, all endpoints |
|---:|---:|---:|---:|---:|
| 1,000 | 108 ms | 2 MB | <1 MB | 53 ms (2,919 ideas) |
| 10,000 | 334 ms | 28 MB | 22 MB | 133 ms (28,291 ideas) |
| 50,000 | 1,306 ms | 143 MB | 111 MB | 610 ms (140,172 ideas) |

Security facts cost about 0.5 KB of heap per endpoint, and ingest time is unchanged within noise. The analysis is linear:
project-wide lookups (methods per route, origins that use authentication) are computed once per run.

### Relations graph layout (M12, 2026-12-17)
Deterministic force-directed layout (Barnes–Hut repulsion, spring attraction, then overlap removal) on clustered
synthetic graphs. The layout runs on the layout thread, never the UI thread.

| Nodes | Edges | Iterations | Layout | Paint (fit) |
|---:|---:|---:|---:|---:|
| 1,000 | 1,017 | 200 | 125 ms | 11.3 ms |
| 10,000 | 10,181 | 100 | 708 ms | 25.9 ms |
| 50,000 | 50,822 | 40 | 1,840 ms | 445 ms |

The view keeps the 2,000 most connected endpoints (the rest are counted as aggregated), so in practice it stays in
the first row of this table. The iteration count depends only on the node count, which keeps the picture
reproducible. A 4 s time budget is a safety net for slow machines.
