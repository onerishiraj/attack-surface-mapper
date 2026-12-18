# Surface Atlas – Attack Surface Mapper

Surface Atlas – Attack Surface Mapper is a Burp Suite extension for authorized security testing. It turns the traffic you browse, and the history and
files you import, into a live visual map of the application. You get directory trees, mind maps, functional clusters,
workflow graphs and coverage heatmaps. It also tracks which endpoints you have tested, for which roles, against which
checklist items.

It is **local-first and passive**:
- It never sends, replays, modifies or scans traffic. (In Burp Professional it also gives Burp's scanner a passive
  check, which only reads the messages Burp is already auditing.)
- It makes no network requests of its own. The one exception is AI analysis, which sends only after you review the
  exact text and press Send.
- It has no telemetry.
- Everything is stored in a per-project SQLite file on your machine.

## Quick start
1. **Download** the latest [`Surface-Atlas-<version>.jar`](https://github.com/onerishiraj/attack-surface-mapper/releases/latest)
   from the **Releases** page (under **Assets**).
2. **Install:** in Burp, open **Extensions → Installed → Add**, choose type **Java**, and select the JAR. A **Surface Atlas – Attack Surface Mapper**
   tab appears.
3. **Add your target to Burp's scope:** **Target → Site map**, right-click the host → **Add to scope**.
   Without this step nothing is recorded.
4. **Get traffic in:** browse the site through Burp, and/or click **Import…** to bring in what Burp already has.
5. **Explore:** endpoints appear on the map. Click one to see its details.

Stuck? See the [Frequently asked questions](docs/user-guide.md#frequently-asked-questions).

## Features
- **Capture.** Live, in-scope capture from the Burp tools you choose, plus import of Proxy history, the site map and
  scanner issues.
- **File import.** HAR, Burp "Save items" XML, OpenAPI/Swagger (JSON or YAML), sitemap.xml, URL lists, CSV, and Surface Atlas – Attack Surface Mapper
  bundles.
- **Endpoint model.** Each endpoint is identified by origin × method × normalised route (`/rooms/{id}`), with GraphQL, SOAP
  and query-routed operations kept apart. It also records:
  - parameter inventory and response fields;
  - status codes and timings;
  - provenance;
  - evidence strength: declared, referenced, request-only or confirmed.
- **Relationships.** Each relationship carries evidence and a confidence level. Types are redirects, links, workflow
  steps, referers (heuristic, off by default) and manual relations. You can confirm, reject or restore any of them.
- **Views.**
  - Directory tree, radial mind map, functional clusters, workflow graph and coverage heatmap.
  - Snapshot comparison.
  - Inventory, parameters, role access matrix and findings.
- **Pop-out windows.** Up to four detachable windows over the same project, each of which can go full screen. They
  belong to Burp's main window, so they stay with Burp. Selection is shared; each window keeps its own filters and
  viewport.
- **Assessment tracking.**
  - Roles and an "acting as" role.
  - A workflow recorder.
  - A checklist with a test status per endpoint × role × category.
  - Findings; Burp scanner issues are imported unverified.
  - Coverage with an explicit definition.
- **Snapshots.** Freeze the map and compare it later: added, removed (ghost) and changed endpoints, with reasons.
- **Security analysis (offline).** Per endpoint, the Security tab shows:
  - the authentication observed: credentials, JWT algorithm and claims, cookie flags, CSRF tokens and security headers;
  - test ideas mapped to the OWASP Top 10 (2021) and the OWASP API Security Top 10 (2023).

  A project-wide Threat model view lists every idea. These are prompts for manual testing, not findings.
- **AI analysis (optional).** Send an endpoint to a model with a saved prompt.
  - Redaction is on by default, there is a preview of the exact text, and the answer is stored as unverified output.
  - Provider: Burp AI (Burp Suite Professional); disabled with an explanation in Community.
- **More views.** A force-directed Relations graph and a Sequence diagram of recorded workflows.
- **Exports.** Bundle, JSON, CSV, HAR, GraphML, DOT, Mermaid, SVG, PNG, PDF and an offline HTML report. **Secrets are
  redacted by default.**

## Install
1. Build the JAR (see Build) or take one you trust, and compare `shasum -a 256 Surface-Atlas-<version>.jar` with the
   `Surface-Atlas-<version>.jar.sha256` written next to it.
2. In Burp, open **Extensions → Installed → Add**, choose type **Java**, then select the JAR.
3. A **Surface Atlas – Attack Surface Mapper** tab appears. Surface Atlas – Attack Surface Mapper opens (or creates) a project under `~/.surface-atlas/projects/`.

Requirements: Burp Suite 2025.11 or newer (Community or Professional), on its bundled Java runtime. See
[docs/compatibility.md](docs/compatibility.md) for what has been tested.

## Build
```
export JAVA_HOME=/path/to/jdk-21
./gradlew test jar          # headless tests + build/libs/Surface-Atlas-<version>.jar (reproducible: same sources, same hash)
shasum -a 256 build/libs/Surface-Atlas-*.jar
./gradlew test -Pgui        # also runs the real-window tests (pop-out, full screen)
./gradlew test -Pbench --tests io.surfaceatlas.bench.BenchmarkTest   # benchmarks -> build/benchmark.txt
```
The Montoya API is compile-only. The JAR bundles sqlite-jdbc and Jackson (see `THIRD_PARTY_NOTICES`).

## Documentation
- [User guide](docs/user-guide.md)
- [Privacy and security](docs/privacy.md)
- [Architecture](docs/architecture.md)
- [Data model and file formats](docs/data-model.md)
- [Testing](docs/testing.md)
- [Benchmarks](docs/benchmarks.md)
- [Compatibility](docs/compatibility.md)
- [Changelog](CHANGELOG.md)

## Responsible use
Use Surface Atlas – Attack Surface Mapper only on systems you are authorised to test. It records what you observe. It does not decide that something
is vulnerable: role differences in the access matrix and scanner issues are prompts for manual verification.

## License
GPL-3.0. See `LICENSE`.
