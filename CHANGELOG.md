# Changelog

## 1.3.0
- **Name.** The extension, repository, JAR (`Attack-Surface-Mapper-<version>.jar`) and Java package
  (`io.attacksurfacemapper`) all use the name "Attack Surface Mapper".
- **Projects folder.** Projects, logs and preferences now live in `~/.attack-surface-mapper`. Projects made with an
  earlier version are not moved automatically: copy their folders into `~/.attack-surface-mapper/projects/`.
- **Export ids.** JSON exports and bundles are written as `attack-surface-mapper-export` / `-bundle`.

## 1.2.0
Changes from the first BApp Store review:
- **Name.** The extension is now called "Attack Surface Mapper" (extension list, tab and windows).
- **Burp scanner issues (Professional).** Configuration observations that overlap Burp's passive checks (cookie
  attributes, security headers, CORS, error and version disclosure, secrets in URLs, cleartext credentials, cacheable
  sensitive responses) are raised as Burp scanner issues through a passive scan check. Community shows them in the
  Security tab as before.
- **Settings in Burp.** Capture settings moved to Burp's Settings window (Extensions), with Apply and Revert. The
  toolbar button is gone.
- **Streaming import.** Proxy history and the site map are processed item by item inside Burp's filter callbacks;
  nothing is copied into a large array first.
- **Responsiveness.** The Inventory table is built off the Swing thread; the endpoint picker filters after a 150 ms
  pause in typing; the graph canvas reuses colours, strokes and paths between repaints.
- **Pop-out windows** are modeless dialogs owned by Burp's main window, and can still go full screen.
- **Empty map help.** The status bar counts out-of-scope requests and explains how to fix an empty scope.

## 1.1.0 — first public release
- **Capture and import.**
  - Passive live capture through one Montoya HTTP handler: scope-aware, bounded and non-blocking.
  - Import of Burp Proxy history, the site map and scanner issues.
  - File import: HAR, Burp XML, OpenAPI/Swagger, sitemap, URL list, CSV, and Attack Surface Mapper bundles/JSON.
- **Endpoint model.**
  - Conservative route normalisation.
  - GraphQL, SOAP and query-routed operations kept apart.
  - Parameter inventory that suppresses sensitive values.
  - Evidence levels and provenance.
- **Views.**
  - Directory, mind map, functional clusters, workflow, Relations graph (force-directed), Sequence diagram for
    recordings, coverage heatmap and snapshot comparison.
  - Inventory, parameters, access matrix, threat model and findings.
  - Up to four detachable full-screen windows.
- **Assessment.** Roles, an acting-as role, a workflow recorder, checklist tests per endpoint × role × category,
  findings, coverage, and snapshots.
- **Security analysis (offline).**
  - Per-endpoint authentication and token facts.
  - Test ideas mapped to the OWASP Top 10 2021 and the API Top 10 2023.
  - Nothing is sent to the target.
- **AI analysis with Burp AI** (Professional).
  - Prompt library.
  - Redacted preview of exactly what is sent.
  - Saved, unverified answers and an audit log.
- **Storage.** Per-project SQLite storage with autosave, migrations and recovery, plus a prune and backup dialog.
- **Exports.** Bundle, JSON, CSV, HAR, GraphML, DOT, Mermaid, SVG, PNG, PDF and an offline HTML report, redacted by
  default.
- **Accessibility.** High-contrast theme, keyboard navigation, accessible names, and status never shown by colour alone.
