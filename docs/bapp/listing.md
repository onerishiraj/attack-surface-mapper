# BApp Store listing text

**Name:** Surface Atlas – Attack Surface Mapper

**Summary (one line):** Live, passive map of an application's endpoints with coverage tracking, offline OWASP test
ideas and optional Burp AI analysis.

**Description:**

Surface Atlas – Attack Surface Mapper turns the traffic you browse, and the history and files you import, into a live map of the application
under test. It shows the map as directory trees, mind maps, functional clusters, workflow and relation graphs, and
sequence diagrams of recorded journeys. It also tracks what you have tested: per endpoint, per role, per checklist
item.

- **Map**
  - Endpoints are normalised to routes (`/users/{id}`), with GraphQL and SOAP operations kept apart.
  - Every relationship (redirect, link, recorded workflow step) carries its evidence.
- **Assess**
  - Roles and an acting-as role.
  - A workflow recorder.
  - A coverage heatmap.
  - An access matrix comparing what each role received.
  - Findings and snapshot comparison (what changed between two visits).
- **Security tab**
  - Authentication observed per endpoint: credentials, JWT algorithm and claims, cookie flags, CSRF tokens and
    security headers.
  - Test ideas mapped to the OWASP Top 10 and the OWASP API Security Top 10. These are derived offline and are not
    findings.
- **Burp AI (Professional)**
  - Send an endpoint with a saved prompt.
  - You see exactly what is sent first; secrets are redacted by default.
- **Exports**
  - HTML report, JSON, CSV, HAR, GraphML, Mermaid, SVG, PNG and PDF.
  - Redacted by default.

Surface Atlas – Attack Surface Mapper is local-first and passive. It never modifies, replays or scans traffic on its own. In Burp Professional
it adds a passive check to Burp's scanner, so its configuration observations also appear as Burp issues. It makes no network requests of
its own and keeps every project in a local SQLite file.

**Community vs Professional:** everything works in Community except AI analysis, which needs Burp AI, and the scanner
issues, which need Burp's scanner (in Community the same observations are shown in the Security tab).

**Screenshots:** the test suite renders the views off-screen into `build/ui-preview/` (run `./gradlew test -Pgui`).
Suggested images:
- `view-directory.png`
- `view-relations.png`
- `view-sequence.png`
- `view-coverage.png`
- `inspector-security.png`
- `view-threat-model.png`
- `dialog-ai-preview.png`
