# Data model and file formats

## Project database (`project.db`, schema version in `meta.schema_version`)
| Table | Content |
|---|---|
| `meta` | `schema_version`, `clean_shutdown` (used for recovery detection) |
| `records` | One row per HTTP exchange: endpoint id, time, provenance, tool, session, role, recording, method, URL, status, state, duration, lengths, gzip request/response (capped), Burp message id, source ref, fingerprint |
| `endpoints`, `edges`, `annotations`, `groups`, `roles`, `tests`, `findings`, `recordings`, `snapshots` | One JSON document per entity (`id`, `data`) |
| `layouts` | Pinned/manual node positions per view |
| `settings` | Project settings (normalisation rules, relationship options, capture settings, checklist) |

A database written by a newer Surface Atlas – Attack Surface Mapper (higher schema version) is refused rather than modified.

## Key entities
- **Endpoint**: origin, method, template, operation, resource kind, evidence level, first/last seen, count, status counts,
  per-role status counts, tools, provenance, content types, examples (masked), parameters (`location`, `name`, types,
  seen, sensitive, samples only when not sensitive), response field names, sessions, roles, durations, recent record ids.
- **Edge**: type (`REDIRECTS`, `LINKS`, `REFERER`, `WORKFLOW`, `TEMPORAL`, `MANUAL`, …), from, to, qualifier, confidence,
  count, first/last seen, provenance, evidence, state, promoted, note.
- **TestResult**: endpoint × role (`*` = any) × checklist category → status (untested, in progress, pass, finding,
  blocked, not applicable, needs retest), note, severity, evidence record ids.
- **Finding**: title, severity, verification (unverified/verified/false positive), source, linked endpoints, role,
  category, description, remediation, evidence, links.
- **Snapshot**: name, time, environment, scope, roles, normalisation fingerprint and per-endpoint entries (statuses,
  parameter keys, content types, response fields, count, evidence).

## Coverage definition
The denominator is observed endpoints, excluding static assets, scripts and hidden endpoints, multiplied by checklist
categories, minus pairs marked *not applicable*. A pair counts as covered when any role has *pass* or *finding* for it.

## Export format (`surface-atlas-export`, schema version 1)
```json
{ "format": "surface-atlas-export", "schemaVersion": 1, "generator": "Surface Atlas – Attack Surface Mapper", "generatedAt": "…", "project": "…",
  "scope": "Whole project", "redacted": true, "redactions": { "headers": 4, … },
  "data": { "endpoints": [], "edges": [], "annotations": [], "groups": [], "roles": [], "categories": [],
            "tests": [], "findings": [], "recordings": [], "snapshots": [], "layouts": {}, "settings": {} },
  "records": [ { "id": 1, "method": "GET", "url": "…", "requestHeaders": [], "requestBody": "…",
                 "requestBodyEncoding": "text|base64", "status": 200, … } ] }
```
- Entities use the same JSON as the database. Collections are sorted by id, so equal projects export identically.
- A **bundle** is a zip containing `manifest.json` (format `surface-atlas-bundle`, file list with SHA-256), `project.json` (the
  export above) and `README.txt`. Bundles and JSON exports are always imported into a **new** project.
