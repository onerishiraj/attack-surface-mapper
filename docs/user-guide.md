# User guide

## 1. Start a project
Open the **Surface Atlas** tab. Use **Projects…** to create one project per assessment, then open, rename, back up or delete
projects. Every project is a separate local database.

## 2. Decide what to capture
**Capture settings…** controls:
- the tools to listen to (Proxy by default);
- scope: Burp's target scope or a domain list, plus exclusions;
- static assets: keep everything, keep them as metadata only (no bodies), or don't record them;
- evidence size limits.

The **● Capturing / ❚❚ Capture paused** button stops capture instantly. Out-of-scope traffic is never recorded.

## 3. Bring in what you already have
**Import…** offers two sources:
- **Burp history, site map and scanner issues**, with a preview and a cancel button.
- **A file**: HAR, Burp "Save items" XML, OpenAPI/Swagger, sitemap.xml, URL list, CSV with a `url` column, or a Surface Atlas
  bundle/JSON. A Surface Atlas bundle or JSON always becomes a new project.

Nothing a file refers to is fetched. Spec and URL-list entries appear as *declared* or *referenced* endpoints until you
actually request them.

## 4. Explore
| View | Use it for |
|---|---|
| Directory | Folder tree per origin; collapsed folders show counts; relation overlays (links, redirects, workflow, manual, referer) |
| Mind map | The same tree, radially, for overview screenshots |
| Functions | Endpoints grouped by function rules (Identity, Administration, …); suggestions are dashed until confirmed |
| Workflow | Recorded journeys step by step, or observed relations |
| Relations graph | Force-directed graph of how endpoints relate. Tick which relation kinds to show; inferred ones are off by default. The same project always gives the same picture, and dragging a node pins it. Shows up to the 2,000 most connected endpoints |
| Sequence | A recording as a sequence diagram: a client lifeline plus one per origin, steps in order with status and time. Steps marked `||` started within the concurrency window of the previous step, so their order is not meaningful. Click a step or use the arrow keys to select its endpoint |
| Coverage | Heatmap of checklist coverage per endpoint and folder |
| Inventory / Parameters | Sortable tables; sensitive parameter values are never shown |
| Access matrix | What each role was observed to receive per endpoint |
| Findings | Findings list and editor |
| Threat model | Every test idea across the filtered endpoints (see section 6) |
| Compare | A snapshot compared with another snapshot or the current map |

**Moving around the map:**
- Mouse: scroll to zoom at the cursor; drag the background to pan; Shift-drag to lasso; drag the minimap to jump.
  Dragging a node pins it (undo with Ctrl/Cmd+Z).
- Keyboard:
  - Tab and Shift+Tab move between nodes; Enter opens a node; the context-menu key opens its menu.
  - The arrow keys pan; `+`/`-`/`0` zoom; `F` fits the map.
  - `M` toggles the minimap and `L` the legend.
  - Alt+1…9 switch views.
- **Pop out** (Ctrl+Shift+D) opens the map in its own window. You can have up to four, each with its own filters, and
  F11 toggles full screen.

**Inspecting an endpoint.** Select it to see it in the inspector:
- *Overview*: what was observed.
- *Evidence*: Burp's own read-only editors.
- *Tests*: status per checklist category × role, with notes.
- *Relations*: evidence for each relationship, with Confirm, Reject, Restore and Add for manual relationships.
- *Notes*: label, notes, #tags, bookmark, hide, function membership.

## 5. Test systematically
- **Roles.** Use **Assess ▾ → Acting as role…** to set the role your browser is logged in as. New traffic is attributed
  to that role and feeds the access matrix. Surface Atlas never guesses roles from cookies.
- **Workflows.** **Assess ▾ → Record workflow…** records the order of the requests you make next as a named workflow,
  optionally limited to some origins. Requests closer than 300 ms are marked as possibly parallel.
- **Checklist.** Set each endpoint's status in the Tests tab. Coverage counts a pair as covered when you mark it
  *Pass* or *Finding*.
- **Findings.** Record them in Findings. Burp scanner issues arrive as *unverified*.
- **Groups, roles and checklist.** Edit them in **Assess ▾ → Function groups and rules…** and **Roles and checklist…**.

## 6. Security tab and Threat model
Surface Atlas reads the traffic it has already captured and suggests what to test. It never sends anything to the target.

**Security tab (inspector).** Select an endpoint and open **Security**.
- **Auth & tokens** describes what was observed for that endpoint:
  - which credentials requests carried (session cookies by name, Bearer/Basic, API-key headers, token parameters), and
    how many successful responses came back to requests *without* credentials;
  - JWTs: algorithm, `kid`, claim names, expiry and lifetime. The signature and claim values are never kept;
  - cookies set by the endpoint, with Secure, HttpOnly and SameSite;
  - security headers, reflected parameters and error output.
- **Test ideas** are mapped to the OWASP Top 10 (2021) and the OWASP API Security Top 10 (2023). They cover:
  - access control: IDOR/BOLA, privileged functions, roles that see different results, endpoints reachable without
    credentials, method tampering;
  - data handling: mass assignment, excessive data exposure;
  - injection: SQL/NoSQL/template injection, command injection, reflected input (XSS);
  - files and redirects: path traversal, file upload, open redirect, SSRF;
  - sessions and tokens: CSRF, CORS, login brute force and enumeration, JWT handling, cookie attributes;
  - configuration: security headers, verbose errors, version disclosure, secrets in URLs, cleartext HTTP, cacheable
    sensitive responses;
  - GraphQL and sensitive business flows.

Each idea explains *why this endpoint* (the observations behind it) and *what to try*. The **Signal** column says how
strongly the traffic points at the idea; it is not a likelihood of vulnerability.

Actions:
- **Mark tested** records the linked checklist category as passed.
- **Create finding** adds an unverified finding.
- **Dismiss** hides the idea for this endpoint. All three can be undone.

**Threat model view.** Lists every idea for the endpoints that match the window's filter, strongest signals first, with
OWASP and signal filters. Click a row to open that endpoint's Security tab.

**Exports.** JSON, bundle, CSV (`test-ideas.csv`) and the HTML report include the ideas, minus the ones you dismissed.

## 7. Analyze with AI
Ask a model to explain an endpoint or to suggest tests. The model only sees what you approve.

**Start an analysis** from any of these:
- right-click an endpoint on a map → **Analyze with AI ▸** *prompt*;
- **Assess ▾ → Analyze selected endpoint with AI**;
- in the Security tab, **Ask AI…** on a test idea, or **Analyze with AI ▾** under **AI analyses**.

**The preview** shows exactly what will be sent. It contains:
- the endpoint, plus the latest stored request and response (bodies capped at 32 KB);
- parameters, observed authentication and the selected test idea, depending on the prompt.

Secrets are redacted by default. Choose the provider, read the text, then press **Send**. The answer appears under
**Security → AI analyses**, labelled *AI output – unverified*. From there you can:
- **Copy** the answer;
- **Create finding** to turn it into an unverified finding;
- **Delete** it (undoable).

**Providers.**
- **Burp AI** works in Burp Suite Professional with AI enabled for extensions, and uses your AI credits.
  It is the only provider. In Burp Community the AI entries are disabled and their tooltip says why.

**Prompt library.** Use **Assess ▾ → AI prompt library…** to manage the prompts.
- The built-in prompts cover explaining an endpoint, headers, IDOR and access control, injection points, CSRF,
  auth/session/JWT, business logic, and reviewing a test idea.
- Edit a built-in prompt or **Reset** it, and add your own.
- Prompts can use these variables: `{{endpoint}}`, `{{request}}`, `{{response}}`, `{{parameters}}`, `{{auth}}`,
  `{{scenarios}}`, `{{scenario}}` and `{{notes}}`.

See [privacy](privacy.md#ai-analysis) for exactly what is sent and stored.

## 8. Compare over time
**Assess ▾ → Snapshot current map…** freezes the map, for example before a release. **Compare** then shows each
endpoint as added, removed (dashed ghost), changed (with the reason, such as a new status or new parameter) or
unchanged. If the normalisation rules changed between the two maps, Compare warns you.

## 9. Share results
**Export…** has three choices:
- **Format.** Bundle and JSON can be imported again. CSV tables, HAR, an offline HTML report, and SVG, PNG, PDF,
  GraphML, DOT or Mermaid of the current view.
- **Scope.** The whole project, the current filter, or the selection.
- **Evidence.** Whether to include HTTP evidence.

Redaction is on by default. Turning it off needs confirmation. **Projects… → Back up…** makes a complete local copy
instead.

## 10. Accessibility and appearance
- **Map colours** (command bar) follows Burp, or forces dark, light or high contrast.
- Every control has an accessible name.
- Status is never shown by colour alone: methods, status codes, badges (`added`, `removed`, `changed`) and line styles
  carry it too.

## 11. Keep projects small
**Projects… → Storage…** shows the open project's size on disk and how many exchanges still hold HTTP bodies. To reclaim
space:
1. Choose how many of the newest exchanges per endpoint keep their bodies.
2. Read the preview, which says how many exchanges would lose their bodies.
3. Click **Prune…** and confirm.

Every endpoint's first observation keeps its evidence, and older repeats keep their metadata. Pruning cannot be undone,
so use **Back up first…** if you may need the bodies later.

## 12. If something goes wrong
- If Burp quits unexpectedly, a banner tells you the last saved state was restored. Surface Atlas saves every 2 s.
- Save errors appear in the status bar and are retried.
- Surface Atlas's log lines appear in Burp's **Extensions → Output/Errors** and contain no traffic.
