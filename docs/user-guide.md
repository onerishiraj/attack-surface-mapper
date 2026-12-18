# User guide

New to Surface Atlas – Attack Surface Mapper? Start with the [Frequently asked questions](#frequently-asked-questions) at the end of this guide.

## 1. Start a project
Open the **Surface Atlas – Attack Surface Mapper** tab. Use **Projects…** to create one project per assessment, then open, rename, back up or delete
projects. Every project is a separate local database.

## 2. Decide what to capture
Capture settings are in Burp's own **Settings** window: choose **Assess ▾ → Capture settings…** in the Surface Atlas – Attack Surface Mapper tab
(or open Burp's **Settings** and go to **Extensions**, or type *capture* in the Settings search box). Each project has its own settings; change them and press **Apply**. They control:
- the tools to listen to (Proxy by default);
- scope: Burp's target scope or a domain list, plus exclusions;
- static assets: keep everything, keep them as metadata only (no bodies), or don't record them;
- evidence size limits.

The **● Capturing / ❚❚ Capture paused** button stops capture instantly. Out-of-scope traffic is never recorded.

## 3. Bring in what you already have
**Import…** offers two sources:
- **Burp history, site map and scanner issues**, with a preview and a cancel button.
- **A file**: HAR, Burp "Save items" XML, OpenAPI/Swagger, sitemap.xml, URL list, CSV with a `url` column, or a Surface Atlas – Attack Surface Mapper
  bundle/JSON. A Surface Atlas – Attack Surface Mapper bundle or JSON always becomes a new project.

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
  F11 toggles full screen. Pop-out windows belong to Burp's main window, so they stay with Burp when you switch apps.

**Inspecting an endpoint.** Select it to see it in the inspector:
- *Overview*: what was observed.
- *Evidence*: Burp's own read-only editors.
- *Tests*: status per checklist category × role, with notes.
- *Relations*: evidence for each relationship, with Confirm, Reject, Restore and Add for manual relationships.
- *Notes*: label, notes, #tags, bookmark, hide, function membership.

## 5. Test systematically
- **Roles.** Use **Assess ▾ → Acting as role…** to set the role your browser is logged in as. New traffic is attributed
  to that role and feeds the access matrix. Surface Atlas – Attack Surface Mapper never guesses roles from cookies.
- **Workflows.** **Assess ▾ → Record workflow…** records the order of the requests you make next as a named workflow,
  optionally limited to some origins. Requests closer than 300 ms are marked as possibly parallel.
- **Checklist.** Set each endpoint's status in the Tests tab. Coverage counts a pair as covered when you mark it
  *Pass* or *Finding*.
- **Findings.** Record them in Findings. Burp scanner issues arrive as *unverified*.
- **Groups, roles and checklist.** Edit them in **Assess ▾ → Function groups and rules…** and **Roles and checklist…**.

## 6. Security tab and Threat model
Surface Atlas – Attack Surface Mapper reads the traffic it has already captured and suggests what to test. It never sends anything to the target.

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

In Burp Professional, the configuration observations (cookie attributes, security headers, CORS, error and version
disclosure, secrets in URLs, cleartext credentials, cacheable sensitive responses) are also raised as Burp scanner
issues whenever Burp passively audits the traffic. They stay in the Security tab as well, so both editions show the
same ideas.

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
- If Burp quits unexpectedly, a banner tells you the last saved state was restored. Surface Atlas – Attack Surface Mapper saves every 2 s.
- Save errors appear in the status bar and are retried.
- Surface Atlas – Attack Surface Mapper's log lines appear in Burp's **Extensions → Output/Errors** and contain no traffic.

## Frequently asked questions

New to Surface Atlas – Attack Surface Mapper? Here are answers to the questions people most often ask when they start using it.

### Getting started

**Which file do I download, and from where?**
Download the latest `Surface-Atlas-<version>.jar` (for example `Surface-Atlas-1.2.0.jar`) from the **Releases** page of
the GitHub repository (under **Assets**). This is the only file you need. The `.sha256` file next to it lets you check
the download wasn't damaged or altered: `shasum -a 256 Surface-Atlas-<version>.jar` should print the same value.

**Does it work in Burp Suite Community Edition?**
Yes. Everything works in Community except **AI analysis**, which needs Burp Suite Professional with Burp AI. Burp's
**crawler** and **scanner** are also Professional features, so in Community you collect traffic by browsing the site
yourself through Burp.

**I installed it. Where is it?**
Look for the **Surface Atlas – Attack Surface Mapper** tab along the top of Burp, next to tabs like Proxy and Target. If it isn't there, open
**Extensions → Installed**, check Surface Atlas – Attack Surface Mapper is listed and ticked, and look at its **Errors** tab.

### If it isn't working

**Why is my map empty?**
Almost always because your target isn't in **Burp's target scope** yet. Surface Atlas – Attack Surface Mapper only records websites in scope, so it
never stores traffic from other sites you visit. In Burp, go to **Target → Site map**, right-click your target's host
and choose **Add to scope**, then browse the site again. Other possible reasons:
- capture is paused: the button shows **❚❚ Capture paused**; click it to resume;
- the traffic came from a Burp tool that isn't ticked under **Capture from Burp tools** in the capture settings
  (Burp **Settings → Extensions**; only **Proxy** and **Repeater** are ticked at first);
- the traffic was sent before Surface Atlas – Attack Surface Mapper was installed; see the next question.

**I browsed the site before installing Surface Atlas – Attack Surface Mapper. Is that traffic lost?**
No. Burp still has it. Live capture only sees traffic sent after Surface Atlas – Attack Surface Mapper is running; to bring in what Burp already
has, click **Import… → Burp history, site map and scanner issues**.

**Why does a request say "no response"?**
The server never finished replying. This is normal for live streams (for example, endpoints that push events
continuously) and for requests that timed out. Surface Atlas – Attack Surface Mapper shows this honestly instead of inventing a status code.

**Why are the AI options greyed out?**
In Burp Community this is expected: AI analysis needs Burp Suite Professional with Burp AI. Hover over a greyed-out
item to see the reason. In Professional, make sure AI is enabled for Surface Atlas – Attack Surface Mapper in Burp's **Extensions** settings.

**I closed Burp Community and my proxy history is gone. Did Surface Atlas – Attack Surface Mapper lose my data too?**
No. Burp Community doesn't save its own history when it closes, but Surface Atlas – Attack Surface Mapper keeps everything it has already recorded or
imported in its own project. Tip: if you want Surface Atlas – Attack Surface Mapper to have Burp's history, run **Import…** before closing Burp.

### Bringing in data

**How do I bring in the work I already did in Burp?**
Click **Import… → Burp history, site map and scanner issues**. A preview shows how much will be imported before anything
happens. It runs in the background, and you can cancel it.

**Will it import my scanner findings?**
Yes, in Burp Professional. Each scanner issue becomes a finding linked to its endpoint and marked *unverified*, so you
can confirm it yourself. Burp Community has no scanner, so there are no issues to import.

**Will importing twice create duplicates?**
No. Anything already in the project is skipped, so you can import again after doing more work in Burp.

**Does importing bring in websites outside my scope?**
Not by default. Only in-scope items are imported, so add your target to scope before importing.

### Organising your data

**How do I start over, or remove something I imported?**
Create a new project: **Projects… → New…**. It starts empty, and new traffic goes into it from then on. The old project
is kept, so you can go back to it, back it up (**Back up…**) or remove it (**Delete…**, which asks you to type its name
to confirm).

**Can I keep separate projects for different targets or clients?**
Yes, and this is recommended: one project per assessment. Switch between them with **Projects…**. Each project is a
separate file, so data never mixes.

**How do I capture only a fresh crawl, without my old scans or attack traffic?** *(Burp Professional)*
1. Create a new project: **Projects… → New…**.
2. In the capture settings (Burp **Settings → Extensions**), under **Capture from Burp tools**, tick **Scanner** (Burp
   sends crawler traffic under its Scanner tool), untick **Proxy** if you don't want your own browsing included, and
   press **Apply**.
3. Make sure your target is in Burp's scope.
4. In Burp, choose **New scan** and the scan type **Crawl**: not "Crawl and audit" (which sends attack payloads) and not
   "New live task".
5. Don't use **Import…**. That is what would bring in your old scans.
6. When the crawl finishes, untick **Scanner** again and press **Apply**, so later audit scans don't flow into this
   project.

Tip: set up Surface Atlas – Attack Surface Mapper **before** you start the scan. If you start a scan first and then pause it, resuming won't resend
the requests already made; use **Scan again** to start from the beginning.

### Safety and your data

**Will Surface Atlas – Attack Surface Mapper attack my target or send requests to it?**
No. It only watches traffic that passes through Burp and reads what Burp has already stored. It never sends, repeats,
changes or scans anything. The only thing it ever sends is an AI analysis, and only after you've seen exactly what
will be sent and pressed **Send**. In Burp Professional it also adds a passive check to Burp's scanner; that check
only reads the messages Burp is already auditing and sends nothing either.

**In Burp Professional, why do some observations also appear as Burp scanner issues?**
Some of the Security tab's configuration observations overlap with what Burp's scanner reports: cookie attributes,
missing security headers, CORS, error and version disclosure, secrets in URLs, cleartext credentials and cacheable
sensitive responses. In Professional, Surface Atlas – Attack Surface Mapper reports these as Burp scanner issues too (in **Dashboard** and
**Target → Issues**) whenever Burp passively audits the traffic, for example during a scan or a live audit task. Burp
Community has no scanner, so there they appear only in the Security tab.

**Where is my data stored?**
On your own computer, in the `.surface-atlas` folder in your home folder. Each project is a local database that only your
user account can open. Nothing is uploaded, and there is no telemetry.

**Are passwords, tokens and cookies saved?**
The full requests and responses you capture are kept in your local project as evidence, just as Burp keeps them, so
treat project files as sensitive. Secret values are kept out of everything else: endpoint summaries, the Security tab,
exports and reports. Exports are redacted by default, and turning that off asks for confirmation. Surface Atlas – Attack Surface Mapper does not
encrypt project files, so keep them on an encrypted disk if you need that.

### Using Surface Atlas – Attack Surface Mapper

**How do I see the request and response for an endpoint?**
Click the endpoint on the map, then open the **Evidence** tab in the inspector on the right. It uses Burp's own request
and response viewers.

**How do I know what I haven't tested yet?**
Mark your progress in the endpoint's **Tests** tab (for example *Pass / tested*, *Fail / confirmed finding* or
*Not applicable*). The **Coverage** view then shows, as a heatmap, which endpoints and folders still need work. The
**Threat model** view lists every suggested test idea across the site.

**How do I test as different users, for example admin and a normal user?**
Choose **Assess ▾ → Acting as role…** and pick the role you're logged in as, then browse. Switch the role, log in as
the other user and browse again. The **Access matrix** view then shows what each role could reach.

**How do I record a user journey, such as checkout?**
Choose **Assess ▾ → Record workflow…**, give it a name, and go through the journey in the browser. When you're done,
choose **Assess ▾ → Stop recording**. You can view it in the **Workflow** and **Sequence** views.

**How do I make a report I can share?**
Click **Export…** and choose **HTML report** (or CSV, JSON and others). Secrets are redacted by default, so the report is
safe to share once you've reviewed it.

### Understanding the screen

**What do "observed", "referenced" and "declared" mean?**
- **Observed:** a request was actually sent to it and seen by Burp.
- **Referenced:** it was found as a link or file in a page, but never requested yet.
- **Declared:** it came from an imported file, such as an API specification, but hasn't been requested yet.

**What's the difference between a test idea and a finding?**
A **test idea** is a suggestion of what to try, based on what the traffic shows; it is not proof of a problem. A
**finding** is an issue you (or Burp's scanner) recorded. You can turn a test idea into a finding from the **Security**
tab once you've confirmed it.

**What do the numbers in the status bar mean?**
- **Endpoints:** endpoints seen in real traffic.
- **Referenced:** endpoints only seen as links.
- **Origins:** websites (host and port) in the project.
- **Functions:** functional groups, such as login or admin.
- **Coverage:** how much of your checklist is done.
- **Open findings:** findings not yet closed.
- **Capture:** whether capture is live or paused; hover over it for details.

### Removing it

**How do I remove Surface Atlas – Attack Surface Mapper and its data?**
In Burp, open **Extensions → Installed**, select Surface Atlas – Attack Surface Mapper and click **Remove**. Your projects stay in the `.surface-atlas`
folder in your home folder, so they're there if you install it again. Delete that folder to remove all its data
permanently.
