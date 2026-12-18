# Privacy and security

## What Surface Atlas – Attack Surface Mapper does and does not do
- **Passive.** The HTTP handler returns every request and response unchanged. Surface Atlas – Attack Surface Mapper never intercepts, rewrites,
  replays, scans or sends traffic. "Send to Repeater/Intruder" happens only when you click it.
- **No network access of its own.** Surface Atlas – Attack Surface Mapper makes no outbound requests on its own, has no telemetry, update checks or
  advertising, and loads no remote code or resources. The one exception is AI analysis (below), which happens only when
  you press **Send**.
  - Imported files are treated as untrusted data.
  - URLs, remote `$ref`s and nested sitemaps inside them are recorded, never fetched.
  - The HTML report carries a Content-Security-Policy that blocks all network access.
- **Scope by default.** Live capture and imports follow Burp's target scope (or your domain list), and the tools you
  select. Surface Atlas – Attack Surface Mapper never silently captures all traffic. You pause capture with one click.

## AI analysis
- **Nothing is sent automatically.** Every AI request starts from a menu and opens a preview that shows the exact text
  that will be sent. Nothing leaves Burp until you press **Send**. There is no background or bulk sending.
- **Redacted by default.** The request and response go through the same redaction as exports: cookie values,
  Authorization and API-key headers, tokens, JWTs, passwords and similar fields are replaced with `[redacted]`. Turning
  redaction off needs an explicit confirmation, and the saved analysis records that it was sent unredacted.
- **Bodies are capped** at 32 KB each. Binary bodies are never sent.
- **Only in-scope endpoints** can be sent.
- **Where it goes.**
  - *Burp AI* (Burp Suite Professional) uses PortSwigger's AI service and your AI credits.

  Burp AI is the only provider; this extension contacts no other AI service.
  All AI traffic goes through Burp's networking, so Burp's upstream proxy and TLS settings apply. It is never captured
  into a project, even with Extensions capture on.
- **Untrusted input.** Captured content is wrapped as untrusted data, and the model is told never to follow
  instructions found inside it. Model output is shown as plain text, never as HTML, and is labelled
  *AI output – unverified*.
- **What is stored.**
  - In the project, each analysis keeps the provider, prompt name, size, a SHA-256 of the prompt, the redaction flag,
    and the answer or error. The prompt text itself is not stored.
  - Burp's extension output gets an audit line for every request, with no content.
  - Exports include analyses only when notes are included, and redacted exports redact them as well.

## Where data is stored
- `~/.surface-atlas/projects/<name-id>/project.db` (SQLite, WAL). The folder is owner-only (0700) and the files 0600 where the
  OS supports POSIX permissions.
- **Not encrypted.** Surface Atlas – Attack Surface Mapper does not encrypt data at rest. Rely on full-disk encryption and your OS account, and treat
  project folders as confidential assessment data.
- Evidence (HTTP messages) is stored gzip-compressed, with configurable size caps. Nothing expires automatically.
  **Projects → Storage…** strips bodies from older repeats on request. Delete or back up the project when the
  engagement ends.
- Preferences (window geometry, theme, last project) are stored through Burp's preferences or a local file. They contain
  no traffic.

## Secrets
- **Sensitive values are never sampled.** Parameter values whose names look sensitive are never stored as examples.
  Examples include passwords, tokens, session ids, CSRF tokens, API keys, `code`/`state`/`access_token` and SAML
  messages.
- **Security observations keep no secrets.** Per endpoint, Surface Atlas – Attack Surface Mapper stores credential *kinds and names* (for example
  "Cookie: sid", "Bearer"), JWT algorithms and claim names, cookie flags, and security-header values passed through
  redaction. It never stores cookie, token or password values.
- **URLs are masked.** Endpoint examples and redirect/link evidence text are stored with sensitive query values replaced
  by `[redacted]`.
- **Raw messages are not redacted locally.** The raw HTTP messages kept as evidence are stored as Burp gave them, so
  they may contain credentials, exactly like Burp's own project file.
- **Logs** contain counts and errors, never message contents.

## Exports
Redaction is **on by default** for every export format. It replaces or removes the following:
- `Authorization`, `Proxy-Authorization`, API-key and token headers.
- All cookie values; `Set-Cookie` values. Attributes are kept.
- Sensitive query, form and multipart values; JSON values under sensitive keys at any depth, including GraphQL
  variables; HTML password/hidden/CSRF input values.
- Token-shaped values under any name: JWTs, Bearer/Basic credentials, AWS access key ids, GitHub and Slack tokens,
  private keys.
- Secrets in free text: notes, evidence text, imported issue details.
- Binary bodies.

The export dialog reports how many values were redacted. A full-fidelity export needs you to untick redaction and
confirm a warning. Redaction is pattern-based and conservative, not a guarantee: review exports before sharing them.

## Handling untrusted input
- **XML** (Burp XML, sitemap) is parsed with DTD processing disabled. Inline DOCTYPEs are skipped, and no external or
  internal entity is expanded.
- **YAML** is parsed with alias, nesting-depth and size limits.
- **JSON** (HAR, exports) is parsed with Jackson stream limits.
- **Bundles** are read in memory and never extracted to disk. Surface Atlas – Attack Surface Mapper rejects:
  - path traversal and absolute names;
  - too many entries;
  - oversized entries, counted while inflating;
  - suspicious compression ratios;
  - checksum mismatches against the manifest.
- **Text exports** escape every value for their format:
  - CSV: formula-injection guard.
  - XML/SVG/GraphML/HTML: XML escaping, with illegal characters dropped.
  - DOT and Mermaid: escaped strings and synthetic node ids.
  - HTML: JSON embedded safely and inserted with `textContent`.
