package io.attacksurfacemapper.security;

import io.attacksurfacemapper.domain.ParamLocation;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.ParamStats;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.model.SecurityFacts;
import io.attacksurfacemapper.security.Scenario.Confidence;
import io.attacksurfacemapper.security.Scenario.Owasp;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Offline rules that turn what was observed about an endpoint into test ideas, mapped to the OWASP Top 10 (2021) and
 * the OWASP API Security Top 10 (2023). Rules only read the model; nothing is sent to the target.
 * Call under the model read lock.
 */
public final class ScenarioEngine {
    public record Rule(String id, String title, Owasp owasp, String api, String categoryId) {}

    public static final List<Rule> RULES = List.of(
            new Rule("bola", "Object-level authorization (IDOR / BOLA)", Owasp.A01, "API1:2023 Broken Object Level Authorization", "authz"),
            new Rule("bfla", "Function-level authorization (privileged function)", Owasp.A01, "API5:2023 Broken Function Level Authorization", "authz"),
            new Rule("role-diff", "Roles see different results", Owasp.A01, "API5:2023 Broken Function Level Authorization", "authz"),
            new Rule("unauth-access", "Reachable without credentials", Owasp.A01, "API2:2023 Broken Authentication", "authz"),
            new Rule("method-tamper", "HTTP method tampering", Owasp.A01, "API5:2023 Broken Function Level Authorization", "authz"),
            new Rule("mass-assignment", "Mass assignment / property-level authorization", Owasp.A01, "API3:2023 Broken Object Property Level Authorization", "api"),
            new Rule("excessive-data", "Excessive data exposure", Owasp.A01, "API3:2023 Broken Object Property Level Authorization", "api"),
            new Rule("injection", "Injection (SQL / NoSQL / template)", Owasp.A03, null, "input"),
            new Rule("os-command", "OS command injection", Owasp.A03, null, "input"),
            new Rule("xss-reflected", "Reflected input (XSS candidate)", Owasp.A03, null, "xss"),
            new Rule("path-traversal", "Path traversal / file access", Owasp.A01, null, "files"),
            new Rule("file-upload", "Unrestricted file upload", Owasp.A04, null, "files"),
            new Rule("open-redirect", "Open redirect", Owasp.A01, null, "ssrf"),
            new Rule("ssrf", "Server-side request forgery", Owasp.A10, "API7:2023 Server Side Request Forgery", "ssrf"),
            new Rule("csrf", "Cross-site request forgery", Owasp.A01, null, "session"),
            new Rule("cors", "CORS trusts arbitrary origins", Owasp.A05, "API8:2023 Security Misconfiguration", "config"),
            new Rule("auth-abuse", "Brute force, enumeration and rate limiting", Owasp.A07, "API2:2023 Broken Authentication", "rate"),
            new Rule("jwt", "JWT handling", Owasp.A07, "API2:2023 Broken Authentication", "session"),
            new Rule("cookie-flags", "Session cookie attributes", Owasp.A05, "API8:2023 Security Misconfiguration", "session"),
            new Rule("security-headers", "Missing browser security headers", Owasp.A05, "API8:2023 Security Misconfiguration", "config"),
            new Rule("error-disclosure", "Verbose errors / stack traces", Owasp.A05, "API8:2023 Security Misconfiguration", "config"),
            new Rule("version-disclosure", "Software version disclosure", Owasp.A06, "API8:2023 Security Misconfiguration", "config"),
            new Rule("secret-in-url", "Sensitive data in the URL", Owasp.A02, null, "crypto"),
            new Rule("cleartext", "Credentials over cleartext HTTP", Owasp.A02, "API8:2023 Security Misconfiguration", "crypto"),
            new Rule("cache-sensitive", "Sensitive response may be cached", Owasp.A05, "API8:2023 Security Misconfiguration", "crypto"),
            new Rule("graphql", "GraphQL attack surface", Owasp.A05, "API4:2023 Unrestricted Resource Consumption", "api"),
            new Rule("business-flow", "Sensitive business flow", Owasp.A04, "API6:2023 Unrestricted Access to Sensitive Business Flows", "logic"));

    private static final Pattern ID_PARAM = Pattern.compile("(?i)(^|[_.-])(id|uuid|guid|uid|pk|key|number|no|num)$|^(user|account|order|customer|invoice|document|file|tenant|org|team|project|room|item)[_-]?(id|uuid|no)$|Id$");
    private static final Pattern ID_SEGMENT = Pattern.compile("\\{(id|uuid|hash|num|n|int)[^}]*}");
    private static final Pattern PRIVILEGED_PATH = Pattern.compile("(?i)/(admin|administrator|manage|management|internal|debug|actuator|console|staff|superuser|root|ops|system|config|settings/global|backoffice|moderat)");
    private static final Pattern SENSITIVE_PATH = Pattern.compile("(?i)/(account|profile|user|users|me|admin|settings|billing|payment|order|orders|invoice|wallet|customer|private|export|report)");
    private static final Pattern INJECTION_PARAM = Pattern.compile("(?i)^(q|query|search|s|keyword|term|filter|where|sort|sortby|sort_by|order|orderby|order_by|column|col|field|fields|group|groupby|select|lang|template|tpl|view|xpath|ldap|expr|expression|name|username|email|id)$");
    private static final Pattern COMMAND_PARAM = Pattern.compile("(?i)^(cmd|command|exec|execute|run|shell|ping|host|hostname|ip|addr|address|domain|daemon|process|arg|args|cli)$");
    private static final Pattern FILE_PARAM = Pattern.compile("(?i)^(file|filename|file_name|filepath|path|dir|directory|folder|document|doc|download|attachment|page|include|template|img|image|load|read|resource|report)$");
    private static final Pattern REDIRECT_PARAM = Pattern.compile("(?i)^(redirect|redirect_uri|redirect_url|redirecturl|return|returnto|return_to|returnurl|return_url|next|continue|dest|destination|goto|go|target|forward|out|exit|back|rurl|r)$");
    private static final Pattern SSRF_PARAM = Pattern.compile("(?i)^(url|uri|link|href|src|source|feed|webhook|webhook_url|callback|callback_url|endpoint|host|proxy|fetch|image_url|imageurl|avatar_url|icon_url|site|domain|server|remote|import_url)$");
    private static final Pattern AUTH_PATH = Pattern.compile("(?i)(login|log-in|signin|sign-in|authenticate|auth/|/auth$|token|session|password|passwd|reset|forgot|recover|otp|mfa|2fa|verify|register|signup|sign-up|invite)");
    private static final Pattern BUSINESS_PATH = Pattern.compile("(?i)(checkout|payment|pay|purchase|order|cart|basket|coupon|voucher|discount|promo|transfer|withdraw|deposit|refund|redeem|gift|booking|reserve|vote|like|rating|subscribe|quantity|price)");
    private static final Pattern MASS_FIELD = Pattern.compile("(?i)^(role|roles|is_?admin|admin|is_?staff|permissions?|scope|scopes|group|groups|owner|owner_?id|user_?id|account_?id|tenant_?id|status|state|verified|is_?verified|approved|balance|credit|credits|price|amount|discount|plan|tier|level)$");
    private static final Pattern EXCESSIVE_FIELD = Pattern.compile("(?i)(password|passwd|pwd_?hash|hash|salt|secret|api_?key|private_?key|token|ssn|social_?security|credit_?card|card_?number|cvv|iban|dob|date_?of_?birth|internal|is_?admin)");
    private static final Pattern VERSION = Pattern.compile("\\d+\\.\\d+");

    private ScenarioEngine() {}

    /**
     * Project-wide facts the rules need (methods per route, origins that use authentication), computed once so
     * evaluating every endpoint stays linear. Build under the model read lock.
     */
    public static final class Context {
        final java.util.Map<String, Set<String>> methodsByRoute = new java.util.HashMap<>();
        final Set<io.attacksurfacemapper.domain.Origin> authOrigins = new java.util.HashSet<>();

        public static Context of(ProjectModel m) {
            Context c = new Context();
            for (Endpoint o : m.endpoints()) {
                c.methodsByRoute.computeIfAbsent(o.origin().label() + " " + o.template(), k -> new TreeSet<>()).add(o.method());
                if (o.security().requestsWithCredentials() > 0) c.authOrigins.add(o.origin());
            }
            return c;
        }
    }

    /** All scenarios for one endpoint (dismissed ones included; callers filter with the annotation). */
    public static List<Scenario> evaluate(ProjectModel m, Endpoint e) {
        return evaluate(m, e, Context.of(m));
    }

    public static List<Scenario> evaluate(ProjectModel m, Endpoint e, Context ctx) {
        List<Scenario> out = new ArrayList<>();
        if (e.resourceKind().isStatic()) return out;
        SecurityFacts f = e.security();
        String path = e.template().toLowerCase(Locale.ROOT);
        boolean https = "https".equalsIgnoreCase(e.origin().scheme());
        boolean html = e.contentTypes().stream().anyMatch(c -> c.contains("html"));
        boolean changing = e.stateChanging();
        boolean cookieAuth = f.credentials().stream().anyMatch(c -> c.startsWith("Cookie: "));
        boolean headerAuth = f.credentials().stream().anyMatch(c -> !c.startsWith("Cookie: "));
        boolean authenticated = f.requestsWithCredentials() > 0;
        List<ParamStats> params = e.params().stream().sorted(java.util.Comparator.comparing(ParamStats::key)).toList(); // stable across reloads
        List<ParamStats> inputs = params.stream().filter(p -> p.location() != ParamLocation.HEADER && p.location() != ParamLocation.COOKIE).toList();
        Set<String> fields = e.responseFields();

        // ------------------------------------------------------------------ access control
        List<String> idEv = new ArrayList<>();
        if (ID_SEGMENT.matcher(e.template()).find()) idEv.add("Path carries an object identifier: " + e.template());
        inputs.stream().filter(p -> p.location() != ParamLocation.PATH && ID_PARAM.matcher(leaf(p.name())).find())
                .limit(5).forEach(p -> idEv.add(p.location().label() + " parameter looks like an object id: " + p.name()));
        if (!idEv.isEmpty()) {
            Confidence c = authenticated || e.roles().size() > 1 ? Confidence.MEDIUM : Confidence.LOW;
            if (authenticated && e.roles().size() > 1) c = Confidence.HIGH;
            if (authenticated) idEv.add("Requests carry user credentials (" + String.join(", ", f.credentials()) + ")");
            add(out, e, "bola", c, idEv, List.of(
                    "As user A, note an object id; as user B, request the same id and compare the response.",
                    "Try sequential, neighbouring and other-tenant ids; try ids in every location (path, query, body, header).",
                    "Check list/search endpoints for objects that belong to other users.",
                    "Repeat for read, update and delete methods on the same object."));
        }

        boolean privileged = PRIVILEGED_PATH.matcher(path).find();
        if (privileged) {
            List<String> ev = new ArrayList<>(List.of("Path looks like a privileged function: " + e.displayPath()));
            Confidence c = Confidence.MEDIUM;
            if (f.unauthenticatedSuccess() > 0) {
                ev.add(f.unauthenticatedSuccess() + " successful response(s) to requests without credentials");
                c = Confidence.HIGH;
            }
            add(out, e, "bfla", c, ev, List.of(
                    "Call the function as a low-privileged user and without credentials.",
                    "Change the HTTP method (GET↔POST, PUT, DELETE) and the path casing/encoding (/ADMIN, /admin/, /admin;/, /%61dmin).",
                    "Look for the same function under other API versions or prefixes (/v1, /internal, /api/admin)."));
        }

        List<String> diff = roleDifferences(m, e);
        if (!diff.isEmpty()) {
            add(out, e, "role-diff", Confidence.HIGH, diff, List.of(
                    "Confirm the lower-privileged role is denied for every method and parameter variant, not just the one observed.",
                    "Replay the privileged role's request with the other role's session; compare body, not only the status.",
                    "If a role got 200 with a login or error page, check what it actually returned."));
        }

        boolean sensitiveFields = fields.stream().anyMatch(x -> EXCESSIVE_FIELD.matcher(leaf(x)).find() || x.toLowerCase(Locale.ROOT).contains("email"));
        // Only meaningful when the application is known to use authentication somewhere; otherwise every page would match.
        boolean appUsesAuth = f.requestsWithCredentials() > 0 || ctx.authOrigins.contains(e.origin());
        if (f.unauthenticatedSuccess() > 0 && appUsesAuth && (SENSITIVE_PATH.matcher(path).find() || sensitiveFields || f.mixedAuthentication())) {
            List<String> ev = new ArrayList<>();
            ev.add(f.unauthenticatedSuccess() + " successful response(s) to requests without any credentials");
            if (f.mixedAuthentication()) ev.add("Other requests to this endpoint did carry credentials");
            if (sensitiveFields) ev.add("Response contains user or sensitive fields");
            add(out, e, "unauth-access", f.mixedAuthentication() || sensitiveFields ? Confidence.HIGH : Confidence.MEDIUM, ev, List.of(
                    "Repeat the authenticated request with the session cookie / Authorization header removed.",
                    "Compare the unauthenticated response with the authenticated one: same data means missing authentication.",
                    "Check whether caching or a gateway serves the data without credentials."));
        }

        Set<String> siblings = ctx.methodsByRoute.getOrDefault(e.origin().label() + " " + e.template(), Set.of(e.method()));
        if (ID_SEGMENT.matcher(e.template()).find() || f.header("allow") || privileged) {
            List<String> ev = new ArrayList<>();
            ev.add("Methods observed on " + e.origin().label() + e.displayPath() + ": " + String.join(", ", siblings));
            if (f.header("allow")) ev.add("Allow header: " + f.headerValues().get("allow"));
            Set<String> untried = new TreeSet<>(Set.of("GET", "POST", "PUT", "PATCH", "DELETE"));
            untried.removeAll(siblings);
            if (!untried.isEmpty()) {
                ev.add("Not observed: " + String.join(", ", untried));
                add(out, e, "method-tamper", Confidence.LOW, ev, List.of(
                        "Send the unobserved methods (" + String.join(", ", untried) + ") with the same path and credentials.",
                        "Try X-HTTP-Method-Override / _method overrides on POST.",
                        "Check that each method enforces the same authorization as the observed one."));
            }
        }

        if (changing) {
            List<String> ev = new ArrayList<>();
            List<ParamStats> bodyParams = inputs.stream().filter(p -> p.location() == ParamLocation.JSON || p.location() == ParamLocation.FORM
                    || p.location() == ParamLocation.MULTIPART).toList();
            if (bodyParams.size() >= 2) ev.add(bodyParams.size() + " body properties accepted (" + bodyParams.stream().limit(6).map(ParamStats::name).collect(Collectors.joining(", ")) + ")");
            Set<String> sent = bodyParams.stream().map(p -> leaf(p.name()).toLowerCase(Locale.ROOT)).collect(Collectors.toSet());
            List<String> extra = fields.stream().map(ScenarioEngine::leaf).filter(x -> MASS_FIELD.matcher(x).matches())
                    .filter(x -> !sent.contains(x.toLowerCase(Locale.ROOT))).distinct().limit(6).toList();
            if (!extra.isEmpty()) ev.add("Response has properties the request did not send: " + String.join(", ", extra));
            if (!ev.isEmpty()) {
                add(out, e, "mass-assignment", extra.isEmpty() ? Confidence.LOW : Confidence.MEDIUM, ev, List.of(
                        "Add properties from the response (role, isAdmin, owner/userId, status, price, balance) to the request body.",
                        "Try nested objects and arrays for the same names; check whether the stored object changed.",
                        "Repeat with a low-privileged user."));
            }
        }

        List<String> exposed = fields.stream().filter(x -> EXCESSIVE_FIELD.matcher(leaf(x)).find()).limit(8).toList();
        if (!exposed.isEmpty()) {
            add(out, e, "excessive-data", Confidence.MEDIUM, List.of("Response properties: " + String.join(", ", exposed)), List.of(
                    "Check whether these properties are needed by the client or leak internal or secret data.",
                    "Compare what different roles receive; check list endpoints that may return the same objects."));
        }

        // ------------------------------------------------------------------ injection and input handling
        List<String> inj = inputs.stream().filter(p -> INJECTION_PARAM.matcher(leaf(p.name())).matches() || p.types().contains("string") && p.location() != ParamLocation.PATH)
                .limit(6).map(p -> p.location().label() + ": " + p.name()).toList();
        boolean sqlError = f.errorSignatures().contains("SQL error");
        if (!inj.isEmpty() || sqlError) {
            List<String> ev = new ArrayList<>();
            if (!inj.isEmpty()) ev.add("User-controlled inputs: " + String.join(", ", inj));
            if (sqlError) ev.add("A database error message was observed in a response");
            boolean jsonBody = inputs.stream().anyMatch(p -> p.location() == ParamLocation.JSON);
            if (jsonBody) ev.add("JSON body: also try NoSQL operator injection ({\"$ne\": null}, {\"$gt\": \"\"})");
            boolean named = inputs.stream().anyMatch(p -> INJECTION_PARAM.matcher(leaf(p.name())).matches());
            add(out, e, "injection", sqlError ? Confidence.HIGH : named ? Confidence.MEDIUM : Confidence.LOW, ev, List.of(
                    "Send a single quote, a double quote and a backslash; compare status, length and errors with the baseline.",
                    "Try boolean pairs (' AND '1'='1 / ' AND '1'='2) and time delays for blind cases.",
                    "For sort/order/column parameters try column names and expressions, not just quotes.",
                    "Try template syntax ({{7*7}}, ${7*7}, <%= 7*7 %>) where text is rendered back."));
        }

        List<String> cmd = inputs.stream().filter(p -> COMMAND_PARAM.matcher(leaf(p.name())).matches()).limit(5).map(p -> p.location().label() + ": " + p.name()).toList();
        if (!cmd.isEmpty()) {
            add(out, e, "os-command", Confidence.MEDIUM, List.of("Parameters that may reach a shell or network tool: " + String.join(", ", cmd)), List.of(
                    "Append ;id, |id, `id`, $(id) and && sleep 5 to the value; compare responses and timing.",
                    "Use an out-of-band host you control (Burp Collaborator) to detect blind execution."));
        }

        if (!f.reflectedParams().isEmpty()) {
            add(out, e, "xss-reflected", html ? Confidence.HIGH : Confidence.LOW,
                    List.of("Request values echoed in the response: " + String.join(", ", f.reflectedParams()),
                            html ? "Response is HTML" : "Response is not HTML (check how a client renders it)"), List.of(
                            "Send a unique marker with <\"'> and see how each character is encoded in the response context.",
                            "Try context-specific payloads (HTML body, attribute, JavaScript string, URL).",
                            "Check whether the value is stored and shown elsewhere (stored XSS)."));
        }

        List<String> filesP = inputs.stream().filter(p -> FILE_PARAM.matcher(leaf(p.name())).matches()).limit(5).map(p -> p.location().label() + ": " + p.name()).toList();
        if (!filesP.isEmpty() || path.matches(".*/(download|file|files|attachment|export|static/get).*")) {
            List<String> ev = new ArrayList<>();
            if (!filesP.isEmpty()) ev.add("File or path parameters: " + String.join(", ", filesP));
            else ev.add("Path suggests file access: " + e.displayPath());
            add(out, e, "path-traversal", filesP.isEmpty() ? Confidence.LOW : Confidence.MEDIUM, ev, List.of(
                    "Try ../ sequences, encoded variants (%2e%2e%2f, ..%2f, ....//) and absolute paths.",
                    "Request other users' files by name or id.",
                    "Check for local file inclusion where the value selects a template or page."));
        }

        if (f.requestContentTypes().stream().anyMatch(c -> c.contains("multipart"))) {
            add(out, e, "file-upload", Confidence.MEDIUM, List.of("Multipart requests observed"), List.of(
                    "Upload files with dangerous extensions, double extensions and wrong content types.",
                    "Upload SVG/HTML with script, oversized files and archives; check where uploads are served from.",
                    "Check filename handling for path traversal and overwrites."));
        }

        List<String> redirect = inputs.stream().filter(p -> REDIRECT_PARAM.matcher(leaf(p.name())).matches()).limit(4).map(p -> p.location().label() + ": " + p.name()).toList();
        boolean redirects = e.statusCounts().keySet().stream().anyMatch(s -> s >= 300 && s < 400);
        if (!redirect.isEmpty()) {
            List<String> ev = new ArrayList<>(List.of("Redirect-style parameters: " + String.join(", ", redirect)));
            if (redirects) ev.add("Endpoint answered with 3xx redirects");
            add(out, e, "open-redirect", redirects ? Confidence.MEDIUM : Confidence.LOW, ev, List.of(
                    "Set the parameter to an external host, //host, /\\host, https:host and encoded variants.",
                    "In OAuth flows, check redirect_uri validation and token leakage to the target."));
        }

        List<String> ssrf = inputs.stream().filter(p -> SSRF_PARAM.matcher(leaf(p.name())).matches()
                        || p.samples().stream().anyMatch(s -> s.startsWith("http://") || s.startsWith("https://")))
                .filter(p -> !REDIRECT_PARAM.matcher(leaf(p.name())).matches()).limit(4).map(p -> p.location().label() + ": " + p.name()).toList();
        if (!ssrf.isEmpty()) {
            add(out, e, "ssrf", changing ? Confidence.MEDIUM : Confidence.LOW, List.of("Parameters that carry URLs or hosts: " + String.join(", ", ssrf)), List.of(
                    "Point the value at a Burp Collaborator host to see whether the server fetches it.",
                    "Try internal addresses (127.0.0.1, 169.254.169.254, internal hostnames) and alternative encodings.",
                    "Check redirects followed by the fetcher and non-HTTP schemes (file:, gopher:)."));
        }

        if (changing && cookieAuth && !headerAuth) {
            List<String> ev = new ArrayList<>(List.of("State-changing " + e.method() + " authenticated by cookie (" + cookieNames(f) + ")"));
            boolean strictCookies = !f.setCookies().isEmpty() && f.setCookies().values().stream().filter(SecurityFacts.CookieFlags::sessionLike)
                    .allMatch(c -> c.sameSite() != null && !c.sameSite().equalsIgnoreCase("none"));
            Confidence c = Confidence.MEDIUM;
            if (f.csrfToken()) {
                ev.add("A CSRF token was seen — test whether it is actually validated");
                c = Confidence.LOW;
            } else ev.add("No CSRF token observed in requests or forms");
            if (strictCookies) {
                ev.add("Session cookies set with SameSite Lax/Strict (reduces but does not remove the risk)");
                c = Confidence.LOW;
            }
            boolean simpleBody = f.requestContentTypes().isEmpty() || f.requestContentTypes().stream()
                    .anyMatch(t -> t.contains("x-www-form-urlencoded") || t.contains("multipart") || t.contains("text/plain"));
            if (!f.csrfToken() && !strictCookies && simpleBody) c = Confidence.HIGH;
            add(out, e, "csrf", c, ev, List.of(
                    "Remove the token, send an empty or another user's token, and change the method to GET.",
                    "Build a cross-site HTML form for the request and submit it from another origin.",
                    "For JSON bodies, try text/plain or form encodings the server still accepts."));
        }

        if (f.corsOriginReflected() || "*".equals(f.headerValues().get("access-control-allow-origin")) && authenticated) {
            boolean creds = "true".equalsIgnoreCase(String.valueOf(f.headerValues().get("access-control-allow-credentials")).strip());
            List<String> ev = new ArrayList<>();
            if (f.corsOriginReflected()) ev.add("Access-Control-Allow-Origin echoed the request's Origin");
            else ev.add("Access-Control-Allow-Origin: * on an authenticated endpoint");
            if (creds) ev.add("Access-Control-Allow-Credentials: true");
            add(out, e, "cors", f.corsOriginReflected() && creds ? Confidence.HIGH : Confidence.MEDIUM, ev, List.of(
                    "Send Origin: https://attacker.example, Origin: null and lookalike origins; check what is echoed.",
                    "If credentials are allowed, read an authenticated response cross-origin from a test page."));
        }

        // ------------------------------------------------------------------ authentication and sessions
        if (AUTH_PATH.matcher(path).find() && (changing || f.issuesTokens())) {
            List<String> ev = new ArrayList<>(List.of("Authentication-related endpoint: " + e.method() + " " + e.displayPath()));
            if (f.issuesTokens()) ev.add("Endpoint issues session cookies or tokens");
            add(out, e, "auth-abuse", Confidence.MEDIUM, ev, List.of(
                    "Send repeated wrong credentials / codes and check for lockout, throttling or CAPTCHA.",
                    "Compare responses for existing vs non-existing users (status, body, timing) for enumeration.",
                    "Check password reset and OTP flows for reuse, expiry and brute-forceable codes."));
        }

        if (!f.jwts().isEmpty()) {
            List<String> ev = new ArrayList<>();
            Confidence c = Confidence.LOW;
            for (Map.Entry<String, SecurityFacts.JwtFacts> j : f.jwts().entrySet()) {
                SecurityFacts.JwtFacts t = j.getValue();
                ev.add(j.getKey() + ": alg " + t.alg() + (t.kid() ? ", kid header" : "") + (t.hasExp() ? "" : ", no exp claim")
                        + (t.maxLifetimeSeconds() != null ? ", lifetime " + human(t.maxLifetimeSeconds()) : ""));
                if ("none".equalsIgnoreCase(t.alg()) || !t.hasExp()) c = Confidence.HIGH;
                else if (JwtInspector.weakAlg(t.alg()) && c == Confidence.LOW) c = Confidence.MEDIUM;
                if (t.maxLifetimeSeconds() != null && t.maxLifetimeSeconds() > 86_400 && c == Confidence.LOW) c = Confidence.MEDIUM;
            }
            add(out, e, "jwt", c, ev, List.of(
                    "Change claims without re-signing; try alg none, removed signature and an HS256 token signed with the public key.",
                    "For HS* algorithms, test the secret against a wordlist offline.",
                    "Check expiry, logout invalidation and kid/jku/x5u header injection."));
        }

        List<String> weakCookies = new ArrayList<>();
        for (Map.Entry<String, SecurityFacts.CookieFlags> ck : f.setCookies().entrySet()) {
            SecurityFacts.CookieFlags fl = ck.getValue();
            if (!fl.sessionLike()) continue;
            List<String> miss = new ArrayList<>();
            if (!fl.secure()) miss.add("Secure");
            if (!fl.httpOnly()) miss.add("HttpOnly");
            if (fl.sameSite() == null) miss.add("SameSite");
            else if (fl.sameSite().equalsIgnoreCase("none")) miss.add("SameSite=None");
            if (!miss.isEmpty()) weakCookies.add(ck.getKey() + " missing " + String.join(", ", miss));
        }
        if (!weakCookies.isEmpty()) {
            add(out, e, "cookie-flags", weakCookies.stream().anyMatch(w -> w.contains("Secure") && https || w.contains("HttpOnly")) ? Confidence.MEDIUM : Confidence.LOW,
                    weakCookies, List.of(
                            "Confirm the cookie authenticates the user, then check whether script can read it (HttpOnly) and whether it is sent over HTTP (Secure).",
                            "Check session fixation: is the session id rotated at login?"));
        }

        // ------------------------------------------------------------------ configuration and exposure
        if (html && f.responses() > 0) {
            List<String> missing = new ArrayList<>();
            if (!f.header("content-security-policy")) missing.add("Content-Security-Policy");
            if (!f.header("x-frame-options") && !String.valueOf(f.headerValues().get("content-security-policy")).contains("frame-ancestors")) missing.add("X-Frame-Options / frame-ancestors");
            if (!f.header("x-content-type-options")) missing.add("X-Content-Type-Options");
            if (https && !f.header("strict-transport-security")) missing.add("Strict-Transport-Security");
            if (!missing.isEmpty()) {
                add(out, e, "security-headers", Confidence.LOW, List.of("HTML responses without: " + String.join(", ", missing)), List.of(
                        "Check whether the page can be framed (clickjacking) and whether missing CSP makes other XSS findings exploitable.",
                        "Usually a site-wide issue: report once per application, not per endpoint."));
            }
        }

        if (!f.errorSignatures().isEmpty()) {
            add(out, e, "error-disclosure", Confidence.HIGH, List.of("Error output observed: " + String.join(", ", f.errorSignatures())), List.of(
                    "Trigger errors with malformed input, wrong types and missing parameters; note what internals are revealed.",
                    "Use the revealed framework, paths or queries to guide injection testing."));
        }

        List<String> versions = new ArrayList<>();
        for (String h : List.of("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version")) {
            String v = f.headerValues().get(h);
            if (v != null && VERSION.matcher(v).find()) versions.add(h + ": " + v);
        }
        if (!versions.isEmpty()) {
            add(out, e, "version-disclosure", Confidence.LOW, versions, List.of(
                    "Look up known vulnerabilities for the disclosed versions.",
                    "Usually a site-wide issue: report once per application."));
        }

        List<String> urlSecrets = params.stream().filter(p -> p.location() == ParamLocation.QUERY && p.sensitive()).limit(5).map(ParamStats::name).toList();
        if (!urlSecrets.isEmpty()) {
            add(out, e, "secret-in-url", Confidence.MEDIUM, List.of("Sensitive query parameters: " + String.join(", ", urlSecrets)), List.of(
                    "URLs end up in logs, history, Referer headers and proxies: check whether the values are long-lived secrets.",
                    "Check whether the server also accepts them in a header or body."));
        }

        if (!https && (authenticated || f.issuesTokens() || AUTH_PATH.matcher(path).find())) {
            add(out, e, "cleartext", Confidence.HIGH, List.of("Plain HTTP origin " + e.origin().label() + " handles credentials or tokens"), List.of(
                    "Confirm whether the same function is reachable over HTTP in production and whether HSTS protects it.",
                    "Check whether session cookies lack the Secure flag."));
        }

        String cc = String.valueOf(f.headerValues().get("cache-control")).toLowerCase(Locale.ROOT);
        if ((authenticated || f.issuesTokens() || sensitiveFields) && f.responses() > 0 && !cc.contains("no-store") && !cc.contains("private")) {
            add(out, e, "cache-sensitive", Confidence.LOW, List.of(
                    "Authenticated or sensitive response with Cache-Control: " + (f.header("cache-control") ? f.headerValues().get("cache-control") : "(none)")), List.of(
                    "Check whether shared caches or CDNs store the response; try cache deception paths (/account.css).",
                    "Check the browser back-button after logout."));
        }

        if (e.operation() != null && "GRAPHQL".equals(e.operation().kind().name()) || path.contains("graphql")) {
            add(out, e, "graphql", Confidence.MEDIUM, List.of("GraphQL endpoint " + e.displayPath()), List.of(
                    "Send an introspection query and look for field suggestions when it is disabled.",
                    "Test query depth, aliases and batching for resource exhaustion and brute force.",
                    "Check authorization on every resolver and mutation, not only the endpoint."));
        }

        if (BUSINESS_PATH.matcher(path).find() && changing) {
            add(out, e, "business-flow", Confidence.LOW, List.of("Business operation: " + e.method() + " " + e.displayPath()), List.of(
                    "Send the request many times in parallel (race conditions, double spending).",
                    "Tamper with price, quantity, currency and coupon values; use negative and very large numbers.",
                    "Skip or reorder workflow steps."));
        }
        return out;
    }

    /** All scenarios in the project for counted (non-static) endpoints, minus dismissed ones unless asked. */
    public static List<Scenario> evaluateAll(ProjectModel m, boolean includeDismissed) {
        List<Scenario> out = new ArrayList<>();
        Context c = Context.of(m);
        for (Endpoint e : m.endpoints()) {
            Set<String> dismissed = m.annotation(e.id()).dismissed();
            for (Scenario s : evaluate(m, e, c)) if (includeDismissed || !dismissed.contains(s.ruleId())) out.add(s);
        }
        return out;
    }

    public static Rule rule(String id) {
        for (Rule r : RULES) if (r.id().equals(id)) return r;
        throw new IllegalArgumentException(id);
    }

    private static void add(List<Scenario> out, Endpoint e, String ruleId, Confidence c, List<String> evidence, List<String> steps) {
        Rule r = rule(ruleId);
        out.add(new Scenario(e.id(), r.id(), r.title(), r.owasp(), r.api(), c, r.categoryId(), evidence, steps));
    }

    private static List<String> roleDifferences(ProjectModel m, Endpoint e) {
        List<String> ev = new ArrayList<>();
        java.util.Map<String, String> classes = new java.util.TreeMap<>();
        for (String role : e.roles()) {
            Map<Integer, Long> st = e.roleStatus(role);
            if (st.isEmpty()) continue;
            Set<String> cls = new TreeSet<>();
            st.keySet().forEach(s -> cls.add(s < 0 ? "no response" : s / 100 + "xx"));
            String name = m.role(role) == null ? role : m.role(role).name();
            classes.put(name + (e.roleLoginLike(role) ? " (login-like page)" : ""), String.join("/", cls));
        }
        if (new TreeSet<>(classes.values()).size() > 1) classes.forEach((k, v) -> ev.add(k + ": " + v));
        return ev;
    }

    private static String cookieNames(SecurityFacts f) {
        return f.credentials().stream().filter(c -> c.startsWith("Cookie: ")).map(c -> c.substring(8)).collect(Collectors.joining(", "));
    }

    /** Last segment of a dotted/bracketed parameter path (user.address.id → id). */
    static String leaf(String name) {
        String n = name.replaceAll("\\[\\d*]", "");
        int i = Math.max(n.lastIndexOf('.'), n.lastIndexOf('/'));
        return i >= 0 ? n.substring(i + 1) : n;
    }

    static String human(long seconds) {
        if (seconds < 3600) return seconds / 60 + " min";
        if (seconds < 172_800) return seconds / 3600 + " h";
        return seconds / 86_400 + " days";
    }
}
