package io.attacksurfacemapper.security;

import com.fasterxml.jackson.databind.JsonNode;
import io.attacksurfacemapper.domain.Header;
import io.attacksurfacemapper.domain.HttpRecord;
import io.attacksurfacemapper.domain.Redaction;
import io.attacksurfacemapper.domain.RequestData;
import io.attacksurfacemapper.domain.ResponseData;
import io.attacksurfacemapper.domain.Sensitive;
import io.attacksurfacemapper.model.SecurityFacts;
import io.attacksurfacemapper.util.Json;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Derives {@link SecurityFacts} from observed exchanges. Pure and passive: it reads the record it is given and never
 * sends anything. Secret values are never copied out; only their kind and name.
 */
public final class SecurityObserver {
    /** Response headers whose presence or value matters for configuration scenarios. */
    public static final Set<String> TRACKED_HEADERS = Set.of("content-security-policy", "strict-transport-security",
            "x-content-type-options", "x-frame-options", "referrer-policy", "permissions-policy", "cache-control", "pragma",
            "access-control-allow-origin", "access-control-allow-credentials", "access-control-allow-methods", "server",
            "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "www-authenticate", "allow");

    private static final Set<String> SESSION_COOKIE_HINTS = Set.of("session", "sess", "sid", "jsessionid", "phpsessid",
            "asp.net_sessionid", "connect.sid", "auth", "token", "jwt", "remember", "login", "identity");
    private static final Pattern CSRF_NAME = Pattern.compile("(?i)(csrf|xsrf|authenticity_token|requestverificationtoken|__requestverificationtoken|anti[-_]?forgery|_token)");
    private static final Pattern CSRF_IN_HTML = Pattern.compile("(?i)<(input|meta)[^>]{0,300}(name|id)\\s*=\\s*[\"']?[^\"'>\\s]*(csrf|xsrf|authenticity_token|requestverificationtoken|_token)");
    private static final Pattern JWT = Pattern.compile("eyJ[A-Za-z0-9_-]{8,}\\.eyJ[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_-]*");
    private static final Pattern TOKEN_FIELD = Pattern.compile("(?i)\"(access_token|id_token|refresh_token|token|jwt|session_token|auth_token)\"\\s*:\\s*\"");
    private static final int MAX_SCAN = 512 * 1024;

    private static final Map<String, Pattern> ERRORS = new LinkedHashMap<>();

    static {
        ERRORS.put("Java stack trace", Pattern.compile("(?m)^\\s*at [a-zA-Z_$][\\w$.]+\\([\\w$]+\\.java:\\d+\\)|java\\.lang\\.[A-Za-z]+(Exception|Error)"));
        ERRORS.put(".NET exception", Pattern.compile("System\\.[A-Za-z.]+Exception|Server Error in '/' Application|at [\\w.]+\\(\\) in [^\\n]+\\.cs:line \\d+"));
        ERRORS.put("Python traceback", Pattern.compile("Traceback \\(most recent call last\\)"));
        ERRORS.put("PHP error", Pattern.compile("(?i)(Fatal error|Warning|Notice|Parse error)</b>:|\\.php on line \\d+"));
        ERRORS.put("Node.js stack trace", Pattern.compile("(?m)^\\s*at [^\\n]+\\((/|[A-Za-z]:\\\\)[^)]+\\.js:\\d+:\\d+\\)"));
        ERRORS.put("Ruby/Rails error", Pattern.compile("ActiveRecord::[A-Za-z]+|\\.rb:\\d+:in `"));
        ERRORS.put("SQL error", Pattern.compile("(?i)(SQL syntax.*MySQL|ORA-\\d{5}|PostgreSQL.*ERROR|SQLSTATE\\[|SQLite3?::|Microsoft OLE DB Provider for SQL Server|Unclosed quotation mark after the character string|syntax error at or near)"));
        ERRORS.put("Debug page", Pattern.compile("(?i)(Whitelabel Error Page|DEBUG = True|Werkzeug Debugger|<title>Django[^<]*Error|Laravel.{0,40}Whoops|Symfony.{0,20}Exception)"));
    }

    private SecurityObserver() {}

    /** Credential material in a request, by kind and name only. */
    public static Set<String> credentials(RequestData req) {
        Set<String> out = new java.util.TreeSet<>();
        for (Header h : req.headers()) {
            String n = h.lowerName();
            if (n.equals("authorization") || n.equals("proxy-authorization")) {
                String v = h.value() == null ? "" : h.value().strip();
                int sp = v.indexOf(' ');
                String scheme = sp > 0 ? v.substring(0, sp) : (v.isEmpty() ? "empty" : "token");
                out.add(scheme.substring(0, 1).toUpperCase(Locale.ROOT) + scheme.substring(1).toLowerCase(Locale.ROOT));
            } else if (n.equals("cookie")) {
                for (String c : h.value().split(";")) {
                    int eq = c.indexOf('=');
                    String name = (eq > 0 ? c.substring(0, eq) : c).strip();
                    if (!name.isEmpty() && sessionLikeCookie(name)) out.add("Cookie: " + name);
                }
            } else if (!n.equals("set-cookie") && !CSRF_NAME.matcher(n).find() && Sensitive.isSensitiveHeader(n)) {
                out.add("Header: " + h.name());
            }
        }
        for (Map.Entry<String, String> q : query(req).entrySet()) {
            String k = q.getKey().toLowerCase(Locale.ROOT);
            if ((k.contains("key") || k.contains("token") || k.equals("access_token") || k.equals("auth")) && Sensitive.isSensitiveName(k)) {
                out.add("Query: " + q.getKey());
            }
        }
        return out;
    }

    public static boolean sessionLikeCookie(String name) {
        String n = name.toLowerCase(Locale.ROOT);
        for (String h : SESSION_COOKIE_HINTS) if (n.contains(h)) return true;
        return Sensitive.isSensitiveName(name) && !CSRF_NAME.matcher(n).find();
    }

    /** Request side: credentials, JWTs, CSRF tokens, content type. Returns whether credentials were present. */
    public static boolean observeRequest(SecurityFacts f, HttpRecord r) {
        RequestData req = r.request;
        Set<String> creds = credentials(req);
        creds.forEach(f::addCredential);
        f.countRequest(!creds.isEmpty());
        String ct = req.header("Content-Type");
        if (ct != null) f.addRequestContentType(ct.split(";")[0].strip().toLowerCase(Locale.ROOT));
        for (Header h : req.headers()) {
            String n = h.lowerName();
            if (CSRF_NAME.matcher(n).find()) f.markCsrfToken();
            if (n.equals("authorization")) jwtIn(h.value(), "Authorization", f);
            if (n.equals("cookie")) {
                for (String c : h.value().split(";")) {
                    int eq = c.indexOf('=');
                    if (eq > 0) jwtIn(c.substring(eq + 1), "Cookie: " + c.substring(0, eq).strip(), f);
                }
            }
        }
        String body = text(req.body(), ct);
        if (body != null) {
            for (String k : form(body).keySet()) if (CSRF_NAME.matcher(k).find()) f.markCsrfToken();
            if (body.length() < 64 * 1024 && CSRF_NAME.matcher(body).find() && ct != null && ct.contains("json")) f.markCsrfToken();
        }
        return !creds.isEmpty();
    }

    /** Response side: status vs credentials, headers, cookies, tokens issued, reflection, error signatures. */
    public static void observeResponse(SecurityFacts f, HttpRecord r) {
        ResponseData resp = r.response();
        if (resp == null) return;
        RequestData req = r.request;
        boolean creds = !credentials(req).isEmpty();
        f.countResponse(resp.status() >= 200 && resp.status() < 300, creds);
        for (Header h : resp.headers()) {
            String n = h.lowerName();
            if (TRACKED_HEADERS.contains(n)) f.countHeader(n, Redaction.values(h.value()));
            if (n.equals("set-cookie")) {
                CookieFlagsParser.Parsed c = CookieFlagsParser.parse(h.value());
                if (c != null) {
                    f.putSetCookie(c.name(), c.flags());
                    if (c.flags().sessionLike()) f.markIssuesTokens();
                    jwtIn(c.value(), "Set-Cookie: " + c.name(), f);
                }
            }
        }
        String origin = req.header("Origin");
        String acao = resp.header("Access-Control-Allow-Origin");
        if (origin != null && acao != null && !origin.equals("null") && origin.equalsIgnoreCase(acao.strip())) f.markCorsOriginReflected();
        String ct = resp.contentType();
        String body = text(resp.body(), ct);
        if (body == null) return;
        if (TOKEN_FIELD.matcher(body).find()) f.markIssuesTokens();
        Matcher jm = JWT.matcher(body);
        if (jm.find()) {
            f.markIssuesTokens();
            jwtIn(jm.group(), "Response body", f);
        }
        if (CSRF_IN_HTML.matcher(body).find()) f.markCsrfToken();
        for (Map.Entry<String, Pattern> e : ERRORS.entrySet()) {
            if (e.getValue().matcher(body).find()) f.addErrorSignature(e.getKey());
        }
        reflection(f, req, body);
    }

    private static void reflection(SecurityFacts f, RequestData req, String body) {
        Map<String, String> values = new LinkedHashMap<>(query(req));
        String rct = req.header("Content-Type");
        String rb = text(req.body(), rct);
        if (rb != null) {
            if (rct != null && rct.contains("json")) {
                JsonNode n = rb.length() < 256 * 1024 ? Json.tryParse(rb) : null;
                if (n != null && n.isObject()) n.properties().forEach(e -> { if (e.getValue().isTextual()) values.put(e.getKey(), e.getValue().asText()); });
            } else if (rct == null || rct.contains("x-www-form-urlencoded")) {
                values.putAll(form(rb));
            }
        }
        for (Map.Entry<String, String> v : values.entrySet()) {
            String val = v.getValue();
            if (val == null || val.length() < 4 || val.length() > 500 || Sensitive.isSensitiveName(v.getKey())) continue;
            if (val.chars().allMatch(Character::isDigit) && val.length() < 8) continue; // ids and counters echo legitimately
            if (val.equalsIgnoreCase("true") || val.equalsIgnoreCase("false") || val.equalsIgnoreCase("null")) continue;
            if (body.contains(val)) f.addReflected(v.getKey());
        }
    }

    private static void jwtIn(String text, String where, SecurityFacts f) {
        if (text == null) return;
        Matcher m = JWT.matcher(text);
        if (!m.find()) return;
        SecurityFacts.JwtFacts j = JwtInspector.inspect(m.group());
        if (j != null) f.putJwt(where, j);
    }

    static String text(byte[] body, String contentType) {
        if (body == null || body.length == 0) return null;
        String ct = contentType == null ? "" : contentType.toLowerCase(Locale.ROOT);
        boolean texty = ct.isEmpty() || ct.startsWith("text/") || ct.contains("json") || ct.contains("xml") || ct.contains("javascript")
                || ct.contains("x-www-form-urlencoded") || ct.contains("graphql");
        if (!texty) return null;
        int n = Math.min(body.length, MAX_SCAN);
        return new String(body, 0, n, StandardCharsets.UTF_8);
    }

    static Map<String, String> query(RequestData req) {
        String t = req.target();
        int q = t == null ? -1 : t.indexOf('?');
        return q < 0 ? Map.of() : form(t.substring(q + 1));
    }

    static Map<String, String> form(String s) {
        Map<String, String> out = new LinkedHashMap<>();
        if (s == null || s.length() > 256 * 1024 || s.strip().startsWith("{") || s.strip().startsWith("<")) return out;
        for (String pair : s.split("&")) {
            if (out.size() >= 100) break;
            int eq = pair.indexOf('=');
            String k = eq < 0 ? pair : pair.substring(0, eq);
            String v = eq < 0 ? "" : pair.substring(eq + 1);
            try {
                out.put(URLDecoder.decode(k, StandardCharsets.UTF_8), URLDecoder.decode(v, StandardCharsets.UTF_8));
            } catch (IllegalArgumentException bad) {
                out.put(k, v);
            }
        }
        return out;
    }

    static List<String> errorSignatureNames() {
        return List.copyOf(ERRORS.keySet());
    }
}
