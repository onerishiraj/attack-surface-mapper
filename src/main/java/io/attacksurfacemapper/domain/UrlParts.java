package io.attacksurfacemapper.domain;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;

/**
 * Split of a request target into path and query without decoding: percent-encoding, case and trailing slashes
 * are meaningful and preserved. Fragments are dropped (never sent to servers).
 */
public record UrlParts(String path, String query) {
    public static UrlParts parseTarget(String target) {
        if (target == null || target.isEmpty()) return new UrlParts("/", null);
        String t = target;
        // absolute-form request targets (proxies): strip scheme://authority
        int schemeEnd = t.indexOf("://");
        if (schemeEnd > 0 && schemeEnd < 10) {
            int slash = t.indexOf('/', schemeEnd + 3);
            int q = t.indexOf('?', schemeEnd + 3);
            if (slash < 0 || (q >= 0 && q < slash)) t = "/" + (q >= 0 ? t.substring(q) : "");
            else t = t.substring(slash);
        }
        int hash = t.indexOf('#');
        if (hash >= 0) t = t.substring(0, hash);
        int q = t.indexOf('?');
        String path = q >= 0 ? t.substring(0, q) : t;
        String query = q >= 0 ? t.substring(q + 1) : null;
        if (path.isEmpty() || path.charAt(0) != '/') path = "/" + path;
        return new UrlParts(path, query);
    }

    /** Raw (still encoded) path segments. "/a//b/" → ["a", "", "b", ""]; the trailing "" marks a trailing slash. */
    public List<String> segments() {
        List<String> out = new ArrayList<>();
        if (path.equals("/")) return out;
        int start = 1;
        while (true) {
            int next = path.indexOf('/', start);
            if (next < 0) {
                out.add(path.substring(start));
                break;
            }
            out.add(path.substring(start, next));
            start = next + 1;
        }
        return out;
    }

    public String target() {
        return query == null ? path : path + "?" + query;
    }

    /** Parses an absolute URL. Returns null for unparseable or non-http(s) input. */
    public static Absolute parseAbsolute(String url) {
        if (url == null) return null;
        try {
            String u = url.trim();
            int schemeEnd = u.indexOf("://");
            if (schemeEnd <= 0) return null;
            String scheme = u.substring(0, schemeEnd).toLowerCase(java.util.Locale.ROOT);
            if (!scheme.equals("http") && !scheme.equals("https")) return null;
            int authStart = schemeEnd + 3;
            int authEnd = authStart;
            while (authEnd < u.length() && "/?#".indexOf(u.charAt(authEnd)) < 0) authEnd++;
            String authority = u.substring(authStart, authEnd);
            int at = authority.lastIndexOf('@');
            if (at >= 0) authority = authority.substring(at + 1); // never keep userinfo
            String host;
            int port = -1;
            if (authority.startsWith("[")) {
                int close = authority.indexOf(']');
                if (close < 0) return null;
                host = authority.substring(0, close + 1);
                if (close + 1 < authority.length() && authority.charAt(close + 1) == ':') port = Integer.parseInt(authority.substring(close + 2));
            } else {
                int colon = authority.lastIndexOf(':');
                if (colon >= 0) {
                    host = authority.substring(0, colon);
                    String p = authority.substring(colon + 1);
                    if (!p.isEmpty()) port = Integer.parseInt(p);
                } else host = authority;
            }
            if (host.isEmpty() || port > 65535) return null;
            return new Absolute(new Origin(scheme, host, port), parseTarget(authEnd < u.length() ? u.substring(authEnd) : "/"));
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** Resolves a possibly relative reference (Location, href) against a base URL. Null if not http(s). */
    public static Absolute resolve(Origin base, String basePath, String ref) {
        if (ref == null) return null;
        String r = ref.trim();
        if (r.isEmpty() || r.startsWith("#")) return null;
        String lower = r.toLowerCase(java.util.Locale.ROOT);
        if (lower.startsWith("javascript:") || lower.startsWith("mailto:") || lower.startsWith("data:")
                || lower.startsWith("tel:") || lower.startsWith("blob:")) return null;
        if (lower.startsWith("http://") || lower.startsWith("https://")) return parseAbsolute(r);
        if (r.startsWith("//")) return parseAbsolute(base.scheme() + ":" + r);
        try {
            URI b = new URI(base.scheme(), null, base.host().startsWith("[") ? base.host().substring(1, base.host().length() - 1) : base.host(),
                    base.port(), "/", null, null);
            String bp = basePath == null || basePath.isEmpty() ? "/" : basePath;
            URI baseUri = b.resolve(new URI(null, null, bp, null).getRawPath());
            URI resolved = baseUri.resolve(new URI(r.replace(" ", "%20").replace("|", "%7C")));
            return parseAbsolute(resolved.toString());
        } catch (Exception e) {
            return null;
        }
    }

    public record Absolute(Origin origin, UrlParts parts) {}
}
