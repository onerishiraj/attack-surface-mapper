package io.attacksurfacemapper.capture;

import io.attacksurfacemapper.domain.Origin;
import io.attacksurfacemapper.domain.ScopeCheck;

import java.util.List;
import java.util.Locale;
import java.util.function.Predicate;

/**
 * Builds the scope predicate from capture settings. Domain patterns: "app.acme.test", "*.acme.test",
 * "https://app.acme.test:8443". Exclusions: host patterns as above, or path prefixes starting with "/", or
 * "*.ext" suffixes. Exclusions always win.
 */
public final class ScopePolicy {
    private ScopePolicy() {}

    public static ScopeCheck build(CaptureSettings s, Predicate<String> burpScope) {
        List<String> domains = s.domains().stream().map(ScopePolicy::norm).filter(x -> !x.isEmpty()).toList();
        List<String> excl = s.exclusions().stream().map(x -> x.strip()).filter(x -> !x.isEmpty()).toList();
        return (origin, target) -> {
            if (excluded(excl, origin, target)) return false;
            if (s.scopeMode() == CaptureSettings.ScopeMode.DOMAINS) return domains.stream().anyMatch(d -> hostMatches(d, origin));
            String url = origin.label() + (target == null || target.isEmpty() ? "/" : target);
            try {
                return burpScope != null && burpScope.test(url);
            } catch (RuntimeException e) {
                return false;
            }
        };
    }

    static boolean excluded(List<String> excl, Origin o, String target) {
        String path = target == null ? "/" : target;
        int q = path.indexOf('?');
        String pathOnly = q >= 0 ? path.substring(0, q) : path;
        for (String e : excl) {
            if (e.startsWith("/")) {
                if (pathOnly.startsWith(e)) return true;
            } else if (e.startsWith("*.") && e.indexOf('/') < 0 && e.lastIndexOf('.') == 1 && !e.substring(2).contains(".")) {
                // "*.woff2": file-extension exclusion
                if (pathOnly.toLowerCase(Locale.ROOT).endsWith(e.substring(1).toLowerCase(Locale.ROOT))) return true;
            } else if (hostMatches(norm(e), o)) return true;
        }
        return false;
    }

    static String norm(String p) {
        return p == null ? "" : p.strip().toLowerCase(Locale.ROOT);
    }

    static boolean hostMatches(String pattern, Origin o) {
        String p = pattern;
        String scheme = null;
        int port = -1;
        int se = p.indexOf("://");
        if (se > 0) {
            scheme = p.substring(0, se);
            p = p.substring(se + 3);
        }
        int slash = p.indexOf('/');
        if (slash >= 0) p = p.substring(0, slash);
        int colon = p.lastIndexOf(':');
        if (colon > 0 && p.indexOf(']') < colon) {
            try {
                port = Integer.parseInt(p.substring(colon + 1));
            } catch (NumberFormatException ignored) {
                return false;
            }
            p = p.substring(0, colon);
        }
        if (scheme != null && !scheme.equals(o.scheme())) return false;
        if (scheme != null && port < 0) port = Origin.defaultPort(scheme);
        if (port > 0 && port != o.port()) return false;
        if (p.startsWith("*.")) return o.host().endsWith(p.substring(1)) || o.host().equals(p.substring(2));
        return o.host().equals(p);
    }
}
