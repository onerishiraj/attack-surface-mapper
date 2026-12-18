package io.attacksurfacemapper.security;

import io.attacksurfacemapper.model.SecurityFacts;

import java.util.Locale;

/** Parses a Set-Cookie header into its name and attributes. The value is returned only for JWT detection, never stored. */
public final class CookieFlagsParser {
    public record Parsed(String name, String value, SecurityFacts.CookieFlags flags) {}

    private CookieFlagsParser() {}

    public static Parsed parse(String header) {
        if (header == null) return null;
        String[] parts = header.split(";");
        int eq = parts[0].indexOf('=');
        if (eq <= 0) return null;
        String name = parts[0].substring(0, eq).strip();
        if (name.isEmpty() || name.length() > 200) return null;
        String value = parts[0].substring(eq + 1).strip();
        boolean secure = false, httpOnly = false, persistent = false;
        String sameSite = null, domain = null, path = null;
        for (int i = 1; i < parts.length; i++) {
            String a = parts[i].strip();
            int e = a.indexOf('=');
            String k = (e < 0 ? a : a.substring(0, e)).strip().toLowerCase(Locale.ROOT);
            String v = e < 0 ? "" : a.substring(e + 1).strip();
            switch (k) {
                case "secure" -> secure = true;
                case "httponly" -> httpOnly = true;
                case "samesite" -> sameSite = v.isEmpty() ? null : cap(v);
                case "domain" -> domain = cap(v);
                case "path" -> path = cap(v);
                case "expires" -> persistent = true;
                case "max-age" -> persistent = !v.equals("0") && !v.startsWith("-");
                default -> { }
            }
        }
        boolean deleting = value.isEmpty() || header.toLowerCase(Locale.ROOT).contains("max-age=0");
        return new Parsed(name, value, new SecurityFacts.CookieFlags(secure, httpOnly, sameSite, domain, path, persistent,
                !deleting && SecurityObserver.sessionLikeCookie(name)));
    }

    private static String cap(String s) {
        return s.length() > 100 ? s.substring(0, 100) : s;
    }
}
