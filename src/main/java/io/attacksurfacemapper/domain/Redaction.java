package io.attacksurfacemapper.domain;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Value-level redaction shared by storage of examples, evidence text and every export. Name-based rules come from
 * {@link Sensitive}; value patterns catch secrets under innocent names (JWTs, bearer tokens, cloud keys).
 */
public final class Redaction {
    public static final String MASK = "[redacted]";

    private static final Pattern JWT = Pattern.compile("eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{4,}");
    private static final Pattern BEARER = Pattern.compile("(?i)\\b(bearer|basic|digest|negotiate)\\s+[A-Za-z0-9._~+/=-]{8,}");
    private static final Pattern AWS_KEY = Pattern.compile("\\b(AKIA|ASIA)[A-Z0-9]{16}\\b");
    private static final Pattern GITHUB = Pattern.compile("\\bgh[pousr]_[A-Za-z0-9]{30,}\\b");
    /** Common "sk-" API key format ("sk-...", "sk-proj-...", "sk-or-..."). */
    private static final Pattern SK_KEY = Pattern.compile("\\bsk-[A-Za-z0-9_-]{16,}");
    private static final Pattern SLACK = Pattern.compile("\\bxox[abprs]-[A-Za-z0-9-]{10,}\\b");
    private static final Pattern PRIVATE_KEY = Pattern.compile("-----BEGIN [A-Z ]*PRIVATE KEY-----[\\s\\S]*?-----END [A-Z ]*PRIVATE KEY-----");
    /** name=value pairs inside free text (query strings, form bodies, Set-Cookie fragments). */
    private static final Pattern PAIR = Pattern.compile("([A-Za-z0-9_.\\[\\]-]{1,80})=([^&;\\s\"'<>]*)");
    /** "name": "value" pairs inside JSON-like text. */
    private static final Pattern JSON_PAIR = Pattern.compile("\"([^\"\\\\]{1,80})\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"");

    private Redaction() {}

    /** Replaces secret-looking values anywhere in free text. */
    public static String values(String s) {
        if (s == null || s.isEmpty()) return s;
        String out = PRIVATE_KEY.matcher(s).replaceAll(MASK);
        out = JWT.matcher(out).replaceAll(MASK);
        out = BEARER.matcher(out).replaceAll(m -> Matcher.quoteReplacement(m.group(1) + " " + MASK));
        out = AWS_KEY.matcher(out).replaceAll(MASK);
        out = GITHUB.matcher(out).replaceAll(MASK);
        out = SLACK.matcher(out).replaceAll(MASK);
        out = SK_KEY.matcher(out).replaceAll(MASK);
        return out;
    }

    /** Masks the values of sensitive name=value pairs and "name":"value" pairs, then applies value patterns. */
    public static String text(String s) {
        if (s == null || s.isEmpty()) return s;
        String out = PAIR.matcher(s).replaceAll(m -> Sensitive.isSensitiveName(m.group(1)) && !m.group(2).isEmpty()
                ? Matcher.quoteReplacement(m.group(1) + "=" + MASK) : Matcher.quoteReplacement(m.group()));
        out = JSON_PAIR.matcher(out).replaceAll(m -> Sensitive.isSensitiveName(m.group(1))
                ? Matcher.quoteReplacement("\"" + m.group(1) + "\":\"" + MASK + "\"") : Matcher.quoteReplacement(m.group()));
        return values(out);
    }

    /** Request target or URL: sensitive query parameter values are masked; path and other parameters kept. */
    public static String target(String target) {
        if (target == null) return null;
        int q = target.indexOf('?');
        if (q < 0) return values(target);
        int hash = target.indexOf('#', q);
        String query = hash < 0 ? target.substring(q + 1) : target.substring(q + 1, hash);
        StringBuilder b = new StringBuilder(values(target.substring(0, q))).append('?');
        String[] parts = query.split("&", -1);
        for (int i = 0; i < parts.length; i++) {
            if (i > 0) b.append('&');
            String p = parts[i];
            int eq = p.indexOf('=');
            String name = eq < 0 ? p : p.substring(0, eq);
            String decoded = name;
            try {
                decoded = java.net.URLDecoder.decode(name, java.nio.charset.StandardCharsets.UTF_8);
            } catch (IllegalArgumentException ignored) {
                // keep raw name
            }
            if (eq >= 0 && Sensitive.isSensitiveName(decoded) || eq >= 0 && isAuthCodeParam(decoded)) b.append(name).append('=').append(MASK);
            else b.append(values(p));
        }
        if (hash >= 0) b.append(values(target.substring(hash)));
        return b.toString();
    }

    /** OAuth/OIDC parameters that are secrets although their names look harmless. */
    static boolean isAuthCodeParam(String name) {
        String n = name.toLowerCase(java.util.Locale.ROOT);
        return n.equals("code") || n.equals("state") || n.equals("id_token") || n.equals("access_token") || n.equals("refresh_token")
                || n.equals("client_secret") || n.equals("samlresponse") || n.equals("samlrequest") || n.equals("ticket");
    }
}
