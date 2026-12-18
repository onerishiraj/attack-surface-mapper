package io.attacksurfacemapper.domain;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Name-based detection of secrets. Values of sensitive parameters are never stored or exported. */
public final class Sensitive {
    private static final Set<String> HEADERS = Set.of("authorization", "proxy-authorization", "cookie", "set-cookie",
            "x-api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token", "x-amz-security-token", "x-goog-api-key",
            "x-access-token", "x-refresh-token", "x-session-id", "api-key", "apikey");
    private static final String[] SUBSTRINGS = {"password", "passwd", "passphrase", "secret", "token", "apikey",
            "accesskey", "privatekey", "signature", "csrf", "xsrf", "jwt", "bearer", "credential", "session", "cookie",
            "authorization", "creditcard", "cardnumber", "ccnum"};
    private static final Set<String> TOKENS = Set.of("pass", "pwd", "pin", "sid", "sig", "otp", "mfa", "totp", "auth",
            "ssn", "cvv", "cvc", "iban", "key", "hmac", "nonce");

    /** Exact parameter names that carry secrets in OAuth/OIDC/SAML/CAS flows despite harmless-looking names. */
    private static final Set<String> EXACT = Set.of("code", "state", "id_token", "access_token", "refresh_token", "client_secret",
            "samlresponse", "samlrequest", "ticket", "assertion", "otp_code", "verifier", "code_verifier");

    private Sensitive() {}

    public static boolean isSensitiveHeader(String name) {
        if (name == null) return false;
        String n = name.toLowerCase(Locale.ROOT);
        return HEADERS.contains(n) || isSensitiveName(n);
    }

    public static boolean isSensitiveName(String name) {
        if (name == null || name.isEmpty()) return false;
        if (EXACT.contains(name.toLowerCase(Locale.ROOT))) return true;
        List<String> tokens = tokens(name);
        String joined = String.join("", tokens);
        for (String s : SUBSTRINGS) {
            if (joined.contains(s)) return true;
        }
        for (String t : tokens) {
            if (TOKENS.contains(t)) return true;
        }
        return false;
    }

    /** Splits camelCase, snake_case, kebab-case and dotted names into lower-case tokens. */
    static List<String> tokens(String name) {
        List<String> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (!Character.isLetterOrDigit(c)) {
                flush(out, cur);
                continue;
            }
            if (Character.isUpperCase(c) && cur.length() > 0 && !Character.isUpperCase(cur.charAt(cur.length() - 1))) flush(out, cur);
            cur.append(Character.toLowerCase(c));
        }
        flush(out, cur);
        return out;
    }

    private static void flush(List<String> out, StringBuilder cur) {
        if (cur.length() > 0) {
            out.add(cur.toString());
            cur.setLength(0);
        }
    }
}
