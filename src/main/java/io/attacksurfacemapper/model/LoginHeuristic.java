package io.attacksurfacemapper.model;

import io.attacksurfacemapper.domain.HttpRecord;
import io.attacksurfacemapper.domain.ResponseData;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Flags responses whose status suggests success but whose content looks like a login or error page. This only
 * marks a cell as "needs interpretation" in the access matrix; it never decides access by itself.
 */
public final class LoginHeuristic {
    private static final Pattern PASSWORD_INPUT = Pattern.compile("<input[^>]{0,300}type\\s*=\\s*[\"']?password", Pattern.CASE_INSENSITIVE);
    private static final Pattern LOGIN_PATH = Pattern.compile("(?i)/(login|log-in|signin|sign-in|auth|sso|session/new)\\b");

    private LoginHeuristic() {}

    public static boolean looksLikeLogin(HttpRecord r) {
        ResponseData resp = r.response();
        if (resp == null) return false;
        int st = resp.status();
        if (st >= 300 && st < 400) {
            String loc = resp.header("Location");
            return loc != null && LOGIN_PATH.matcher(loc).find();
        }
        if (st < 200 || st >= 300 || resp.body() == null) return false;
        if (LOGIN_PATH.matcher(r.request.url().path()).find()) return false; // the login page itself is expected
        String ct = resp.contentType() == null ? "" : resp.contentType().toLowerCase(Locale.ROOT);
        if (!ct.contains("html")) return false;
        String head = new String(resp.body(), 0, Math.min(resp.body().length, 200_000), StandardCharsets.UTF_8);
        return PASSWORD_INPUT.matcher(head).find();
    }
}
