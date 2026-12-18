package io.attacksurfacemapper.security;

import com.fasterxml.jackson.databind.JsonNode;
import io.attacksurfacemapper.model.SecurityFacts;
import io.attacksurfacemapper.util.Json;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Iterator;
import java.util.Set;
import java.util.TreeSet;

/**
 * Decodes the header and claim names of a JWT for display and rules. The signature is ignored (and never verified);
 * claim values are not kept, except the issuer and the numeric times used to compute the lifetime.
 */
public final class JwtInspector {
    private static final int MAX_PART = 16 * 1024;

    private JwtInspector() {}

    public static SecurityFacts.JwtFacts inspect(String token) {
        if (token == null) return null;
        String[] parts = token.strip().split("\\.");
        if (parts.length < 2 || parts[0].length() > MAX_PART || parts[1].length() > MAX_PART) return null;
        JsonNode h = decode(parts[0]);
        JsonNode c = decode(parts[1]);
        if (h == null || !h.isObject() || c == null || !c.isObject()) return null;
        Set<String> claims = new TreeSet<>();
        for (Iterator<String> it = c.fieldNames(); it.hasNext() && claims.size() < SecurityFacts.MAX_ITEMS; ) claims.add(it.next());
        Long life = null;
        if (c.path("exp").isNumber()) {
            long exp = c.path("exp").asLong();
            if (c.path("iat").isNumber()) life = exp - c.path("iat").asLong();
            else if (c.path("nbf").isNumber()) life = exp - c.path("nbf").asLong();
        }
        String iss = c.path("iss").isTextual() ? c.path("iss").asText() : null;
        if (iss != null && iss.length() > 200) iss = iss.substring(0, 200);
        return new SecurityFacts.JwtFacts(text(h, "alg"), text(h, "typ"), h.has("kid"), claims, c.has("exp"), life, iss, 1);
    }

    private static String text(JsonNode n, String f) {
        JsonNode v = n.get(f);
        if (v == null || !v.isTextual()) return null;
        String s = v.asText();
        return s.length() > 40 ? s.substring(0, 40) : s;
    }

    private static JsonNode decode(String part) {
        try {
            byte[] b = Base64.getUrlDecoder().decode(part.replace('+', '-').replace('/', '_').replace("=", ""));
            return Json.tryParse(new String(b, StandardCharsets.UTF_8));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** True for algorithms that mean "no signature" or a shared secret that may be guessable. */
    public static boolean weakAlg(String alg) {
        if (alg == null) return true;
        String a = alg.toLowerCase(java.util.Locale.ROOT);
        return a.equals("none") || a.startsWith("hs");
    }
}
