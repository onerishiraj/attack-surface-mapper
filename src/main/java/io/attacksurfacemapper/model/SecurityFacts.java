package io.attacksurfacemapper.model;

import com.fasterxml.jackson.annotation.JsonAutoDetect;

import java.util.Collections;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Passive security observations for one endpoint, accumulated while traffic is ingested (see
 * {@code io.attacksurfacemapper.security.SecurityObserver}). Everything here is bounded and holds no secret values: credentials are
 * described by kind and name, JWTs by algorithm and claim names, header values pass through redaction and are truncated.
 */
@JsonAutoDetect(fieldVisibility = JsonAutoDetect.Visibility.ANY, getterVisibility = JsonAutoDetect.Visibility.NONE,
        isGetterVisibility = JsonAutoDetect.Visibility.NONE)
public final class SecurityFacts {
    public static final int MAX_ITEMS = 40;

    /** Requests seen, and how many carried credential material (auth header, session cookie, API key, token param). */
    long requests;
    long requestsWithCredentials;
    /** Responses seen, and 2xx responses to requests without any credential material. */
    long responses;
    long unauthenticatedSuccess;
    /** e.g. "Bearer", "Basic", "Cookie: sid", "Header: X-Api-Key", "Query: api_key". */
    TreeSet<String> credentials = new TreeSet<>();
    /** JWTs by where they were seen ("Authorization", "Cookie: token", "Response body"). */
    TreeMap<String, JwtFacts> jwts = new TreeMap<>();
    /** Cookies set by responses, by name, with the flags of the last Set-Cookie seen. */
    TreeMap<String, CookieFlags> setCookies = new TreeMap<>();
    /** Security-relevant response headers: how many responses carried each (lower-case name). */
    TreeMap<String, Long> headerCounts = new TreeMap<>();
    /** Last value seen for those headers (redacted, at most 200 characters). */
    TreeMap<String, String> headerValues = new TreeMap<>();
    /** The response echoed the request's Origin in Access-Control-Allow-Origin. */
    boolean corsOriginReflected;
    /** A CSRF token was sent (header, form or JSON field) or offered (hidden form input, meta tag). */
    boolean csrfToken;
    /** Request parameters whose value appeared verbatim in a text response. */
    TreeSet<String> reflectedParams = new TreeSet<>();
    /** Error or debug signatures found in responses ("Java stack trace", "SQL error", …). */
    TreeSet<String> errorSignatures = new TreeSet<>();
    /** The endpoint issued credentials: a session-like cookie or a token in the body. */
    boolean issuesTokens;
    /** Request content types observed (for upload and parser-related scenarios). */
    TreeSet<String> requestContentTypes = new TreeSet<>();

    public long requests() { return requests; }
    public long requestsWithCredentials() { return requestsWithCredentials; }
    public long responses() { return responses; }
    public long unauthenticatedSuccess() { return unauthenticatedSuccess; }
    public Set<String> credentials() { return Collections.unmodifiableSet(credentials); }
    public Map<String, JwtFacts> jwts() { return Collections.unmodifiableMap(jwts); }
    public Map<String, CookieFlags> setCookies() { return Collections.unmodifiableMap(setCookies); }
    public Map<String, Long> headerCounts() { return Collections.unmodifiableMap(headerCounts); }
    public Map<String, String> headerValues() { return Collections.unmodifiableMap(headerValues); }
    public boolean corsOriginReflected() { return corsOriginReflected; }
    public boolean csrfToken() { return csrfToken; }
    public Set<String> reflectedParams() { return Collections.unmodifiableSet(reflectedParams); }
    public Set<String> errorSignatures() { return Collections.unmodifiableSet(errorSignatures); }
    public boolean issuesTokens() { return issuesTokens; }
    public Set<String> requestContentTypes() { return Collections.unmodifiableSet(requestContentTypes); }

    /** True when at least one request carried credentials and at least one did not. */
    public boolean mixedAuthentication() {
        return requestsWithCredentials > 0 && requestsWithCredentials < requests;
    }

    public boolean header(String lowerName) {
        return headerCounts.getOrDefault(lowerName, 0L) > 0;
    }

    // ---------------------------------------------------------------- mutation (by SecurityObserver, under the model lock)

    public void countRequest(boolean withCredentials) {
        requests++;
        if (withCredentials) requestsWithCredentials++;
    }

    public void countResponse(boolean success, boolean requestHadCredentials) {
        responses++;
        if (success && !requestHadCredentials) unauthenticatedSuccess++;
    }

    public void addCredential(String what) { addBounded(credentials, what); }
    public void addReflected(String name) { addBounded(reflectedParams, name); }
    public void addErrorSignature(String s) { addBounded(errorSignatures, s); }
    public void addRequestContentType(String ct) { addBounded(requestContentTypes, ct); }
    public void markCsrfToken() { csrfToken = true; }
    public void markIssuesTokens() { issuesTokens = true; }
    public void markCorsOriginReflected() { corsOriginReflected = true; }

    public void putJwt(String where, JwtFacts j) {
        if (jwts.containsKey(where) || jwts.size() < MAX_ITEMS) jwts.put(where, j.merge(jwts.get(where)));
    }

    public void putSetCookie(String name, CookieFlags f) {
        if (setCookies.containsKey(name) || setCookies.size() < MAX_ITEMS) setCookies.put(name, f);
    }

    public void countHeader(String lowerName, String redactedValue) {
        headerCounts.merge(lowerName, 1L, Long::sum);
        if (redactedValue != null) headerValues.put(lowerName, redactedValue.length() > 200 ? redactedValue.substring(0, 200) + "…" : redactedValue);
    }

    private static void addBounded(TreeSet<String> set, String v) {
        if (v != null && !v.isBlank() && (set.contains(v) || set.size() < MAX_ITEMS)) set.add(v);
    }

    /** JWT shape: algorithm, type, whether a key id is present, claim names, and lifetime; never the signature or values of secrets. */
    public record JwtFacts(String alg, String typ, boolean kid, Set<String> claims, boolean hasExp, Long maxLifetimeSeconds,
                           String issuer, long seen) {
        public JwtFacts {
            claims = claims == null ? Set.of() : Collections.unmodifiableSet(new TreeSet<>(claims));
        }

        JwtFacts merge(JwtFacts old) {
            if (old == null) return this;
            TreeSet<String> c = new TreeSet<>(old.claims);
            c.addAll(claims);
            while (c.size() > MAX_ITEMS) c.pollLast();
            Long life = maxLifetimeSeconds == null ? old.maxLifetimeSeconds
                    : old.maxLifetimeSeconds == null ? maxLifetimeSeconds : Math.max(maxLifetimeSeconds, old.maxLifetimeSeconds);
            return new JwtFacts(alg, typ, kid || old.kid, c, hasExp && old.hasExp, life, issuer != null ? issuer : old.issuer, old.seen + seen);
        }
    }

    /** Attributes of a Set-Cookie header (the value itself is never kept). */
    public record CookieFlags(boolean secure, boolean httpOnly, String sameSite, String domain, String path, boolean persistent,
                              boolean sessionLike) {}
}
