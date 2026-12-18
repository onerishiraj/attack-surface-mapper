package io.attacksurfacemapper.security;

import io.attacksurfacemapper.domain.ParamLocation;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.ParamStats;
import io.attacksurfacemapper.model.SecurityFacts;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;

/** Plain-text "Auth & tokens" description of an endpoint for the inspector and AI prompts. Holds no secret values. */
public final class AuthSummary {
    private AuthSummary() {}

    public static String describe(Endpoint e) {
        SecurityFacts f = e.security();
        StringBuilder b = new StringBuilder();
        b.append("Credentials\n");
        if (f.requests() == 0) b.append("  No requests observed yet (declared or referenced endpoint).\n");
        else {
            b.append(String.format(Locale.ROOT, "  %d of %d requests carried credentials", f.requestsWithCredentials(), f.requests()));
            b.append(f.credentials().isEmpty() ? "\n" : ": " + String.join(", ", f.credentials()) + "\n");
            if (f.unauthenticatedSuccess() > 0) {
                b.append(String.format(Locale.ROOT, "  %d successful response(s) to requests WITHOUT credentials%n", f.unauthenticatedSuccess()));
            }
        }
        List<String> csrf = e.params().stream().map(ParamStats::name).filter(n -> n.toLowerCase(Locale.ROOT).matches(".*(csrf|xsrf|authenticity_token|verificationtoken).*")).toList();
        b.append("  CSRF token: ").append(f.csrfToken() ? "seen" + (csrf.isEmpty() ? "" : " (" + String.join(", ", csrf) + ")") : "not seen").append('\n');
        List<String> oauth = e.params().stream().filter(p -> p.location() == ParamLocation.QUERY || p.location() == ParamLocation.FORM)
                .map(ParamStats::name).filter(n -> n.toLowerCase(Locale.ROOT).matches("code|state|redirect_uri|client_id|response_type|scope|id_token|access_token|samlresponse|samlrequest|relaystate|nonce|code_challenge"))
                .toList();
        if (!oauth.isEmpty()) b.append("  OAuth / OIDC / SAML parameters: ").append(String.join(", ", oauth)).append('\n');
        if (f.issuesTokens()) b.append("  This endpoint issues session cookies or tokens.\n");

        if (!f.jwts().isEmpty()) {
            b.append("\nJSON Web Tokens (decoded header and claim names; signatures not verified)\n");
            for (Map.Entry<String, SecurityFacts.JwtFacts> j : f.jwts().entrySet()) {
                SecurityFacts.JwtFacts t = j.getValue();
                b.append("  ").append(j.getKey()).append(": alg=").append(t.alg());
                if (t.typ() != null) b.append(", typ=").append(t.typ());
                if (t.kid()) b.append(", kid present");
                b.append(t.hasExp() ? "" : ", NO exp claim");
                if (t.maxLifetimeSeconds() != null) b.append(", lifetime ").append(ScenarioEngine.human(t.maxLifetimeSeconds()));
                if (t.issuer() != null) b.append(", iss=").append(t.issuer());
                b.append("\n    claims: ").append(String.join(", ", t.claims())).append('\n');
            }
        }

        if (!f.setCookies().isEmpty()) {
            b.append("\nCookies set by responses\n");
            for (Map.Entry<String, SecurityFacts.CookieFlags> c : f.setCookies().entrySet()) {
                SecurityFacts.CookieFlags fl = c.getValue();
                b.append("  ").append(c.getKey()).append(fl.sessionLike() ? " (session-like)" : "").append(": ")
                        .append(fl.secure() ? "Secure" : "no Secure").append(", ")
                        .append(fl.httpOnly() ? "HttpOnly" : "no HttpOnly").append(", ")
                        .append(fl.sameSite() == null ? "no SameSite" : "SameSite=" + fl.sameSite())
                        .append(fl.persistent() ? ", persistent" : ", session")
                        .append(fl.domain() == null ? "" : ", Domain=" + fl.domain()).append('\n');
            }
        }

        if (f.responses() > 0) {
            b.append("\nSecurity headers (").append(f.responses()).append(" responses)\n");
            for (String h : List.of("strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options",
                    "referrer-policy", "cache-control", "access-control-allow-origin", "access-control-allow-credentials", "server", "x-powered-by")) {
                long n = f.headerCounts().getOrDefault(h, 0L);
                if (n == 0 && (h.startsWith("access-control") || h.equals("server") || h.equals("x-powered-by"))) continue;
                b.append("  ").append(h).append(": ").append(n == 0 ? "missing" : f.headerValues().getOrDefault(h, "present")
                        + (n < f.responses() ? " (" + n + "/" + f.responses() + ")" : "")).append('\n');
            }
            if (f.corsOriginReflected()) b.append("  CORS: request Origin was echoed back\n");
        }
        if (!f.reflectedParams().isEmpty()) b.append("\nReflected parameters: ").append(String.join(", ", f.reflectedParams())).append('\n');
        if (!f.errorSignatures().isEmpty()) b.append("Error output: ").append(String.join(", ", f.errorSignatures())).append('\n');
        if (!f.requestContentTypes().isEmpty()) b.append("Request content types: ").append(f.requestContentTypes().stream().collect(Collectors.joining(", "))).append('\n');
        return b.toString();
    }
}
