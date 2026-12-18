package io.attacksurfacemapper.ai;

import com.fasterxml.jackson.core.type.TypeReference;
import io.attacksurfacemapper.settings.Prefs;
import io.attacksurfacemapper.util.Json;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Built-in and user prompt templates. Stored in the user's preferences (not in projects), so the library follows the
 * tester across assessments. Built-ins can be edited and reset; user templates can be added and deleted.
 */
public final class PromptLibrary {
    public static final String PREF_KEY = "ai.prompts";

    private static final String COMMON = "Endpoint under test:\n{{endpoint}}\n\nObserved request:\n{{request}}\n\nObserved response:\n{{response}}\n\n";

    public static final List<PromptTemplate> BUILT_IN = List.of(
            new PromptTemplate("explain", "Explain this endpoint", "What the endpoint does and where its risk is",
                    COMMON + "Explain what this endpoint does, what data it handles, who should be allowed to call it, and which "
                            + "parts of it deserve security testing first. Be concise.", true),
            new PromptTemplate("headers", "Review headers", "Security headers, cookies and caching",
                    COMMON + "Authentication observed:\n{{auth}}\n\nReview the request and response headers and cookies: missing or "
                            + "weak security headers, cookie attributes, CORS, caching of sensitive data, information disclosure. "
                            + "For each issue give the evidence from the data above and how to verify it.", true),
            new PromptTemplate("authz", "IDOR / access control", "Object- and function-level authorization",
                    COMMON + "Parameters:\n{{parameters}}\n\nAuthentication observed:\n{{auth}}\n\nIdentify object identifiers and "
                            + "privileged operations, and propose concrete IDOR/BOLA and function-level authorization tests (which value "
                            + "to change, which role to use, what a vulnerable response would look like).", true),
            new PromptTemplate("injection", "Injection points", "SQL/NoSQL/command/template injection candidates",
                    COMMON + "Parameters:\n{{parameters}}\n\nList the inputs most likely to reach an interpreter (SQL, NoSQL, OS command, "
                            + "template, LDAP, XPath) and give for each a small set of safe detection probes and what to look for in the response.", true),
            new PromptTemplate("csrf", "CSRF", "Cross-site request forgery assessment",
                    COMMON + "Authentication observed:\n{{auth}}\n\nAssess whether this request can be forged cross-site: how it is "
                            + "authenticated, anti-CSRF tokens, SameSite, content type, method. Give a proof-of-concept outline if it looks forgeable.", true),
            new PromptTemplate("auth", "Auth, session and JWT", "Session handling and token weaknesses",
                    COMMON + "Authentication observed:\n{{auth}}\n\nReview session and token handling: JWT algorithm and claims, expiry, "
                            + "cookie attributes, token in URL, logout/invalidation. Propose concrete tests.", true),
            new PromptTemplate("logic", "Business logic", "Workflow and value tampering ideas",
                    COMMON + "Parameters:\n{{parameters}}\n\nPropose business-logic tests for this endpoint: value tampering, negative or "
                            + "large numbers, skipped steps, replay, race conditions. Explain the expected safe behaviour.", true),
            new PromptTemplate("scenario", "Review a test idea", "Deep-dive on one scenario from the Security tab",
                    COMMON + "Test idea to evaluate:\n{{scenario}}\n\nIs this endpoint actually likely to be affected? Explain why or why "
                            + "not using the data above, then give step-by-step tests with the exact requests to try.", true));

    private PromptLibrary() {}

    /** Built-ins (with the user's edits applied) followed by the user's own templates. */
    public static List<PromptTemplate> load(Prefs prefs) {
        Map<String, PromptTemplate> out = new LinkedHashMap<>();
        BUILT_IN.forEach(t -> out.put(t.id(), t));
        String json = prefs.get(PREF_KEY);
        if (json != null) {
            try {
                List<PromptTemplate> saved = Json.COMPACT.readValue(json, new TypeReference<List<PromptTemplate>>() {});
                for (PromptTemplate t : saved) {
                    if (t == null || t.id() == null || t.instructions() == null) continue;
                    PromptTemplate builtIn = out.get(t.id());
                    out.put(t.id(), builtIn != null && builtIn.builtIn() ? builtIn.withText(t.name(), t.description(), t.instructions())
                            : new PromptTemplate(t.id(), t.name(), t.description(), t.instructions(), false));
                }
            } catch (Exception corrupt) {
                io.attacksurfacemapper.util.Log.error("AI prompt library could not be read; using the built-in prompts", corrupt);
            }
        }
        return new ArrayList<>(out.values());
    }

    /** Saves only what differs from the built-ins, plus all user templates. */
    public static void save(Prefs prefs, List<PromptTemplate> templates) {
        List<PromptTemplate> keep = new ArrayList<>();
        for (PromptTemplate t : templates) {
            PromptTemplate orig = BUILT_IN.stream().filter(b -> b.id().equals(t.id())).findFirst().orElse(null);
            if (orig == null || !orig.equals(t)) keep.add(t);
        }
        prefs.put(PREF_KEY, Json.write(keep));
    }

    public static PromptTemplate builtIn(String id) {
        return BUILT_IN.stream().filter(t -> t.id().equals(id)).findFirst().orElse(null);
    }
}
