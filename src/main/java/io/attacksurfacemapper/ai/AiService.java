package io.attacksurfacemapper.ai;

import io.attacksurfacemapper.assessment.AiAnalysis;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.settings.Prefs;
import io.attacksurfacemapper.ui.UiContext;
import io.attacksurfacemapper.util.Log;

import javax.swing.SwingUtilities;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import java.util.function.Consumer;

/**
 * Sends a reviewed prompt to the chosen provider on the AI thread, stores the result as an {@link AiAnalysis} and
 * writes an audit line (what, where, how big, redacted or not; never the content). Out-of-scope endpoints are refused.
 */
public final class AiService {
    public static final String PROVIDER_KEY = "ai.provider";
    public static final double TEMPERATURE = 0.2;

    private AiService() {}

    public static List<AiProvider> providers(UiContext ctx) { return ctx.host.aiProviders(); }

    /** The remembered provider if it is still offered, else the first ready one, else the first. Null if none. */
    public static AiProvider preferred(List<AiProvider> ps, Prefs prefs) {
        if (ps.isEmpty()) return null;
        String id = prefs.get(PROVIDER_KEY);
        for (AiProvider p : ps) if (p.id().equals(id)) return p;
        for (AiProvider p : ps) if (p.unavailableReason() == null) return p;
        return ps.get(0);
    }

    /** Null when the endpoint may be sent, otherwise why not. Checks a real observed path, never the {id} template. */
    public static String refusal(UiContext ctx, Endpoint e) {
        var scope = ctx.app.scope();
        if (scope == null) return null;
        String target = e.examples().stream().findFirst().orElse(e.template().replaceAll("\\{[^}/]*}", "1"));
        try {
            if (!scope.inScope(e.origin(), target)) {
                return "This endpoint is outside the target scope. Only in-scope endpoints can be sent to an AI model.";
            }
        } catch (RuntimeException ex) {
            Log.error("Scope check failed for " + e.origin().label() + target, ex);
            return "The scope check failed (" + ex.getClass().getSimpleName() + "), so nothing will be sent.";
        }
        return null;
    }

    /** Null when at least one provider can send now, otherwise the reason (for disabled menu items and buttons). */
    public static String unavailable(UiContext ctx) {
        List<AiProvider> ps = providers(ctx);
        if (ps.isEmpty()) return "No AI provider is available here";
        String first = null;
        for (AiProvider p : ps) {
            String why = p.unavailableReason();
            if (why == null) return null;
            if (first == null) first = p.label() + ": " + why;
        }
        return first + (ps.size() > 1 ? " (see Assess ▾ → AI settings…)" : "");
    }

    public static void send(UiContext ctx, Endpoint e, PromptTemplate t, String scenarioRule, PromptBuilder.Built built, AiProvider p,
                            Consumer<AiAnalysis> done) {
        ctx.app.prefs().put(PROVIDER_KEY, p.id());
        String sha = sha256(built.preview());
        Log.info("AI request: provider=" + p.id() + " template=" + t.id() + " endpoint=" + e.id() + " chars=" + built.chars()
                + " redacted=" + built.redacted() + " truncated=" + built.truncated() + " sha256=" + sha.substring(0, 16));
        ctx.aiJob(() -> {
            String response = null, error = null;
            long start = System.currentTimeMillis();
            try {
                response = p.complete(built.messages(), TEMPERATURE);
            } catch (AiException ex) {
                error = ex.getMessage();
                Log.error("AI request to " + p.id() + " failed", ex);
            } catch (RuntimeException ex) {
                error = "Unexpected error: " + ex;
                Log.error("AI request to " + p.id() + " failed", ex);
            }
            if (Thread.currentThread().isInterrupted()) return; // unloading
            AiAnalysis a = new AiAnalysis("ai-" + UUID.randomUUID(), e.id(), p.label(), t.id(), t.name(), scenarioRule, built.redacted(),
                    built.chars(), sha, response, error, System.currentTimeMillis());
            Log.info("AI response: provider=" + p.id() + " endpoint=" + e.id() + " " + (error == null ? "ok, " + response.length()
                    + " chars" : "failed") + " in " + (System.currentTimeMillis() - start) + " ms");
            ctx.model().write(() -> ctx.model().putAnalysis(a));
            SwingUtilities.invokeLater(() -> done.accept(a));
        });
    }

    static String sha256(String s) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
