package io.attacksurfacemapper.extension;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.PassiveScanCheck;
import io.attacksurfacemapper.capture.burp.BurpMessages;
import io.attacksurfacemapper.domain.HttpRecord;
import io.attacksurfacemapper.domain.Provenance;
import io.attacksurfacemapper.graph.IngestConfig;
import io.attacksurfacemapper.graph.Ingestor;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.security.Scenario;
import io.attacksurfacemapper.security.ScenarioEngine;
import io.attacksurfacemapper.util.Log;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Burp Professional only: reports the configuration observations that overlap Burp's own passive checks as Burp
 * scanner issues, so they appear with Burp's other issues. It runs the same rules the Security tab uses on a
 * throw-away, one-message model built from the message Burp passes in, so results never drift from the tab. It only
 * reads that message: nothing is sent, changed or kept. Issue text names cookies, headers and parameters but never
 * includes their values, and every piece of it is HTML-escaped because Burp renders issue text as HTML.
 */
final class PassiveObservationCheck implements PassiveScanCheck {
    /** Rule id → Burp severity. Only these rules are raised; the other Security-tab ideas are test ideas, not issues. */
    static final Map<String, AuditIssueSeverity> RULES = Map.of(
            "cors", AuditIssueSeverity.MEDIUM,
            "cleartext", AuditIssueSeverity.MEDIUM,
            "cookie-flags", AuditIssueSeverity.LOW,
            "error-disclosure", AuditIssueSeverity.LOW,
            "secret-in-url", AuditIssueSeverity.LOW,
            "security-headers", AuditIssueSeverity.INFORMATION,
            "version-disclosure", AuditIssueSeverity.INFORMATION,
            "cache-sensitive", AuditIssueSeverity.INFORMATION);
    /** Rules about the whole site rather than one URL: reported once per origin. */
    static final java.util.Set<String> SITE_WIDE = java.util.Set.of("security-headers", "version-disclosure");
    static final int MAX_BODY = 64 * 1024;

    private final java.util.concurrent.atomic.AtomicInteger failures = new java.util.concurrent.atomic.AtomicInteger();

    @Override
    public String checkName() { return io.attacksurfacemapper.Product.NAME + " observations"; }

    @Override
    public AuditResult doCheck(HttpRequestResponse rr) {
        try {
            if (rr == null || rr.request() == null || !rr.hasResponse()) return AuditResult.auditResult(List.of());
            return AuditResult.auditResult(issues(rr));
        } catch (RuntimeException e) {
            if (failures.incrementAndGet() <= 3) Log.error("Passive observation check skipped a message", e);
            return AuditResult.auditResult(List.of());
        }
    }

    List<AuditIssue> issues(HttpRequestResponse rr) {
        HttpRecord rec = BurpMessages.record(Provenance.LIVE, rr.httpService(), rr.request(), rr.response(), Instant.now(),
                null, null, MAX_BODY);
        ProjectModel m = new ProjectModel();
        new Ingestor(m, () -> IngestConfig.defaults((o, t) -> true), new AtomicLong()).ingest(List.of(rec));
        List<AuditIssue> out = new ArrayList<>();
        List<Endpoint> eps = m.read(() -> List.copyOf(m.endpoints()));
        for (Endpoint e : eps) {
            for (Scenario s : m.read(() -> ScenarioEngine.evaluate(m, e))) {
                AuditIssueSeverity sev = RULES.get(s.ruleId());
                if (sev == null) continue;
                String url = SITE_WIDE.contains(s.ruleId()) ? e.origin().label() + "/" : urlWithoutQuery(rr.request().url());
                out.add(AuditIssue.auditIssue(s.title(), detail(s), remediation(s.ruleId()), url, sev,
                        s.confidence() == Scenario.Confidence.LOW ? AuditIssueConfidence.TENTATIVE : AuditIssueConfidence.FIRM,
                        background(s), null, sev, rr));
            }
        }
        return out;
    }

    /** Same issue on the same URL (or origin, for site-wide rules) is reported once. */
    @Override
    public ConsolidationAction consolidateIssues(AuditIssue existing, AuditIssue next) {
        return existing.name().equals(next.name()) && existing.baseUrl().equals(next.baseUrl())
                ? ConsolidationAction.KEEP_EXISTING : ConsolidationAction.KEEP_BOTH;
    }

    static String urlWithoutQuery(String url) {
        int q = url.indexOf('?');
        int h = url.indexOf('#');
        int cut = q < 0 ? h : h < 0 ? q : Math.min(q, h);
        return cut < 0 ? url : url.substring(0, cut);
    }

    static String detail(Scenario s) {
        StringBuilder b = new StringBuilder("<p>Observed in this response:</p><ul>");
        for (String ev : s.evidence()) b.append("<li>").append(esc(ev)).append("</li>");
        b.append("</ul><p>Next steps:</p><ul>");
        for (String st : s.steps()) b.append("<li>").append(esc(st)).append("</li>");
        return b.append("</ul>").toString();
    }

    static String background(Scenario s) {
        return "<p>" + esc(s.owasp().label() + (s.api() == null ? "" : " · " + s.api())) + ". Reported by " + esc(io.attacksurfacemapper.Product.NAME)
                + " from passive observation of this message; no request was sent.</p>";
    }

    static String remediation(String ruleId) {
        return esc(switch (ruleId) {
            case "cors" -> "Allow only trusted origins explicitly; never reflect the request's Origin together with Access-Control-Allow-Credentials.";
            case "cleartext" -> "Serve authentication and session traffic over HTTPS only, redirect HTTP to HTTPS and enable HSTS.";
            case "cookie-flags" -> "Set Secure, HttpOnly and an appropriate SameSite attribute on session cookies.";
            case "error-disclosure" -> "Return generic error messages; log details on the server only.";
            case "secret-in-url" -> "Move secrets and tokens out of the query string into headers or the request body.";
            case "security-headers" -> "Add Content-Security-Policy, X-Content-Type-Options, frame protection and (over HTTPS) Strict-Transport-Security.";
            case "version-disclosure" -> "Remove or genericise version numbers in Server and X-Powered-By style headers.";
            case "cache-sensitive" -> "Send Cache-Control: no-store (or private) on authenticated and sensitive responses.";
            default -> "";
        });
    }

    static String esc(String s) {
        if (s == null) return "";
        StringBuilder b = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '<' -> b.append("&lt;");
                case '>' -> b.append("&gt;");
                case '&' -> b.append("&amp;");
                case '"' -> b.append("&quot;");
                case '\'' -> b.append("&#39;");
                default -> b.append(c);
            }
        }
        return b.toString();
    }
}
