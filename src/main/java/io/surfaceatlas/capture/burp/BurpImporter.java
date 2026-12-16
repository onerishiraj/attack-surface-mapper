package io.surfaceatlas.capture.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import io.surfaceatlas.assessment.Finding;
import io.surfaceatlas.assessment.Severity;
import io.surfaceatlas.capture.HistorySource;
import io.surfaceatlas.capture.ImportProgress;
import io.surfaceatlas.capture.RecordImporter;
import io.surfaceatlas.domain.EvidenceLevel;
import io.surfaceatlas.domain.HttpRecord;
import io.surfaceatlas.domain.Ids;
import io.surfaceatlas.domain.Origin;
import io.surfaceatlas.domain.Provenance;
import io.surfaceatlas.domain.ScopeCheck;
import io.surfaceatlas.domain.UrlParts;
import io.surfaceatlas.model.Endpoint;
import io.surfaceatlas.model.ProjectModel;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

/**
 * Imports existing Proxy history, site map and (Professional) audit issues through supported Montoya calls only.
 * Site-map entries without a response become "referenced" endpoints, never confirmed ones. No request is replayed.
 */
public final class BurpImporter implements HistorySource {
    private final MontoyaApi api;

    public BurpImporter(MontoyaApi api) {
        this.api = api;
    }

    @Override
    public Preview preview(ScopeCheck scope, int maxBody) {
        int pt = 0, pin = 0, pnr = 0, st = 0, sin = 0, snr = 0;
        long bytes = 0;
        TreeSet<String> origins = new TreeSet<>();
        for (ProxyHttpRequestResponse p : api.proxy().history()) {
            pt++;
            Origin o = BurpMessages.origin(p.httpService());
            if (!scope.inScope(o, p.finalRequest().path())) continue;
            pin++;
            if (!p.hasResponse()) pnr++;
            if (origins.size() < 200) origins.add(o.label());
            bytes += Math.min(maxBody, p.finalRequest().body().length()) + (p.hasResponse() ? Math.min(maxBody, p.response().body().length()) : 0) + 600;
        }
        for (HttpRequestResponse rr : api.siteMap().requestResponses()) {
            st++;
            Origin o = BurpMessages.origin(rr.httpService());
            if (!scope.inScope(o, rr.request().path())) continue;
            sin++;
            if (!rr.hasResponse()) snr++;
            if (origins.size() < 200) origins.add(o.label());
        }
        int issues = 0;
        String note;
        try {
            issues = api.siteMap().issues().size();
            note = issues == 0 ? "No audit issues available (Community edition or no scan results)" : null;
        } catch (RuntimeException e) {
            note = "Audit issues not available in this Burp edition";
        }
        return new Preview(pt, pin, pnr, st, sin, snr, issues, note, List.copyOf(origins), bytes / 3); // gzip ≈ 1/3
    }

    @Override
    public Result run(Options o, RecordImporter sink, ProjectModel model, ScopeCheck scope, ImportProgress progress) {
        String note = null;
        if (o.proxyHistory()) {
            // Walk a private array and drop each Burp message as soon as it is copied, so memory held by this import
            // stays bounded by one item (records are copied into our own bytes; no Montoya object is kept).
            Object[] hist = api.proxy().history().toArray();
            int total = hist.length;
            for (int i = 0; i < total; i++) {
                ProxyHttpRequestResponse p = (ProxyHttpRequestResponse) hist[i];
                hist[i] = null;
                if (progress.cancelled()) return new Result(sink.finish(), 0, true, "Cancelled during Proxy history");
                if ((i + 1) % 200 == 0) progress.report(i + 1, total, "Proxy history");
                Origin origin = BurpMessages.origin(p.httpService());
                if (o.inScopeOnly() && !scope.inScope(origin, p.finalRequest().path())) {
                    sink.counts();
                    continue;
                }
                Instant t = p.time() == null ? Instant.now() : p.time().toInstant();
                HttpRecord r = BurpMessages.record(Provenance.BURP_PROXY_HISTORY, p.httpService(), p.finalRequest(),
                        p.hasResponse() ? p.response() : null, t, p.timingData(), "proxy:" + p.id(), o.maxBody());
                sink.add(r);
            }
            progress.report(total, total, "Proxy history");
        }
        if (o.siteMap()) {
            Object[] items = api.siteMap().requestResponses().toArray();
            int total = items.length;
            Instant now = Instant.now();
            for (int i = 0; i < total; i++) {
                HttpRequestResponse rr = (HttpRequestResponse) items[i];
                items[i] = null;
                if (progress.cancelled()) return new Result(sink.finish(), 0, true, "Cancelled during site map");
                if ((i + 1) % 200 == 0) progress.report(i + 1, total, "Site map");
                Origin origin = BurpMessages.origin(rr.httpService());
                String path = rr.request().path();
                if (o.inScopeOnly() && !scope.inScope(origin, path)) continue;
                Instant t = rr.timingData().map(td -> td.timeRequestSent() == null ? now : td.timeRequestSent().toInstant()).orElse(now);
                if (rr.hasResponse()) {
                    sink.add(BurpMessages.record(Provenance.BURP_SITE_MAP, rr.httpService(), rr.request(), rr.response(), t,
                            rr.timingData().orElse(null), null, o.maxBody()));
                } else {
                    sink.addReference(origin, rr.request().method(), path, false, EvidenceLevel.REFERENCED, Provenance.BURP_SITE_MAP,
                            t.toEpochMilli());
                }
            }
            progress.report(total, total, "Site map");
        }
        var counts = sink.finish();
        int issues = 0;
        if (o.issues()) {
            try {
                issues = importIssues(model, scope, o.inScopeOnly(), progress);
            } catch (RuntimeException e) {
                note = "Audit issues not available in this Burp edition";
            }
        }
        return new Result(counts, issues, false, note);
    }

    private int importIssues(ProjectModel model, ScopeCheck scope, boolean inScopeOnly, ImportProgress progress) {
        List<AuditIssue> issues = api.siteMap().issues();
        int n = 0;
        List<Finding> out = new ArrayList<>();
        for (AuditIssue is : issues) {
            if (progress.cancelled()) break;
            UrlParts.Absolute abs = UrlParts.parseAbsolute(is.baseUrl());
            if (abs == null) continue;
            if (inScopeOnly && !scope.inScope(abs.origin(), abs.parts().target())) continue;
            List<String> endpointIds = new ArrayList<>();
            for (HttpRequestResponse rr : is.requestResponses()) {
                String method = rr.request().method();
                String target = rr.request().pathWithoutQuery();
                model.read(() -> {
                    for (Endpoint e : model.endpoints()) {
                        if (e.origin().equals(abs.origin()) && e.method().equals(method) && e.examples().stream().anyMatch(x -> x.startsWith(target))) {
                            if (!endpointIds.contains(e.id())) endpointIds.add(e.id());
                        }
                    }
                    return null;
                });
            }
            Severity sev = switch (is.severity()) {
                case HIGH -> Severity.HIGH;
                case MEDIUM -> Severity.MEDIUM;
                case LOW -> Severity.LOW;
                default -> Severity.INFO;
            };
            Finding.Verification ver = is.severity().name().equals("FALSE_POSITIVE") ? Finding.Verification.FALSE_POSITIVE
                    : Finding.Verification.UNVERIFIED;
            String id = Ids.stable("f", "burp|" + is.name() + "|" + is.baseUrl());
            long now = System.currentTimeMillis();
            out.add(new Finding(id, is.name(), sev, ver, Finding.Source.BURP_SCANNER, endpointIds, null, null,
                    stripHtml(is.detail()) + "\n\nBurp confidence: " + is.confidence(), stripHtml(is.remediation()), List.of(),
                    List.of(is.baseUrl()), is.name(), now, now));
            n++;
        }
        model.write(() -> out.forEach(f -> {
            if (model.finding(f.id()) == null) model.putFinding(f);
        }));
        return n;
    }

    static String stripHtml(String s) {
        if (s == null) return "";
        return s.replaceAll("(?i)<br\\s*/?>|</p>|</li>", "\n").replaceAll("<[^>]{0,500}>", "").replace("&lt;", "<")
                .replace("&gt;", ">").replace("&quot;", "\"").replace("&amp;", "&").strip();
    }
}
