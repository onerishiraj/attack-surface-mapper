package io.attacksurfacemapper.capture.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import io.attacksurfacemapper.assessment.Finding;
import io.attacksurfacemapper.assessment.Severity;
import io.attacksurfacemapper.capture.HistorySource;
import io.attacksurfacemapper.capture.ImportProgress;
import io.attacksurfacemapper.capture.RecordImporter;
import io.attacksurfacemapper.domain.EvidenceLevel;
import io.attacksurfacemapper.domain.HttpRecord;
import io.attacksurfacemapper.domain.Ids;
import io.attacksurfacemapper.domain.Origin;
import io.attacksurfacemapper.domain.Provenance;
import io.attacksurfacemapper.domain.ScopeCheck;
import io.attacksurfacemapper.domain.UrlParts;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.ProjectModel;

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
        // Counted inside Burp's filter callbacks, which always answer false: Burp never builds a result list.
        int[] c = new int[6]; // proxy total, in scope, no response; site map total, in scope, no response
        long[] bytes = {0};
        TreeSet<String> origins = new TreeSet<>();
        api.proxy().history(p -> {
            try {
                c[0]++;
                Origin o = BurpMessages.origin(p.httpService());
                if (!scope.inScope(o, p.finalRequest().path())) return false;
                c[1]++;
                if (!p.hasResponse()) c[2]++;
                if (origins.size() < 200) origins.add(o.label());
                bytes[0] += Math.min(maxBody, p.finalRequest().body().length()) + (p.hasResponse() ? Math.min(maxBody, p.response().body().length()) : 0) + 600;
            } catch (RuntimeException ex) {
                skipped("preview", ex);
            }
            return false;
        });
        api.siteMap().requestResponses(node -> {
            try {
                HttpRequestResponse rr = node.requestResponse();
                if (rr == null) return false;
                c[3]++;
                Origin o = BurpMessages.origin(rr.httpService());
                if (!scope.inScope(o, rr.request().path())) return false;
                c[4]++;
                if (!rr.hasResponse()) c[5]++;
                if (origins.size() < 200) origins.add(o.label());
            } catch (RuntimeException ex) {
                skipped("preview", ex);
            }
            return false;
        });
        int issues = 0;
        String note;
        try {
            issues = api.siteMap().issues().size();
            note = issues == 0 ? "No audit issues available (Community edition or no scan results)" : null;
        } catch (RuntimeException e) {
            note = "Audit issues not available in this Burp edition";
        }
        return new Preview(c[0], c[1], c[2], c[3], c[4], c[5], issues, note, List.copyOf(origins), bytes[0] / 3); // gzip ≈ 1/3
    }

    /**
     * Streams Proxy history and the site map. Each item is handled inside Burp's own filter callback and the callback
     * always answers {@code false}, so Burp never materialises a result list and this import never holds more than
     * the item in hand: its bytes are copied (bounded by {@code maxBody}) into our own record and the Burp object is
     * dropped. Progress is a running count because the total is not known up front.
     */
    @Override
    public Result run(Options o, RecordImporter sink, ProjectModel model, ScopeCheck scope, ImportProgress progress) {
        String note = null;
        if (o.proxyHistory()) {
            long[] n = {0};
            api.proxy().history(p -> {
                if (progress.cancelled()) return false;
                try {
                    if (++n[0] % 200 == 0) progress.report(n[0], -1, "Proxy history");
                    Origin origin = BurpMessages.origin(p.httpService());
                    if (o.inScopeOnly() && !scope.inScope(origin, p.finalRequest().path())) return false;
                    Instant t = p.time() == null ? Instant.now() : p.time().toInstant();
                    sink.add(BurpMessages.record(Provenance.BURP_PROXY_HISTORY, p.httpService(), p.finalRequest(),
                            p.hasResponse() ? p.response() : null, t, p.timingData(), "proxy:" + p.id(), o.maxBody()));
                } catch (RuntimeException ex) {
                    skipped("Proxy history", ex);
                }
                return false;
            });
            if (progress.cancelled()) return new Result(sink.finish(), 0, true, "Cancelled during Proxy history");
            progress.report(n[0], n[0], "Proxy history");
        }
        if (o.siteMap()) {
            long[] n = {0};
            Instant now = Instant.now();
            api.siteMap().requestResponses(node -> {
                if (progress.cancelled()) return false;
                try {
                    HttpRequestResponse rr = node.requestResponse();
                    if (rr == null) return false;
                    if (++n[0] % 200 == 0) progress.report(n[0], -1, "Site map");
                    Origin origin = BurpMessages.origin(rr.httpService());
                    String path = rr.request().path();
                    if (o.inScopeOnly() && !scope.inScope(origin, path)) return false;
                    Instant t = rr.timingData().map(td -> td.timeRequestSent() == null ? now : td.timeRequestSent().toInstant()).orElse(now);
                    if (rr.hasResponse()) {
                        sink.add(BurpMessages.record(Provenance.BURP_SITE_MAP, rr.httpService(), rr.request(), rr.response(), t,
                                rr.timingData().orElse(null), null, o.maxBody()));
                    } else {
                        sink.addReference(origin, rr.request().method(), path, false, EvidenceLevel.REFERENCED, Provenance.BURP_SITE_MAP,
                                t.toEpochMilli());
                    }
                } catch (RuntimeException ex) {
                    skipped("Site map", ex);
                }
                return false;
            });
            if (progress.cancelled()) return new Result(sink.finish(), 0, true, "Cancelled during site map");
            progress.report(n[0], n[0], "Site map");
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

    private int skippedItems;

    /** One unreadable item never stops an import: it is skipped, and the first few are logged with their stack trace. */
    private void skipped(String phase, RuntimeException ex) {
        if (++skippedItems <= 3) io.attacksurfacemapper.util.Log.error(phase + ": skipped an item that could not be read", ex);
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
