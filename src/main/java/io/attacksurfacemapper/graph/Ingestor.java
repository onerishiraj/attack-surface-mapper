package io.attacksurfacemapper.graph;

import io.attacksurfacemapper.domain.EvidenceLevel;
import io.attacksurfacemapper.domain.HttpRecord;
import io.attacksurfacemapper.domain.Operation;
import io.attacksurfacemapper.domain.Origin;
import io.attacksurfacemapper.domain.ParamObservation;
import io.attacksurfacemapper.domain.Provenance;
import io.attacksurfacemapper.domain.RequestData;
import io.attacksurfacemapper.domain.ResourceKind;
import io.attacksurfacemapper.domain.ResponseData;
import io.attacksurfacemapper.domain.RouteTemplate;
import io.attacksurfacemapper.domain.UrlParts;
import io.attacksurfacemapper.model.Confidence;
import io.attacksurfacemapper.model.EdgeType;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.EvidenceRef;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.model.Recording;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;

/**
 * Turns observations into canonical endpoints and typed, evidenced relationships. Runs on the single ingestion
 * worker thread; every model mutation happens inside {@code model.write}.
 *
 * Relationship rules: redirects need a 3xx + Location; referer edges need a Referer header; link edges need the
 * link in an observed HTML response; workflow edges only exist inside a user-started recording; temporal edges are
 * optional, low confidence and scoped to one origin + session + tool, never across hosts or tools.
 */
public final class Ingestor {
    private final ProjectModel model;
    private final Supplier<IngestConfig> config;
    private final AtomicLong recordIds;
    private final Map<String, Long[]> lastByLane = new HashMap<>();
    private final Map<String, String> lastEndpointByLane = new HashMap<>();

    public Ingestor(ProjectModel model, Supplier<IngestConfig> config, AtomicLong recordIds) {
        this.model = model;
        this.config = config;
        this.recordIds = recordIds;
    }

    public AtomicLong recordIds() {
        return recordIds;
    }

    /** Ingests a batch of records (new observations). Records with a response are fully processed. */
    public synchronized void ingest(List<HttpRecord> batch) {
        if (batch.isEmpty()) return;
        IngestConfig cfg = config.get();
        model.write(() -> {
            List<Endpoint> created = new ArrayList<>();
            for (HttpRecord r : batch) {
                int before = model.endpointCount();
                Endpoint e = observe(cfg, r);
                if (model.endpointCount() > before) created.add(e);
            }
            if (!created.isEmpty()) GroupClassifier.classify(model, created);
        });
    }

    /** Applies late responses (or timeouts) to records that were ingested while pending. */
    public synchronized void resolve(List<HttpRecord> batch) {
        if (batch.isEmpty()) return;
        IngestConfig cfg = config.get();
        model.write(() -> {
            for (HttpRecord r : batch) {
                ResourceKind kind = kindOf(r);
                model.resolveResponse(r, ResponseShape.fields(r.response()), kind);
                Endpoint re = r.endpointId() == null ? null : model.endpoint(r.endpointId());
                if (re != null) io.attacksurfacemapper.security.SecurityObserver.observeResponse(re.security(), r);
                if (r.roleId == null && r.recordingId() != null) {
                    io.attacksurfacemapper.model.Recording rec = model.recording(r.recordingId());
                    if (rec != null && rec.roleId != null) model.attributeRole(r, rec.roleId);
                }
                model.recordChanged(r);
                if (r.response() != null) responseRelations(cfg, r, model.endpoint(r.endpointId()));
            }
        });
    }

    private Endpoint observe(IngestConfig cfg, HttpRecord r) {
        if (r.id() == 0) r.assignId(recordIds.incrementAndGet());
        RequestData req = r.request;
        UrlParts url = req.url();
        RouteTemplate route = cfg.normalizer().normalize(req.origin(), url.path());
        Operation op = cfg.operations().detect(req.method(), url, req.headers(), req.body());
        List<ParamObservation> params = cfg.params().extract(route, url, req.headers(), req.body(), op);
        ResourceKind kind = kindOf(r);
        Endpoint e = model.observe(r, req.origin(), route.template(), op, kind, params, ResponseShape.fields(r.response()));
        io.attacksurfacemapper.security.SecurityObserver.observeRequest(e.security(), r);
        if (r.response() != null) io.attacksurfacemapper.security.SecurityObserver.observeResponse(e.security(), r);
        model.recordChanged(r);
        recordWorkflow(cfg, r, e);
        if (cfg.refererEdges()) referer(cfg, r, e);
        if (cfg.temporalEdges()) temporal(cfg, r, e);
        if (r.response() != null) responseRelations(cfg, r, e);
        return e;
    }

    static ResourceKind kindOf(HttpRecord r) {
        ResponseData resp = r.response();
        return ResourceKind.classify(r.request.url().path(), resp == null ? null : resp.contentType(),
                r.request.header("Content-Type"), r.request.header("Accept"));
    }

    private void responseRelations(IngestConfig cfg, HttpRecord r, Endpoint e) {
        if (e == null) return;
        ResponseData resp = r.response();
        int st = resp.status();
        long t = r.time().toEpochMilli();
        if (st >= 300 && st < 400) {
            String loc = resp.header("Location");
            UrlParts.Absolute target = UrlParts.resolve(r.request.origin(), r.request.url().path(), loc);
            if (target != null && cfg.scope().inScope(target.origin(), target.parts().target())) {
                String method = (st == 307 || st == 308) ? r.request.method() : "GET";
                Endpoint dest = reference(cfg, target, method, EvidenceLevel.REFERENCED, Provenance.REDIRECT_LOCATION, t);
                model.relate(EdgeType.REDIRECTS, e.id(), dest.id(), null, Confidence.CONFIRMED, t,
                        new EvidenceRef(r.id(), t, st + " Location: " + abbreviate(io.attacksurfacemapper.domain.Redaction.target(loc), 200)), r.provenance);
            }
        }
        if (cfg.linkEdges() && resp.body() != null && st >= 200 && st < 300) {
            String ct = resp.contentType() == null ? "" : resp.contentType().toLowerCase(Locale.ROOT);
            if (ct.contains("html") && resp.body().length <= 2_000_000) links(cfg, r, e, new String(resp.body(), StandardCharsets.UTF_8), t);
        }
    }

    private void links(IngestConfig cfg, HttpRecord r, Endpoint page, String html, long t) {
        String base = LinkExtractor.baseHref(html);
        Origin origin = r.request.origin();
        String basePath = r.request.url().path();
        if (base != null) {
            UrlParts.Absolute b = UrlParts.resolve(origin, basePath, base);
            if (b != null) {
                origin = b.origin();
                basePath = b.parts().path();
            }
        }
        for (LinkExtractor.Link l : LinkExtractor.extract(html, cfg.maxLinksPerPage())) {
            UrlParts.Absolute target = UrlParts.resolve(origin, basePath, l.url());
            if (target == null || !cfg.scope().inScope(target.origin(), target.parts().target())) continue;
            Endpoint dest = reference(cfg, target, l.method(), EvidenceLevel.REFERENCED, Provenance.LINK_EXTRACTION, t);
            if (dest.id().equals(page.id())) continue;
            if (model.edge(io.attacksurfacemapper.model.Edge.idFor(EdgeType.LINKS, page.id(), dest.id(), null)) != null) continue;
            model.relate(EdgeType.LINKS, page.id(), dest.id(), null, Confidence.HIGH, t,
                    new EvidenceRef(r.id(), t, "<" + l.kind() + "> " + abbreviate(io.attacksurfacemapper.domain.Redaction.target(l.url()), 200)), Provenance.LINK_EXTRACTION);
        }
    }

    private void referer(IngestConfig cfg, HttpRecord r, Endpoint e) {
        String ref = r.request.header("Referer");
        if (ref == null) return;
        UrlParts.Absolute src = UrlParts.parseAbsolute(ref);
        if (src == null || !cfg.scope().inScope(src.origin(), src.parts().target())) return;
        long t = r.time().toEpochMilli();
        Endpoint from = reference(cfg, src, "GET", EvidenceLevel.REFERENCED, Provenance.REFERER_HEADER, t);
        if (from.id().equals(e.id())) return;
        model.relate(EdgeType.REFERER, from.id(), e.id(), null, Confidence.MEDIUM, t,
                new EvidenceRef(r.id(), t, "Referer: " + abbreviate(stripQuery(ref), 200)), Provenance.REFERER_HEADER);
    }

    private void temporal(IngestConfig cfg, HttpRecord r, Endpoint e) {
        if (r.provenance != Provenance.LIVE && r.provenance != Provenance.BURP_PROXY_HISTORY) return;
        String lane = r.request.origin().key() + "|" + r.session + "|" + r.tool;
        long t = r.time().toEpochMilli();
        Long[] prev = lastByLane.get(lane);
        String prevEp = lastEndpointByLane.get(lane);
        if (prev != null && prevEp != null && !prevEp.equals(e.id()) && t - prev[0] >= 0 && t - prev[0] <= cfg.temporalWindowMs()) {
            model.relate(EdgeType.TEMPORAL, prevEp, e.id(), null, Confidence.LOW, t,
                    new EvidenceRef(r.id(), t, (t - prev[0]) + " ms after previous request in same origin/session/tool"), r.provenance);
        }
        lastByLane.put(lane, new Long[]{t});
        lastEndpointByLane.put(lane, e.id());
    }

    private void recordWorkflow(IngestConfig cfg, HttpRecord r, Endpoint e) {
        if (r.provenance != Provenance.LIVE) return;
        if (!cfg.recordStaticInWorkflows() && (e.resourceKind().isStatic() || e.resourceKind().isScriptLike())) return;
        for (Recording rec : new ArrayList<>(model.recordings())) {
            if (!rec.accepts(r.request.origin().key()) || rec.steps.size() >= Recording.MAX_STEPS) continue;
            long t = r.time().toEpochMilli();
            Recording.Step prev = rec.steps.isEmpty() ? null : rec.steps.get(rec.steps.size() - 1);
            boolean concurrent = prev != null && t - prev.time() < rec.concurrencyWindowMs;
            rec.steps.add(new Recording.Step(r.id(), e.id(), t, concurrent));
            r.recordingId(rec.id);
            if (rec.roleId != null && r.roleId == null) model.attributeRole(r, rec.roleId);
            if (prev != null && !prev.endpointId().equals(e.id())) {
                model.relate(EdgeType.WORKFLOW, prev.endpointId(), e.id(), rec.id, concurrent ? Confidence.LOW : Confidence.MEDIUM, t,
                        new EvidenceRef(r.id(), t, "step " + rec.steps.size() + " of \"" + rec.name + "\""
                                + (concurrent ? " — arrived " + (t - prev.time()) + " ms after previous step; may be parallel" : "")),
                        Provenance.LIVE);
            }
            model.putRecording(rec);
        }
    }

    private Endpoint reference(IngestConfig cfg, UrlParts.Absolute target, String method, EvidenceLevel level, Provenance p, long t) {
        RouteTemplate route = cfg.normalizer().normalize(target.origin(), target.parts().path());
        ResourceKind kind = ResourceKind.classify(target.parts().path(), null, null, null);
        return model.ensureEndpoint(target.origin(), method, route.template(), null, level, p, t, target.parts().target(), kind);
    }

    static String abbreviate(String s, int max) {
        if (s == null) return "";
        return s.length() <= max ? s : s.substring(0, max) + "…";
    }

    static String stripQuery(String url) {
        int q = url.indexOf('?');
        return q < 0 ? url : url.substring(0, q) + "?…";
    }

    /** Endpoints implicitly referenced by imported specifications (OpenAPI, sitemap.xml, URL lists). */
    public synchronized void declare(List<Declared> items, Provenance p) {
        IngestConfig cfg = config.get();
        model.write(() -> {
            List<Endpoint> created = new ArrayList<>();
            for (Declared d : items) {
                RouteTemplate route = d.templateIsFinal() ? null : cfg.normalizer().normalize(d.origin(), d.path());
                String template = route == null ? d.path() : route.template();
                int before = model.endpointCount();
                Endpoint e = model.ensureEndpoint(d.origin(), d.method(), template, null, d.level(), p, d.time(), d.example(),
                        ResourceKind.classify(d.path(), null, null, null));
                if (model.endpointCount() > before) created.add(e);
            }
            if (!created.isEmpty()) GroupClassifier.classify(model, created);
        });
    }

    public record Declared(Origin origin, String method, String path, boolean templateIsFinal, EvidenceLevel level, long time, String example) {}

    public static Set<String> noFields() {
        return Set.of();
    }
}
