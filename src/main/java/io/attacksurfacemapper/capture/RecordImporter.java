package io.attacksurfacemapper.capture;

import io.attacksurfacemapper.domain.EvidenceLevel;
import io.attacksurfacemapper.domain.HttpRecord;
import io.attacksurfacemapper.domain.Origin;
import io.attacksurfacemapper.domain.Provenance;
import io.attacksurfacemapper.domain.ResourceKind;
import io.attacksurfacemapper.domain.ResponseData;
import io.attacksurfacemapper.domain.ScopeCheck;
import io.attacksurfacemapper.graph.Ingestor;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/**
 * Common sink for every import source (Burp history/site map, HAR, XML, CSV, URL lists, specs). Applies scope,
 * resource policy and de-duplication, then feeds the ingestor in batches. Nothing is ever sent to the network.
 */
public final class RecordImporter {
    public enum Outcome { ADDED, REFERENCE, DUPLICATE, OUT_OF_SCOPE, SKIPPED_STATIC }

    private static final int BATCH = 500;
    private final Ingestor ingestor;
    private final DedupIndex dedup;
    private final CaptureSettings.ResourcePolicy policy;
    private final ScopeCheck scope;
    private final List<HttpRecord> batch = new ArrayList<>();
    private final Map<Provenance, List<Ingestor.Declared>> refs = new EnumMap<>(Provenance.class);
    private final Map<Outcome, Long> counts = new EnumMap<>(Outcome.class);

    public RecordImporter(Ingestor ingestor, DedupIndex dedup, CaptureSettings.ResourcePolicy policy, ScopeCheck scopeOrNull) {
        this.ingestor = ingestor;
        this.dedup = dedup;
        this.policy = policy;
        this.scope = scopeOrNull == null ? ScopeCheck.ALL : scopeOrNull;
    }

    public Outcome add(HttpRecord r) {
        Outcome o = classify(r);
        count(o);
        if (o != Outcome.ADDED) return o;
        HttpRecord rec = stripIfNeeded(r);
        dedup.add(rec.fingerprint(), rec.time().toEpochMilli(), rec.sourceRef);
        batch.add(rec);
        if (batch.size() >= BATCH) flushRecords();
        return o;
    }

    private Outcome classify(HttpRecord r) {
        if (!scope.inScope(r.request.origin(), r.request.target())) return Outcome.OUT_OF_SCOPE;
        if (r.sourceRef != null && dedup.seenSource(r.sourceRef)) return Outcome.DUPLICATE;
        if (dedup.isDuplicate(r.fingerprint(), r.time().toEpochMilli())) return Outcome.DUPLICATE;
        if (policy == CaptureSettings.ResourcePolicy.SKIP_STATIC) {
            ResponseData resp = r.response();
            ResourceKind k = ResourceKind.classify(r.request.url().path(), resp == null ? null : resp.contentType(), null, null);
            if (k.isStatic()) return Outcome.SKIPPED_STATIC;
        }
        return Outcome.ADDED;
    }

    private HttpRecord stripIfNeeded(HttpRecord r) {
        ResponseData resp = r.response();
        if (resp == null || resp.body() == null) return r;
        ResponseData kept = CapturePipeline.applyBodyPolicy(new CaptureSettings(false, null, CaptureSettings.ScopeMode.BURP_SCOPE,
                null, null, policy, Integer.MAX_VALUE, 100, 5000), r.request, resp);
        if (kept == resp) return r;
        HttpRecord copy = new HttpRecord(r.provenance, r.tool, r.request, kept, r.state(), r.burpMessageId, r.sourceRef, r.session, r.roleId);
        if (r.durationMs() != null) copy.duration(r.durationMs(), r.durationSource());
        return copy;
    }

    /** An endpoint known only by reference (site-map stub, URL list, spec). Never counted as observed. */
    public Outcome addReference(Origin origin, String method, String path, boolean templateIsFinal, EvidenceLevel level,
                                Provenance p, long time) {
        if (!scope.inScope(origin, path)) {
            count(Outcome.OUT_OF_SCOPE);
            return Outcome.OUT_OF_SCOPE;
        }
        String pathOnly = path;
        int q = pathOnly.indexOf('?');
        if (q >= 0 && !templateIsFinal) pathOnly = pathOnly.substring(0, q);
        refs.computeIfAbsent(p, k -> new ArrayList<>()).add(new Ingestor.Declared(origin, method == null ? "GET" : method,
                pathOnly, templateIsFinal, level, time, path));
        count(Outcome.REFERENCE);
        if (refs.get(p).size() >= BATCH) flushRefs();
        return Outcome.REFERENCE;
    }

    private void count(Outcome o) {
        counts.merge(o, 1L, Long::sum);
    }

    private void flushRecords() {
        if (batch.isEmpty()) return;
        ingestor.ingest(List.copyOf(batch));
        batch.clear();
    }

    private void flushRefs() {
        refs.forEach((p, l) -> {
            if (!l.isEmpty()) ingestor.declare(List.copyOf(l), p);
            l.clear();
        });
    }

    public Map<Outcome, Long> finish() {
        flushRecords();
        flushRefs();
        return Map.copyOf(counts);
    }

    public Map<Outcome, Long> counts() {
        return Map.copyOf(counts);
    }
}
