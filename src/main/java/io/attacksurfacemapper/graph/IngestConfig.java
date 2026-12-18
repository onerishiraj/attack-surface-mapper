package io.attacksurfacemapper.graph;

import io.attacksurfacemapper.domain.Normalizer;
import io.attacksurfacemapper.domain.OperationDetector;
import io.attacksurfacemapper.domain.ParamExtractor;
import io.attacksurfacemapper.domain.ScopeCheck;

/**
 * Immutable ingestion settings. Replaced as a whole when the operator changes settings, so the worker always
 * sees a consistent configuration.
 */
public record IngestConfig(Normalizer normalizer, OperationDetector operations, ParamExtractor params, ScopeCheck scope,
                           boolean refererEdges, boolean linkEdges, boolean temporalEdges, long temporalWindowMs,
                           int maxLinksPerPage, boolean recordStaticInWorkflows) {
    public static IngestConfig defaults(ScopeCheck scope) {
        return new IngestConfig(new Normalizer(Normalizer.Settings.defaults()), OperationDetector.defaults(),
                new ParamExtractor(true), scope, true, true, false, 1500, 300, false);
    }

    public IngestConfig withNormalizer(Normalizer n) {
        return new IngestConfig(n, operations, params, scope, refererEdges, linkEdges, temporalEdges, temporalWindowMs,
                maxLinksPerPage, recordStaticInWorkflows);
    }

    public IngestConfig withScope(ScopeCheck s) {
        return new IngestConfig(normalizer, operations, params, s, refererEdges, linkEdges, temporalEdges, temporalWindowMs,
                maxLinksPerPage, recordStaticInWorkflows);
    }

    public IngestConfig withEdges(boolean referer, boolean links, boolean temporal) {
        return new IngestConfig(normalizer, operations, params, scope, referer, links, temporal, temporalWindowMs,
                maxLinksPerPage, recordStaticInWorkflows);
    }
}
