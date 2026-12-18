package io.attacksurfacemapper.export;

import java.util.Set;

/**
 * What an export contains. {@code endpointIds == null} means the whole project. Redaction is on unless the
 * operator explicitly chooses a full-fidelity export.
 */
public record ExportOptions(String scopeLabel, Set<String> endpointIds, boolean redact, boolean includeEvidence,
                            int evidencePerEndpoint, boolean includeNotes) {
    public static ExportOptions defaults() {
        return new ExportOptions("Whole project", null, true, false, 3, true);
    }

    public ExportOptions withEvidence(boolean on) {
        return new ExportOptions(scopeLabel, endpointIds, redact, on, evidencePerEndpoint, includeNotes);
    }

    public ExportOptions withRedact(boolean on) {
        return new ExportOptions(scopeLabel, endpointIds, on, includeEvidence, evidencePerEndpoint, includeNotes);
    }

    public ExportOptions withScope(String label, Set<String> ids) {
        return new ExportOptions(label, ids == null ? null : Set.copyOf(ids), redact, includeEvidence, evidencePerEndpoint, includeNotes);
    }

    public ExportOptions withNotes(boolean on) {
        return new ExportOptions(scopeLabel, endpointIds, redact, includeEvidence, evidencePerEndpoint, on);
    }
}
