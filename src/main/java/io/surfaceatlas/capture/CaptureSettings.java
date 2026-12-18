package io.surfaceatlas.capture;

import io.surfaceatlas.domain.ToolKind;

import java.util.EnumSet;
import java.util.List;
import java.util.Set;

/**
 * Operator capture choices. Defaults: Proxy + Repeater, Burp target scope, static assets kept as metadata only.
 * With BURP_SCOPE and an empty Burp scope nothing is captured (the UI explains this); Surface Atlas – Attack Surface Mapper never captures
 * everything silently.
 */
public record CaptureSettings(boolean paused, Set<ToolKind> tools, ScopeMode scopeMode, List<String> domains,
                              List<String> exclusions, ResourcePolicy resourcePolicy, int maxBodyBytes,
                              int queueCapacity, long responseTimeoutMs) {
    public enum ScopeMode { BURP_SCOPE, DOMAINS }

    public enum ResourcePolicy {
        KEEP_ALL("Keep everything"),
        METADATA_FOR_STATIC("Keep static assets as metadata only (no bodies)"),
        SKIP_STATIC("Do not record static assets");

        private final String label;

        ResourcePolicy(String label) { this.label = label; }

        public String label() { return label; }
    }

    public CaptureSettings {
        tools = tools == null || tools.isEmpty() ? EnumSet.noneOf(ToolKind.class) : EnumSet.copyOf(tools);
        domains = domains == null ? List.of() : List.copyOf(domains);
        exclusions = exclusions == null ? List.of() : List.copyOf(exclusions);
        maxBodyBytes = Math.max(0, Math.min(maxBodyBytes, 16 * 1024 * 1024));
        queueCapacity = Math.max(100, Math.min(queueCapacity, 1_000_000));
        responseTimeoutMs = Math.max(5_000, responseTimeoutMs);
    }

    public static CaptureSettings defaults() {
        return new CaptureSettings(false, EnumSet.of(ToolKind.PROXY, ToolKind.REPEATER), ScopeMode.BURP_SCOPE, List.of(),
                List.of(), ResourcePolicy.METADATA_FOR_STATIC, 256 * 1024, 10_000, 120_000);
    }

    public CaptureSettings withPaused(boolean p) {
        return new CaptureSettings(p, tools, scopeMode, domains, exclusions, resourcePolicy, maxBodyBytes, queueCapacity, responseTimeoutMs);
    }

    public CaptureSettings withTools(Set<ToolKind> t) {
        return new CaptureSettings(paused, t, scopeMode, domains, exclusions, resourcePolicy, maxBodyBytes, queueCapacity, responseTimeoutMs);
    }

    public CaptureSettings withScope(ScopeMode m, List<String> d, List<String> ex) {
        return new CaptureSettings(paused, tools, m, d, ex, resourcePolicy, maxBodyBytes, queueCapacity, responseTimeoutMs);
    }

    public CaptureSettings withResources(ResourcePolicy p, int maxBody) {
        return new CaptureSettings(paused, tools, scopeMode, domains, exclusions, p, maxBody, queueCapacity, responseTimeoutMs);
    }
}
