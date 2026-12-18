package io.attacksurfacemapper.domain;

import java.util.List;

/**
 * Normalized route: {@code template} such as {@code /home/rooms/{id}} plus per-segment detail so the original
 * values stay recoverable. {@code literalOverride} marks a path kept raw by a project rule.
 */
public record RouteTemplate(String template, List<Segment> segments, boolean literalOverride) {
    public enum Kind { LITERAL, NUMERIC, UUID, HASH, TOKEN, RULE }

    public record Segment(String raw, String normalized, Kind kind) {
        public boolean dynamic() {
            return kind != Kind.LITERAL;
        }
    }

    public boolean hasDynamicSegments() {
        return segments.stream().anyMatch(Segment::dynamic);
    }
}
