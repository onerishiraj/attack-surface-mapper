package io.attacksurfacemapper.assessment;

/**
 * Operator-defined role/session label (Guest, User, Admin…). {@code opaqueId} is a local random identifier;
 * session tokens are never used as role identifiers.
 */
public record Role(String id, String name, String description, int color) {
    public static final String UNKNOWN = "role-unknown";
}
