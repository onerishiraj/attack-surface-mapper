package io.attacksurfacemapper.domain;

/** A distinct operation multiplexed on one route (GraphQL operation, SOAP action, query-routed action). */
public record Operation(Kind kind, String key, String label) {
    public enum Kind { GRAPHQL, SOAP, QUERY_ACTION }
}
