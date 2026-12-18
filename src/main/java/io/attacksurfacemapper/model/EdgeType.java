package io.attacksurfacemapper.model;

/** Typed relationship meanings. {@code heuristic} edges are drawn dashed and can be hidden as a class. */
public enum EdgeType {
    CONTAINS("Contains", "URL hierarchy or assigned parent — not a navigation event", false, false),
    LINKS("Linked / referenced", "Link, form action or resource reference in an observed response", false, true),
    REDIRECTS("Redirects to", "Observed 3xx status with Location header", true, false),
    REFERER("Observed referring page", "Referer header was present; does not prove causality", false, true),
    WORKFLOW("Recorded workflow transition", "Order of requests inside a user-started recording", true, false),
    TEMPORAL("Temporal adjacency", "Requests observed close together; low confidence, not causal", false, true),
    FUNCTION("Belongs to functionality", "Rule-suggested or human-confirmed group membership", false, false),
    MANUAL("Manual relationship", "Created by the operator", true, false),
    SHARED_SCHEMA("Shared parameter / schema", "Similar parameter names or shapes; not proof of data dependency", false, true),
    DECLARED("Declared by API spec", "Present in an imported OpenAPI/Swagger or sitemap document", false, true);

    private final String label;
    private final String meaning;
    private final boolean directed;
    private final boolean heuristic;

    EdgeType(String label, String meaning, boolean directed, boolean heuristic) {
        this.label = label;
        this.meaning = meaning;
        this.directed = directed;
        this.heuristic = heuristic;
    }

    public String label() { return label; }
    public String meaning() { return meaning; }
    /** Whether an arrow is meaningful. Hierarchy and association edges are drawn without arrowheads. */
    public boolean directed() { return directed; }
    public boolean heuristic() { return heuristic; }
}
