package io.attacksurfacemapper.model;

public enum Confidence {
    CONFIRMED("Confirmed by protocol evidence"),
    USER("Confirmed by operator"),
    HIGH("High"),
    MEDIUM("Medium"),
    LOW("Low — heuristic");

    private final String label;

    Confidence(String label) { this.label = label; }

    public String label() { return label; }
}
