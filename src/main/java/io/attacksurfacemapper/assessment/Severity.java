package io.attacksurfacemapper.assessment;

public enum Severity {
    INFO("Info"), LOW("Low"), MEDIUM("Medium"), HIGH("High"), CRITICAL("Critical");

    private final String label;

    Severity(String label) { this.label = label; }

    public String label() { return label; }

    @Override
    public String toString() { return label; }
}
