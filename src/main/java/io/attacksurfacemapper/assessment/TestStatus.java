package io.attacksurfacemapper.assessment;

public enum TestStatus {
    UNTESTED("Untested"), IN_PROGRESS("In progress"), PASS("Pass / tested"), FINDING("Fail / confirmed finding"),
    BLOCKED("Blocked"), NOT_APPLICABLE("Not applicable"), NEEDS_RETEST("Needs retest");

    private final String label;

    TestStatus(String label) { this.label = label; }

    /** Compact text for grid cells; the full label is shown in the editor and tooltip. */
    public String shortLabel() {
        return switch (this) {
            case UNTESTED -> "—";
            case IN_PROGRESS -> "In progress";
            case PASS -> "Pass";
            case FINDING -> "Finding";
            case BLOCKED -> "Blocked";
            case NOT_APPLICABLE -> "N/A";
            case NEEDS_RETEST -> "Retest";
        };
    }

    public String label() { return label; }

    /** Counted as covered in the coverage numerator: a human recorded an outcome. */
    public boolean covered() { return this == PASS || this == FINDING; }
}
