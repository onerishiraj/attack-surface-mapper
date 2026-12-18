package io.attacksurfacemapper.domain;

/**
 * Strength of evidence that an endpoint exists, ordered weakest to strongest. An endpoint keeps the strongest
 * level any observation gave it. DECLARED/REFERENCED endpoints were never requested through Burp.
 */
public enum EvidenceLevel {
    DECLARED("Declared (API spec)"),
    REFERENCED("Referenced, not requested"),
    REQUEST_ONLY("Requested, no response observed"),
    CONFIRMED("Request and response observed");

    private final String label;

    EvidenceLevel(String label) {
        this.label = label;
    }

    public String label() {
        return label;
    }

    public EvidenceLevel max(EvidenceLevel other) {
        return other == null || compareTo(other) >= 0 ? this : other;
    }

    public boolean observed() {
        return this == REQUEST_ONLY || this == CONFIRMED;
    }
}
