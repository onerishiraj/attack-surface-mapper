package io.attacksurfacemapper.security;

import java.util.List;

/**
 * A test idea for one endpoint, derived from observed traffic. Not a finding: it says what to try and why this endpoint
 * is a candidate. {@code confidence} rates how strongly the observations point at the scenario, not how likely a
 * vulnerability is.
 */
public record Scenario(String endpointId, String ruleId, String title, Owasp owasp, String api, Confidence confidence,
                       String categoryId, List<String> evidence, List<String> steps) {
    public Scenario {
        evidence = List.copyOf(evidence);
        steps = List.copyOf(steps);
    }

    public String id() { return endpointId + ":" + ruleId; }

    public enum Confidence {
        LOW("Low"), MEDIUM("Medium"), HIGH("High");

        private final String label;

        Confidence(String label) { this.label = label; }

        @Override
        public String toString() { return label; }
    }

    /** OWASP Top 10 (2021) categories. */
    public enum Owasp {
        A01("A01:2021 Broken Access Control"),
        A02("A02:2021 Cryptographic Failures"),
        A03("A03:2021 Injection"),
        A04("A04:2021 Insecure Design"),
        A05("A05:2021 Security Misconfiguration"),
        A06("A06:2021 Vulnerable and Outdated Components"),
        A07("A07:2021 Identification and Authentication Failures"),
        A08("A08:2021 Software and Data Integrity Failures"),
        A09("A09:2021 Security Logging and Monitoring Failures"),
        A10("A10:2021 Server-Side Request Forgery");

        private final String label;

        Owasp(String label) { this.label = label; }

        public String label() { return label; }

        @Override
        public String toString() { return label; }
    }
}
