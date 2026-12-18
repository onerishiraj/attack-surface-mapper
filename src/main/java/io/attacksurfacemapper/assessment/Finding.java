package io.attacksurfacemapper.assessment;

import java.util.List;

/**
 * A finding. Imported scanner issues stay UNVERIFIED until a human verifies them; nothing becomes a finding from
 * status codes or "interesting" parameters alone.
 */
public record Finding(String id, String title, Severity severity, Verification verification, Source source,
                      List<String> endpointIds, String roleId, String categoryId, String description,
                      String remediation, List<Long> evidenceRecordIds, List<String> links, String externalType,
                      long created, long updated) {
    public enum Verification {
        UNVERIFIED, VERIFIED, FALSE_POSITIVE;

        @Override
        public String toString() {
            return switch (this) {
                case UNVERIFIED -> "Unverified";
                case VERIFIED -> "Verified";
                case FALSE_POSITIVE -> "False positive";
            };
        }
    }

    public enum Source { MANUAL, BURP_SCANNER, IMPORTED }

    public Finding {
        endpointIds = endpointIds == null ? List.of() : List.copyOf(endpointIds);
        evidenceRecordIds = evidenceRecordIds == null ? List.of() : List.copyOf(evidenceRecordIds);
        links = links == null ? List.of() : List.copyOf(links);
        description = description == null ? "" : description;
        remediation = remediation == null ? "" : remediation;
    }

    public boolean open() {
        return verification != Verification.FALSE_POSITIVE;
    }
}
