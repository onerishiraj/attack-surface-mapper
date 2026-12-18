package io.attacksurfacemapper.assessment;

import java.util.List;

/** Human-entered test state for endpoint × role × category. roleId "*" means "any / not role-specific". */
public record TestResult(String endpointId, String roleId, String categoryId, TestStatus status, String note,
                         List<Long> evidenceRecordIds, Severity severity, long updated) {
    public static final String ANY_ROLE = "*";

    public TestResult {
        evidenceRecordIds = evidenceRecordIds == null ? List.of() : List.copyOf(evidenceRecordIds);
        note = note == null ? "" : note;
        roleId = roleId == null ? ANY_ROLE : roleId;
    }

    public String key() {
        return key(endpointId, roleId, categoryId);
    }

    public static String key(String endpointId, String roleId, String categoryId) {
        return endpointId + "|" + (roleId == null ? ANY_ROLE : roleId) + "|" + categoryId;
    }
}
