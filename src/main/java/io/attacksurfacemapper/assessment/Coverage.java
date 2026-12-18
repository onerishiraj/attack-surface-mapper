package io.attacksurfacemapper.assessment;

import io.attacksurfacemapper.domain.EvidenceLevel;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.ProjectModel;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * Coverage with an explicit definition. Denominator: visible, non-static endpoints that were actually observed
 * (request-only or confirmed) times the active checklist categories. A pair counts as covered when at least one
 * role has PASS or FINDING for it; NOT_APPLICABLE pairs leave the denominator.
 */
public final class Coverage {
    public record Result(int endpoints, int categories, int applicablePairs, int coveredPairs, int endpointsWithAnyTest,
                         int inProgress, int needsRetest) {
        public double ratio() {
            return applicablePairs == 0 ? 0 : (double) coveredPairs / applicablePairs;
        }

        public String explain() {
            return coveredPairs + " of " + applicablePairs + " endpoint × category pairs have a recorded outcome (pass or finding) "
                    + "across " + endpoints + " observed endpoints and " + categories + " categories; not-applicable pairs are excluded. "
                    + "Coverage shows what was recorded, not that the application is secure.";
        }
    }

    private Coverage() {}

    public static boolean counted(Endpoint e, ProjectModel m) {
        return e.evidence().compareTo(EvidenceLevel.REQUEST_ONLY) >= 0 && !e.resourceKind().isStatic() && !e.resourceKind().isScriptLike()
                && !m.annotation(e.id()).hidden();
    }

    /** Must be called inside model.read(). */
    public static Result compute(ProjectModel m) {
        int cats = m.categories().size();
        Map<String, Map<String, TestStatus>> best = new HashMap<>();
        Set<String> anyTest = new HashSet<>();
        int inProgress = 0, retest = 0;
        for (TestResult t : m.tests()) {
            if (t.status() == TestStatus.UNTESTED) continue;
            anyTest.add(t.endpointId());
            if (t.status() == TestStatus.IN_PROGRESS) inProgress++;
            if (t.status() == TestStatus.NEEDS_RETEST) retest++;
            best.computeIfAbsent(t.endpointId(), k -> new HashMap<>()).merge(t.categoryId(), t.status(), Coverage::stronger);
        }
        int eps = 0, applicable = 0, covered = 0, withTest = 0;
        for (Endpoint e : m.endpoints()) {
            if (!counted(e, m)) continue;
            eps++;
            if (anyTest.contains(e.id())) withTest++;
            Map<String, TestStatus> byCat = best.getOrDefault(e.id(), Map.of());
            for (TestCategory c : m.categories()) {
                TestStatus s = byCat.get(c.id());
                if (s == TestStatus.NOT_APPLICABLE) continue;
                applicable++;
                if (s != null && s.covered()) covered++;
            }
        }
        return new Result(eps, cats, applicable, covered, withTest, inProgress, retest);
    }

    /** Status of one endpoint for heatmaps: 0 = untested, 1 = in progress, 2 = partially covered, 3 = fully covered. */
    public static double endpointRatio(ProjectModel m, String endpointId) {
        int cats = 0, cov = 0;
        Map<String, TestStatus> byCat = new HashMap<>();
        for (TestResult t : m.tests()) {
            if (t.endpointId().equals(endpointId) && t.status() != TestStatus.UNTESTED) byCat.merge(t.categoryId(), t.status(), Coverage::stronger);
        }
        for (TestCategory c : m.categories()) {
            TestStatus s = byCat.get(c.id());
            if (s == TestStatus.NOT_APPLICABLE) continue;
            cats++;
            if (s != null && s.covered()) cov++;
        }
        return cats == 0 ? 0 : (double) cov / cats;
    }

    static TestStatus stronger(TestStatus a, TestStatus b) {
        return rank(a) >= rank(b) ? a : b;
    }

    private static int rank(TestStatus s) {
        return switch (s) {
            case FINDING -> 6;
            case PASS -> 5;
            case NEEDS_RETEST -> 4;
            case IN_PROGRESS -> 3;
            case BLOCKED -> 2;
            case NOT_APPLICABLE -> 1;
            default -> 0;
        };
    }
}
