package io.attacksurfacemapper.assessment;

import io.attacksurfacemapper.fixture.Fx;
import io.attacksurfacemapper.graph.EndpointFilter;
import io.attacksurfacemapper.graph.GroupClassifier;
import io.attacksurfacemapper.graph.Ingestor;
import io.attacksurfacemapper.model.EdgeType;
import io.attacksurfacemapper.model.FunctionGroup;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.model.Recording;
import io.attacksurfacemapper.model.Snapshot;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class AssessmentTest {
    @Test
    void snapshotDiffReportsAddedRemovedAndChangedEndpoints() {
        ProjectModel m = new ProjectModel();
        Ingestor ing = Fx.ingestor(m);
        ing.ingest(List.of(Fx.get("/a").build(), Fx.get("/b").status(200).build()));
        Snapshot before = m.read(() -> Snapshots.capture(m, "baseline", "staging", "", "n1"));
        ing.ingest(List.of(Fx.get("/b").status(500).build(), Fx.get("/c?x=1").build()));
        Snapshot after = m.read(() -> Snapshots.capture(m, "after", "staging", "", "n1"));
        Snapshots.Diff d = Snapshots.diff(before, after);
        assertEquals(1, d.count(Snapshots.Change.ADDED));
        assertEquals(1, d.count(Snapshots.Change.CHANGED));
        assertEquals(1, d.count(Snapshots.Change.UNCHANGED));
        Snapshots.EntryDiff b = d.entries().values().stream().filter(x -> x.change() == Snapshots.Change.CHANGED).findFirst().orElseThrow();
        assertTrue(b.details().stream().anyMatch(s -> s.contains("+status 500")), b.details().toString());
        Snapshots.Diff back = Snapshots.diff(after, before);
        assertEquals(1, back.count(Snapshots.Change.REMOVED));
        assertFalse(d.normalizationDiffers());
        Snapshot other = new Snapshot("x", "x", 0, null, null, Set.of(), "n2", after.endpoints());
        assertTrue(Snapshots.diff(before, other).normalizationDiffers(), "warn when normalization rules differ");
    }

    @Test
    void accessMatrixUsesOnlyAttributedObservationsAndFlagsLoginPages() {
        ProjectModel m = new ProjectModel();
        m.write(() -> Defaults.roles().forEach(m::putRole));
        Ingestor ing = Fx.ingestor(m);
        ing.ingest(List.of(
                Fx.get("/admin/users").role("role-admin").status(200).build(),
                Fx.get("/admin/users").role("role-user").status(403).build(),
                Fx.get("/admin/users").role("role-guest").status(200).respBody("text/html", "<form><input type=\"password\" name=p></form>").build(),
                Fx.get("/admin/users").status(200).build())); // unattributed: not in any role column
        AccessMatrix.Result r = m.read(() -> AccessMatrix.build(m, new EndpointFilter()));
        AccessMatrix.Row row = r.rows().get(0);
        assertEquals(AccessMatrix.Signal.ALLOWED, row.cells().get("role-admin").signal());
        assertEquals(AccessMatrix.Signal.DENIED, row.cells().get("role-user").signal());
        assertEquals(AccessMatrix.Signal.LOGIN_LIKE, row.cells().get("role-guest").signal(), "200 with a password form is not 'allowed'");
        assertEquals(1L, row.cells().get("role-admin").statuses().get(200), "unattributed observation not counted for any role");
        assertTrue(row.rolesDiffer());
    }

    @Test
    void recorderCreatesOrderedWorkflowOnlyWhileActive() {
        ProjectModel m = new ProjectModel();
        Ingestor ing = Fx.ingestor(m);
        ing.ingest(List.of(Fx.get("/before").at(0).build()));
        Recording r = m.write(() -> Recorder.start(m, "checkout", "role-user", null, Set.of()));
        ing.ingest(List.of(Fx.get("/cart").at(10_000).build(), Fx.req("POST", "/checkout").at(12_000).build(), Fx.get("/done").at(14_000).build()));
        m.write(() -> Recorder.stopAll(m));
        ing.ingest(List.of(Fx.get("/after").at(20_000).build()));
        Recording got = m.read(() -> m.recording(r.id));
        assertEquals(3, got.steps.size());
        assertEquals(Recording.State.STOPPED, got.state);
        long wf = m.read(() -> m.edges().stream().filter(e -> e.type() == EdgeType.WORKFLOW).count());
        assertEquals(2, wf);
        assertNull(m.read(() -> Recorder.active(m)));
        assertTrue(m.read(() -> m.endpoints().stream().filter(e -> e.template().equals("/cart")).findFirst().orElseThrow().roles().contains("role-user")));
    }

    @Test
    void ruleEditsRecomputeSuggestionsButKeepHumanDecisions() {
        ProjectModel m = new ProjectModel();
        m.write(() -> Defaults.groups().forEach(m::putGroup));
        Fx.ingestor(m).ingest(List.of(Fx.get("/admin/a").build(), Fx.get("/admin/b").build(), Fx.get("/manage/c").build()));
        String a = m.read(() -> m.endpoints().stream().filter(e -> e.template().equals("/admin/a")).findFirst().orElseThrow().id());
        String c = m.read(() -> m.endpoints().stream().filter(e -> e.template().equals("/manage/c")).findFirst().orElseThrow().id());
        m.write(() -> GroupClassifier.decide(m, "grp-admin", a, FunctionGroup.MemberStatus.REJECTED, "not admin"));
        m.write(() -> {
            FunctionGroup g = m.group("grp-admin").copy();
            g.rules.clear();
            g.rules.add(new FunctionGroup.Rule("r1", FunctionGroup.Rule.Kind.PATH_SEGMENT, "admin", true));
            GroupClassifier.reclassify(m, g);
        });
        FunctionGroup g = m.read(() -> m.group("grp-admin"));
        assertFalse(g.contains(a), "rejection kept");
        assertFalse(g.contains(c), "'manage' no longer matches the edited rules");
        assertEquals(FunctionGroup.MemberStatus.SUGGESTED, g.members.values().stream().filter(x -> x.status() == FunctionGroup.MemberStatus.SUGGESTED)
                .findFirst().orElseThrow().status());
    }

    @Test
    void coverageCountsOnlyRecordedOutcomesAndExcludesNotApplicable() {
        ProjectModel m = new ProjectModel();
        m.write(() -> m.setCategories(List.of(new TestCategory("a", "A", "", "", 0), new TestCategory("b", "B", "", "", 1))));
        Fx.ingestor(m).ingest(List.of(Fx.get("/x").build(), Fx.get("/y").build(), Fx.get("/logo.png").build()));
        String x = m.read(() -> m.endpoints().stream().filter(e -> e.template().equals("/x")).findFirst().orElseThrow().id());
        m.write(() -> {
            m.putTest(new TestResult(x, "*", "a", TestStatus.PASS, "", List.of(), null, 1));
            m.putTest(new TestResult(x, "*", "b", TestStatus.NOT_APPLICABLE, "", List.of(), null, 1));
        });
        Coverage.Result r = m.read(() -> Coverage.compute(m));
        assertEquals(2, r.endpoints(), "static asset not counted");
        assertEquals(3, r.applicablePairs(), "2 endpoints × 2 categories − 1 not applicable");
        assertEquals(1, r.coveredPairs());
    }
}
