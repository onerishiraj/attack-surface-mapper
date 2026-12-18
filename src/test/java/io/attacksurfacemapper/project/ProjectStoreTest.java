package io.attacksurfacemapper.project;

import io.attacksurfacemapper.assessment.Finding;
import io.attacksurfacemapper.assessment.Role;
import io.attacksurfacemapper.assessment.Severity;
import io.attacksurfacemapper.assessment.TestCategory;
import io.attacksurfacemapper.assessment.TestResult;
import io.attacksurfacemapper.assessment.TestStatus;
import io.attacksurfacemapper.capture.DedupIndex;
import io.attacksurfacemapper.domain.HttpRecord;
import io.attacksurfacemapper.fixture.Fx;
import io.attacksurfacemapper.graph.Ingestor;
import io.attacksurfacemapper.model.Annotation;
import io.attacksurfacemapper.model.Edge;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.LayoutPos;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.model.Recording;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.sql.Connection;
import java.sql.Statement;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

class ProjectStoreTest {
    @TempDir
    Path home;

    static Map<String, String> fingerprint(ProjectModel m) {
        return m.read(() -> {
            Map<String, String> out = new TreeMap<>();
            for (Endpoint e : m.endpoints()) out.put(e.id(), e.key() + "|" + e.count() + "|" + e.statusCounts() + "|" + e.evidence()
                    + "|" + e.params().stream().map(p -> p.key()).sorted().toList() + "|" + e.examples());
            for (Edge e : m.edges()) out.put(e.id(), e.type() + "|" + e.from() + "|" + e.to() + "|" + e.count() + "|" + e.confidence());
            return out;
        });
    }

    @Test
    void saveAndReopenPreservesModelAndUserState() throws Exception {
        ProjectManager pm = new ProjectManager(home);
        ProjectInfo info = pm.create("Acme <test> 2026");
        ProjectModel m = new ProjectModel();
        ProjectStore store = ProjectStore.open(info, m);
        assertEquals(0, store.load(new DedupIndex()));
        Ingestor ing = Fx.ingestor(m);
        m.write(() -> m.putRecording(new Recording("rec-1", "Login flow", "role-user", null, 1)));
        ing.ingest(Fx.regressionFlows());
        String epId = m.read(() -> m.endpoints().stream().filter(e -> e.template().equals("/home/rooms/{id}")).findFirst().orElseThrow().id());
        m.write(() -> {
            m.putAnnotation(Annotation.empty(epId).withNotes("check IDOR").withTags(Set.of("idor", "p1")).withBookmarked(true));
            m.putRole(new Role("role-user", "User", "", 0x3D8BFD));
            m.setCategories(List.of(new TestCategory("authz", "Authorization", "Access control", "", 0)));
            m.putTest(new TestResult(epId, "role-user", "authz", TestStatus.FINDING, "other user's room returned", List.of(2L), Severity.HIGH, 5));
            m.putFinding(new Finding("f-1", "IDOR on rooms", Severity.HIGH, Finding.Verification.VERIFIED, Finding.Source.MANUAL,
                    List.of(epId), "role-user", "authz", "desc", "", List.of(2L), List.of(), null, 1, 1));
            m.putLayout("directory", epId, new LayoutPos(10.5, 20, true));
            m.putSetting("capture.paused", "true");
            m.putSnapshot(io.attacksurfacemapper.assessment.Snapshots.capture(m, "baseline", "staging", "Burp target scope", "fp-1"));
        });
        int rows = store.flush();
        assertTrue(rows > 20, "rows " + rows);
        long records = store.recordCount();
        assertEquals(Fx.regressionFlows().size(), records);
        Map<String, String> before = fingerprint(m);
        store.close();

        ProjectModel m2 = new ProjectModel();
        try (ProjectStore s2 = ProjectStore.open(pm.list().get(0), m2)) {
            assertFalse(s2.previousShutdownUnclean());
            long maxId = s2.load(new DedupIndex());
            assertEquals(records, maxId);
            assertEquals(before, fingerprint(m2));
            m2.read(() -> {
                Annotation a = m2.annotation(epId);
                assertEquals("check IDOR", a.notes());
                assertTrue(a.bookmarked());
                assertEquals(Set.of("idor", "p1"), a.tags());
                assertEquals(TestStatus.FINDING, m2.test(TestResult.key(epId, "role-user", "authz")).status());
                assertEquals("IDOR on rooms", m2.finding("f-1").title());
                assertEquals(new LayoutPos(10.5, 20, true), m2.layout("directory").get(epId));
                assertEquals("true", m2.setting("capture.paused"));
                assertEquals("Authorization", m2.categories().get(0).name());
                assertEquals("User", m2.role("role-user").name());
                var snap = m2.snapshots().iterator().next();
                assertEquals("baseline", snap.name());
                assertEquals(m2.endpoints().size(), snap.endpoints().size());
                assertTrue(io.attacksurfacemapper.assessment.Snapshots.diff(snap, io.attacksurfacemapper.assessment.Snapshots.capture(m2, "now", null, null, "fp-1"))
                        .entries().values().stream().allMatch(d -> d.change() == io.attacksurfacemapper.assessment.Snapshots.Change.UNCHANGED),
                        "a reloaded snapshot equals the reloaded map");
                assertEquals(17, m2.recording("rec-1").steps.size(), "recording steps persisted (2 static CDN assets excluded)");
                return null;
            });
            // raw evidence round trip
            String id = m2.read(() -> m2.endpoints().stream().filter(e -> e.template().equals("/account/login") && e.method().equals("POST")).findFirst().orElseThrow().id());
            var rows2 = s2.records(id, 10);
            assertEquals(1, rows2.size());
            HttpRecord r = s2.loadRecord(rows2.get(0).id());
            assertEquals("user=alice&password=hunter2", new String(r.request.body()));
            assertEquals(302, r.status());
            assertEquals("/account/profile", r.response().header("Location"));
        }
    }

    @Test
    void uncleanShutdownIsDetectedAndCommittedDataSurvives() throws Exception {
        ProjectManager pm = new ProjectManager(home);
        ProjectInfo info = pm.create("crash");
        ProjectModel m = new ProjectModel();
        ProjectStore s = ProjectStore.open(info, m);
        s.load(null);
        Fx.ingestor(m).ingest(List.of(Fx.get("/a").build()));
        s.flush();
        Fx.ingestor(m).ingest(List.of(Fx.get("/b").build())); // not flushed: lost by the "crash"
        // simulate crash: drop connection without close()
        java.lang.reflect.Field f = ProjectStore.class.getDeclaredField("conn");
        f.setAccessible(true);
        ((Connection) f.get(s)).close();

        ProjectModel m2 = new ProjectModel();
        try (ProjectStore s2 = ProjectStore.open(info, m2)) {
            assertTrue(s2.previousShutdownUnclean());
            s2.load(null);
            assertEquals(Set.of("/a"), m2.read(() -> m2.endpoints().stream().map(Endpoint::template).collect(Collectors.toSet())));
        }
    }

    @Test
    void projectsAreIsolated() throws Exception {
        ProjectManager pm = new ProjectManager(home);
        ProjectInfo a = pm.create("A"), b = pm.create("B");
        ProjectModel ma = new ProjectModel(), mb = new ProjectModel();
        try (ProjectStore sa = ProjectStore.open(a, ma); ProjectStore sb = ProjectStore.open(b, mb)) {
            sa.load(null);
            sb.load(null);
            Fx.ingestor(ma).ingest(List.of(Fx.get("/only-a").build()));
            sa.flush();
            sb.flush();
            assertEquals(1, sa.recordCount());
            assertEquals(0, sb.recordCount());
        }
        assertNotEquals(a.dir(), b.dir());
        assertEquals(2, pm.list().size());
        pm.delete(b);
        assertEquals(1, pm.list().size());
    }

    @Test
    void newerSchemaIsRefusedAndFilesArePrivate() throws Exception {
        ProjectManager pm = new ProjectManager(home);
        ProjectInfo info = pm.create("x");
        try (ProjectStore s = ProjectStore.open(info, new ProjectModel())) {
            s.putMeta("schema_version", "999");
        }
        Exception e = assertThrows(java.sql.SQLException.class, () -> ProjectStore.open(info, new ProjectModel()));
        assertTrue(e.getMessage().contains("newer Attack Surface Mapper"));
        if (FilePermissions.posix()) {
            assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(info.dir())));
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(info.database())));
        }
    }

    @Test
    void retentionStripsOldRepeatsButKeepsFirstAndNewest() throws Exception {
        ProjectManager pm = new ProjectManager(home);
        ProjectInfo info = pm.create("ret");
        ProjectModel m = new ProjectModel();
        try (ProjectStore s = ProjectStore.open(info, m)) {
            s.load(null);
            List<HttpRecord> recs = new java.util.ArrayList<>();
            for (int i = 0; i < 10; i++) recs.add(Fx.get("/poll").respBody("application/json", "{\"n\":" + i + "}").at(i * 1000).build());
            Fx.ingestor(m).ingest(recs);
            s.flush();
            assertEquals(7, s.countPrunable(2), "preview matches what a prune strips");
            assertEquals(0, s.countPrunable(1000));
            var before = s.storageStats();
            assertEquals(10, before.records());
            assertEquals(10, before.recordsWithBodies());
            assertEquals(7, s.pruneEvidence(2));
            assertEquals(0, s.countPrunable(2), "a second prune with the same setting finds nothing");
            assertEquals(3, s.storageStats().recordsWithBodies());
            var rows = s.records(null, 100);
            assertEquals(10, rows.size(), "metadata rows are never deleted");
            assertEquals(3, rows.stream().filter(ProjectStore.RecordRow::hasRequestBody).count());
            assertTrue(rows.get(rows.size() - 1).hasRequestBody(), "first observation keeps its evidence");
        }
    }

    @Test
    void failedFlushKeepsChangesForRetry() throws Exception {
        ProjectManager pm = new ProjectManager(home);
        ProjectInfo info = pm.create("retry");
        ProjectModel m = new ProjectModel();
        ProjectStore s = ProjectStore.open(info, m);
        s.load(null);
        Fx.ingestor(m).ingest(List.of(Fx.get("/a").build()));
        java.lang.reflect.Field f = ProjectStore.class.getDeclaredField("conn");
        f.setAccessible(true);
        Connection c = (Connection) f.get(s);
        try (Statement st = c.createStatement()) {
            st.execute("alter table endpoints rename to endpoints_x");
        }
        assertThrows(java.sql.SQLException.class, s::flush);
        try (Statement st = c.createStatement()) {
            st.execute("alter table endpoints_x rename to endpoints");
        }
        assertTrue(s.flush() > 0, "changes were re-queued after the failure");
        assertEquals(1, s.recordCount());
        s.close();
    }
}
