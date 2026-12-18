package io.attacksurfacemapper.ui;

import io.attacksurfacemapper.app.MapperApp;
import io.attacksurfacemapper.assessment.Severity;
import io.attacksurfacemapper.assessment.TestResult;
import io.attacksurfacemapper.assessment.TestStatus;
import io.attacksurfacemapper.fixture.Fx;
import io.attacksurfacemapper.layout.Scene;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.Recording;
import io.attacksurfacemapper.settings.Prefs;
import io.attacksurfacemapper.ui.graph.GraphCanvas;
import io.attacksurfacemapper.ui.graph.GraphView;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.swing.SwingUtilities;
import java.awt.geom.Point2D;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class GraphViewsUiTest {
    @TempDir
    Path home;
    MapperApp app;
    MapperUi ui;

    @BeforeEach
    void setUp() throws Exception {
        app = new MapperApp(home, new Prefs.Memory(), url -> true);
        app.openInitial();
        app.model().write(() -> app.model().putRecording(new Recording("rec-login", "Login and browse rooms", "role-user", null, 1)));
        app.ingestor().ingest(Fx.regressionFlows());
        app.model().write(() -> {
            var m = app.model();
            Endpoint rooms = m.endpoints().stream().filter(e -> e.template().equals("/home/rooms/{id}") && e.method().equals("GET")).findFirst().orElseThrow();
            Endpoint login = m.endpoints().stream().filter(e -> e.template().equals("/account/login") && e.method().equals("POST")).findFirst().orElseThrow();
            for (var c : m.categories().subList(0, 6)) m.putTest(new TestResult(rooms.id(), "role-user", c.id(), TestStatus.PASS, "", List.of(), null, 1));
            for (var c : m.categories()) m.putTest(new TestResult(login.id(), "role-user", c.id(), TestStatus.PASS, "", List.of(), null, 1));
            m.putTest(new TestResult(rooms.id(), "role-user", "authz", TestStatus.FINDING, "IDOR", List.of(), Severity.HIGH, 1));
        });
        app.saveNow();
        ui = MapperUi.create(app, new StandaloneBridge(true));
    }

    @AfterEach
    void tearDown() throws Exception {
        if (ui != null) SwingUtilities.invokeAndWait(ui::dispose);
        if (app != null) app.close();
    }

    Workspace tab() { return (Workspace) ui.suiteTab(); }

    GraphView view(Workspace w, String id) { return (GraphView) w.views().get(id); }

    Scene show(Workspace w, String id) throws Exception {
        Scene[] out = new Scene[1];
        SwingUtilities.invokeAndWait(() -> {
            w.showView(id);
            out[0] = view(w, id).applyNow();
        });
        UiPreview.layout(w, 1600, 900);
        SwingUtilities.invokeAndWait(() -> view(w, id).canvas().fit());
        return out[0];
    }

    @Test
    void everyViewRendersAndIsReviewable() throws Exception {
        for (String id : List.of("directory", "mindmap", "functions", "workflow", "relations", "coverage")) {
            Scene s = show(tab(), id);
            assertFalse(s.nodes.isEmpty(), id + " has nodes");
            assertTrue(UiPreview.render(tab(), 1600, 900, "view-" + id).toFile().length() > 10_000);
        }
        Scene wf = view(tab(), "workflow").buildNow();
        assertTrue(wf.edges.stream().allMatch(e -> !e.type.equals("TEMPORAL")), "no inferred temporal order by default");
    }

    @Test
    void workflowFromRecordingUsesOnlyRecordedTransitions() throws Exception {
        GraphView wf = view(tab(), "workflow");
        SwingUtilities.invokeAndWait(() -> {
            @SuppressWarnings("unchecked")
            javax.swing.JComboBox<Object> picker = (javax.swing.JComboBox<Object>) java.util.Arrays.stream(wf.component().getComponents())
                    .filter(c -> c instanceof javax.swing.JPanel).flatMap(p -> java.util.Arrays.stream(((javax.swing.JPanel) p).getComponents()))
                    .filter(c -> c instanceof javax.swing.JComboBox).findFirst().orElseThrow();
            picker.setSelectedIndex(1);
        });
        Scene s = wf.buildNow();
        assertTrue(s.edges.stream().anyMatch(e -> e.type.equals("WORKFLOW")));
        assertTrue(s.edges.stream().allMatch(e -> e.type.equals("WORKFLOW") || e.type.equals("REDIRECTS")));
        show(tab(), "workflow");
        UiPreview.render(tab(), 1600, 900, "view-workflow-recording");
    }

    @Test
    void relationsGraphIsDeterministicAndRespectsRelationKinds() throws Exception {
        Scene a = show(tab(), "relations");
        Scene b = view(tab(), "relations").buildNow();
        assertEquals(a.nodes.size(), b.nodes.size());
        for (int i = 0; i < a.nodes.size(); i++) {
            assertEquals(a.nodes.get(i).id, b.nodes.get(i).id);
            assertEquals(a.nodes.get(i).x, b.nodes.get(i).x, 0.0, "same picture every time");
            assertEquals(a.nodes.get(i).y, b.nodes.get(i).y, 0.0);
        }
        assertTrue(a.edges.stream().noneMatch(e -> e.type.equals("TEMPORAL") || e.type.equals("REFERER")), "no inferred relations by default");
        java.util.Set<String> connected = new java.util.HashSet<>();
        a.edges.forEach(e -> { connected.add(e.from); connected.add(e.to); });
        assertTrue(a.nodes.stream().allMatch(n -> connected.contains(n.id)), "only related endpoints are shown");
    }

    @Test
    void sequenceViewShowsRecordedStepsWithStatusesAndSelects() throws Exception {
        SwingUtilities.invokeAndWait(() -> tab().showView("sequence"));
        io.attacksurfacemapper.ui.views.SequenceView v = (io.attacksurfacemapper.ui.views.SequenceView) tab().views().get("sequence");
        long end = System.currentTimeMillis() + 10_000;
        while (v.steps().isEmpty() && System.currentTimeMillis() < end) {
            Thread.sleep(20);
            SwingUtilities.invokeAndWait(() -> { });
        }
        assertFalse(v.steps().isEmpty(), "recording steps loaded");
        assertTrue(v.steps().stream().anyMatch(s -> s.status() != null), "statuses come from stored exchanges");
        assertEquals(1, v.steps().get(0).index());
        UiPreview.layout(tab(), 1600, 900);
        assertTrue(UiPreview.render(tab(), 1600, 900, "view-sequence").toFile().length() > 10_000);
        var step = v.steps().stream().filter(s -> s.endpointId() != null).findFirst().orElseThrow();
        SwingUtilities.invokeAndWait(() -> io.attacksurfacemapper.ui.views.SequenceViewAccess.activate(v, step.index() - 1));
        assertEquals(step.endpointId(), ui.context().selection.primary());
    }

    @Test
    void canvasHitTestingFollowsZoomAndPan() throws Exception {
        show(tab(), "directory");
        GraphCanvas c = view(tab(), "directory").canvas();
        SwingUtilities.invokeAndWait(() -> {
            Scene.Node target = c.scene().nodes.stream().filter(n -> n.kind == Scene.NodeKind.ENDPOINT).findFirst().orElseThrow();
            for (double[] op : new double[][]{{1, 0, 0}, {2.5, 300, 200}, {0.6, -150, 40}}) {
                c.zoomAt(op[0], 400, 300);
                c.panBy(op[1], op[2]);
                c.reveal(target.refId);
                Point2D p = c.toScreen(target.x, target.y);
                assertSame(target, c.nodeAt(p.getX(), p.getY()), "hit at zoom " + c.scale());
            }
            // zooming keeps the world point under the cursor fixed
            Point2D before = c.toWorld(500, 400);
            c.zoomAt(1.7, 500, 400);
            Point2D after = c.toWorld(500, 400);
            assertEquals(before.getX(), after.getX(), 1e-6);
            assertEquals(before.getY(), after.getY(), 1e-6);
        });
    }

    @Test
    void clickSelectsEndpointAndFolderClickTogglesExpansion() throws Exception {
        show(tab(), "directory");
        GraphView dir = view(tab(), "directory");
        GraphCanvas c = dir.canvas();
        SwingUtilities.invokeAndWait(() -> {
            Scene.Node ep = c.scene().nodes.stream().filter(n -> n.kind == Scene.NodeKind.ENDPOINT).findFirst().orElseThrow();
            dir.nodeClicked(ep, false);
            assertEquals(ep.refId, ui.context().selection.primary());
            assertEquals(ep.refId, tab().inspector().nodeId(), "inspector follows canvas selection");
            Scene.Node folder = c.scene().nodes.stream().filter(n -> n.kind == Scene.NodeKind.FOLDER && !n.collapsed).findFirst().orElseThrow();
            dir.nodeClicked(folder, false);
        });
        Scene after = dir.buildNow();
        assertTrue(after.nodes.stream().anyMatch(n -> n.collapsed && n.kind == Scene.NodeKind.FOLDER), "folder collapsed by click");
    }

    @Test
    void draggingPinsNodeAndUndoRestoresIt() throws Exception {
        show(tab(), "directory");
        GraphView dir = view(tab(), "directory");
        SwingUtilities.invokeAndWait(() -> {
            Scene.Node n = dir.canvas().scene().nodes.stream().filter(x -> x.kind == Scene.NodeKind.ENDPOINT).findFirst().orElseThrow();
            double ox = n.x, oy = n.y;
            n.x += 500;
            n.y += 80;
            dir.nodeMoved(n, ox, oy, false);
            var pos = app.model().read(() -> app.model().layout("directory").get(n.id));
            assertTrue(pos.pinned());
            assertEquals(ox + 500, pos.x(), 1e-9);
            Scene rebuilt = dir.buildNow();
            assertEquals(ox + 500, rebuilt.node(n.id).x, 1e-9, "pinned position survives re-layout");
            ui.context().undo.undo();
            assertNull(app.model().read(() -> app.model().layout("directory").get(n.id)), "undo removes the pin");
        });
    }

    @Test
    void viewportsAreIndependentPerWorkspace() throws Exception {
        Workspace second = new Workspace(ui.context(), new Workspace.Host() {
            public void detach(Workspace f) {}
            public void redock(Workspace f) {}
            public void toggleFullscreen(Workspace f) {}
            public boolean isDetached() { return true; }
            public void showCaptureSettings(Workspace f) {}
            public void showImport(Workspace f) {}
            public void showProjects(Workspace f) {}
            public void showExport(Workspace f) {}
        }, MapperUi.defaultViews(), "directory");
        try {
            show(tab(), "directory");
            show(second, "directory");
            GraphCanvas a = view(tab(), "directory").canvas(), b = view(second, "directory").canvas();
            SwingUtilities.invokeAndWait(() -> {
                double bScale = b.scale();
                Point2D bT = b.translation();
                a.zoom(3);
                a.panBy(-400, 120);
                assertEquals(bScale, b.scale(), 1e-9);
                assertEquals(bT, b.translation());
                // ...but selection is shared
                Scene.Node n = a.scene().nodes.stream().filter(x -> x.kind == Scene.NodeKind.ENDPOINT).findFirst().orElseThrow();
                view(tab(), "directory").nodeClicked(n, false);
                assertEquals(n.refId, second.inspector().nodeId());
            });
        } finally {
            SwingUtilities.invokeAndWait(second::dispose);
        }
    }
}
