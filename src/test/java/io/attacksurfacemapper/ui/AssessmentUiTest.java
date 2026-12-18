package io.attacksurfacemapper.ui;

import io.attacksurfacemapper.app.MapperApp;
import io.attacksurfacemapper.assessment.AccessMatrix;
import io.attacksurfacemapper.assessment.Recorder;
import io.attacksurfacemapper.assessment.Snapshots;
import io.attacksurfacemapper.assessment.TestResult;
import io.attacksurfacemapper.assessment.TestStatus;
import io.attacksurfacemapper.fixture.Fx;
import io.attacksurfacemapper.layout.Scene;
import io.attacksurfacemapper.model.Edge;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.settings.Prefs;
import io.attacksurfacemapper.ui.graph.GraphView;
import io.attacksurfacemapper.ui.views.AccessMatrixView;
import io.attacksurfacemapper.ui.views.FindingsView;
import io.attacksurfacemapper.ui.views.ParametersView;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.swing.AbstractButton;
import javax.swing.SwingUtilities;
import java.awt.Component;
import java.awt.Container;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class AssessmentUiTest {
    @TempDir
    Path home;
    MapperApp app;
    MapperUi ui;

    @BeforeEach
    void setUp() throws Exception {
        app = new MapperApp(home, new Prefs.Memory(), url -> true);
        app.openInitial();
        app.ingestor().ingest(Fx.regressionFlows());
        app.ingestor().ingest(List.of(
                Fx.get("/admin/users").role("role-admin").status(200).build(),
                Fx.get("/admin/users").role("role-user").status(403).build(),
                Fx.get("/home/floors").role("role-user").status(200).build(),
                Fx.get("/home/floors").role("role-admin").status(200).build()));
        app.saveNow();
        ui = MapperUi.create(app, new StandaloneBridge(true));
    }

    @AfterEach
    void tearDown() throws Exception {
        if (ui != null) SwingUtilities.invokeAndWait(ui::dispose);
        if (app != null) app.close();
    }

    Workspace tab() { return (Workspace) ui.suiteTab(); }

    String endpoint(String method, String template) {
        return app.model().read(() -> app.model().endpoints().stream().filter(e -> e.method().equals(method) && e.template().equals(template))
                .findFirst().orElseThrow().id());
    }

    static <T extends Component> T find(Container c, Class<T> type, java.util.function.Predicate<T> p) {
        for (Component ch : c.getComponents()) {
            if (type.isInstance(ch) && p.test(type.cast(ch))) return type.cast(ch);
            if (ch instanceof Container cc) {
                T r = find(cc, type, p);
                if (r != null) return r;
            }
        }
        return null;
    }

    @Test
    void testsTabRecordsStatusPerRoleAndCategoryWithUndo() throws Exception {
        String rooms = endpoint("GET", "/home/rooms/{id}");
        SwingUtilities.invokeAndWait(() -> {
            app.model();
            ui.context().selection.select(this, rooms);
            tab().inspector().selectTab("Tests");
        });
        var tm = tab().inspector().tests().tableModel();
        assertEquals(app.model().read(() -> app.model().categories().size()), tm.getRowCount());
        String firstRoleColumn = tm.getColumnName(2);
        SwingUtilities.invokeAndWait(() -> tm.setValueAt(TestStatus.FINDING, 0, 2));
        String cat = app.model().read(() -> app.model().categories().get(0).id());
        String roleId = app.model().read(() -> List.copyOf(app.model().roles()).get(0).id());
        TestResult t = app.model().read(() -> app.model().test(TestResult.key(rooms, roleId, cat)));
        assertNotNull(t, "status stored for " + firstRoleColumn);
        assertEquals(TestStatus.FINDING, t.status());
        assertNotNull(t.severity(), "a finding status carries a severity");
        UiPreview.render(tab(), 1600, 900, "inspector-tests");
        SwingUtilities.invokeAndWait(() -> ui.context().undo.undo());
        assertNull(app.model().read(() -> app.model().test(TestResult.key(rooms, roleId, cat))), "undo removes the status");
    }

    @Test
    void relationsTabRejectsAndRestoresEdgesWithUndo() throws Exception {
        String login = endpoint("POST", "/account/login");
        SwingUtilities.invokeAndWait(() -> {
            ui.context().selection.select(this, login);
            tab().inspector().selectTab("Relations");
        });
        var rel = tab().inspector().relations();
        assertFalse(rel.edges().isEmpty(), "login has a redirect relationship");
        String id = rel.edges().get(0).id();
        SwingUtilities.invokeAndWait(() -> {
            rel.select(id);
            rel.reject();
        });
        assertEquals(Edge.State.REJECTED, app.model().read(() -> app.model().edge(id).state()));
        UiPreview.render(tab(), 1600, 900, "inspector-relations");
        SwingUtilities.invokeAndWait(() -> ui.context().undo.undo());
        assertEquals(Edge.State.ACTIVE, app.model().read(() -> app.model().edge(id).state()));
    }

    @Test
    void compareViewShowsAddedRemovedAndChangedAgainstSnapshot() throws Exception {
        var m = app.model();
        var live = m.read(() -> Snapshots.capture(m, "Before release", "staging", "", app.normalizationSettings().fingerprint()));
        // The baseline also had an endpoint that no longer exists in the current map.
        var entries = new java.util.ArrayList<>(live.endpoints());
        entries.add(new io.attacksurfacemapper.model.Snapshot.Entry("ep-gone", "https://app.acme.test:443 GET /home/legacy-export", "https://app.acme.test",
                "GET", "/home/legacy-export", Set.of(200), Set.of(), Set.of(), Set.of(), 3, "OBSERVED"));
        var snap = new io.attacksurfacemapper.model.Snapshot(live.id(), live.name(), live.created(), live.environment(), live.scope(), live.roles(),
                live.normalizationFingerprint(), entries);
        m.write(() -> m.putSnapshot(snap));
        app.ingestor().ingest(List.of(Fx.get("/api/v3/orders").build(), Fx.get("/home/floors").status(500).build()));
        Scene[] s = new Scene[1];
        SwingUtilities.invokeAndWait(() -> {
            ui.context().refresher.flushNow();
            tab().showView("compare");
            s[0] = ((GraphView) tab().views().get("compare")).applyNow();
        });
        UiPreview.layout(tab(), 1600, 900);
        SwingUtilities.invokeAndWait(() -> ((GraphView) tab().views().get("compare")).canvas().fit());
        assertTrue(s[0].nodes.stream().anyMatch(n -> "added".equals(n.badge) && n.label.equals("orders")));
        assertTrue(s[0].nodes.stream().anyMatch(n -> "removed".equals(n.badge) && n.dashedOutline && n.refId == null), "ghost node");
        assertTrue(s[0].nodes.stream().anyMatch(n -> "changed".equals(n.badge) && n.tooltip.contains("+status 500")));
        assertTrue(s[0].nodes.stream().noneMatch(n -> n.kind == Scene.NodeKind.ENDPOINT && n.badge == null), "unchanged hidden by default");
        UiPreview.render(tab(), 1600, 900, "view-compare");
    }

    @Test
    void accessMatrixParametersAndFindingsViewsRender() throws Exception {
        SwingUtilities.invokeAndWait(() -> tab().showView("access"));
        AccessMatrixView am = (AccessMatrixView) tab().views().get("access");
        AccessMatrix.Row admin = am.rows().stream().filter(r -> r.path().equals("/admin/users")).findFirst().orElseThrow();
        assertEquals(AccessMatrix.Signal.ALLOWED, admin.cells().get("role-admin").signal());
        assertEquals(AccessMatrix.Signal.DENIED, admin.cells().get("role-user").signal());
        assertTrue(admin.rolesDiffer());
        UiPreview.render(tab(), 1600, 900, "view-access");

        SwingUtilities.invokeAndWait(() -> tab().showView("parameters"));
        ParametersView pv = (ParametersView) tab().views().get("parameters");
        ParametersView.Row pw = pv.rows().stream().filter(r -> r.name().equals("password")).findFirst().orElseThrow();
        assertTrue(pw.sensitive());
        assertTrue(pw.samples().isEmpty(), "sensitive values never shown");
        assertTrue(pv.rows().stream().noneMatch(r -> r.samples().contains("hunter2")));
        UiPreview.render(tab(), 1600, 900, "view-parameters");

        String rooms = endpoint("GET", "/home/rooms/{id}");
        SwingUtilities.invokeAndWait(() -> {
            ui.context().selection.select(this, rooms);
            tab().showView("findings");
            find(tab().views().get("findings").component(), AbstractButton.class, b -> "New finding".equals(b.getText())).doClick();
        });
        FindingsView fv = (FindingsView) tab().views().get("findings");
        assertEquals(1, fv.rows().size());
        assertEquals(List.of(rooms), fv.rows().get(0).endpointIds(), "linked to the selection");
        UiPreview.render(tab(), 1600, 900, "view-findings");
        SwingUtilities.invokeAndWait(() -> ui.context().undo.undo());
        assertTrue(app.model().read(() -> app.model().findings().isEmpty()));
    }

    @Test
    void assessButtonOpensItsMenuWithoutErrors() throws Exception {
        AbstractButton assess = find(tab(), AbstractButton.class, b -> "Assess ▾".equals(b.getText()));
        UiPreview.layout(tab(), 1600, 900);
        java.util.concurrent.atomic.AtomicReference<Throwable> err = new java.util.concurrent.atomic.AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            try {
                for (java.awt.event.ActionListener l : assess.getActionListeners())
                    l.actionPerformed(new java.awt.event.ActionEvent(assess, java.awt.event.ActionEvent.ACTION_PERFORMED, "click"));
            } catch (java.awt.HeadlessException | java.awt.IllegalComponentStateException expectedOffscreen) {
                // showing a popup needs an on-screen parent; the listener itself ran
            } catch (Throwable t) {
                err.set(t);
            }
        });
        assertNull(err.get(), () -> "clicking Assess threw " + err.get());
    }

    @Test
    void typedTestNoteIsSavedWhenSelectionMovesOn() throws Exception {
        String rooms = endpoint("GET", "/home/rooms/{id}");
        String floors = endpoint("GET", "/home/floors");
        var panel = tab().inspector().tests();
        javax.swing.JTable table = find(panel, javax.swing.JTable.class, t -> true);
        javax.swing.JTextField note = find(panel, javax.swing.JTextField.class,
                f -> "Note for the selected test cell".equals(f.getAccessibleContext().getAccessibleName()));
        SwingUtilities.invokeAndWait(() -> {
            ui.context().selection.select(this, rooms);
            tab().inspector().selectTab("Tests");
            table.changeSelection(0, 1, false, false);
            note.setText("checked with two tenants");
        });
        SwingUtilities.invokeAndWait(() -> ui.context().selection.select(this, floors));
        String cat = app.model().read(() -> app.model().categories().get(0).id());
        TestResult t = app.model().read(() -> app.model().test(TestResult.key(rooms, TestResult.ANY_ROLE, cat)));
        assertNotNull(t, "note saved before the panel switched endpoint");
        assertEquals("checked with two tenants", t.note());
        int before = app.model().read(() -> app.model().tests().size());
        SwingUtilities.invokeAndWait(() -> ui.context().selection.select(this, rooms));
        SwingUtilities.invokeAndWait(() -> ui.context().selection.select(this, floors));
        assertEquals(before, app.model().read(() -> app.model().tests().size()), "switching without typing writes nothing");
    }

    @Test
    void unsavedFindingEditsSurviveExternalChanges() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            tab().showView("findings");
            find(tab().views().get("findings").component(), AbstractButton.class, b -> "New finding".equals(b.getText())).doClick();
        });
        FindingsView fv = (FindingsView) tab().views().get("findings");
        javax.swing.JTextField title = find(fv.component(), javax.swing.JTextField.class, f -> "New finding".equals(f.getText()));
        assertNotNull(title);
        SwingUtilities.invokeAndWait(() -> title.setText("IDOR in rooms (draft)"));
        assertTrue(fv.hasUnsavedChanges());
        var m = app.model();
        m.write(() -> {
            var f = m.findings().iterator().next();
            m.putFinding(new io.attacksurfacemapper.assessment.Finding(f.id(), f.title(), f.severity(), io.attacksurfacemapper.assessment.Finding.Verification.VERIFIED,
                    f.source(), f.endpointIds(), f.roleId(), f.categoryId(), "changed in another window", f.remediation(), f.evidenceRecordIds(),
                    f.links(), f.externalType(), f.created(), f.updated() + 1));
            return null;
        });
        SwingUtilities.invokeAndWait(() -> ui.context().refresher.flushNow());
        SwingUtilities.invokeAndWait(() -> { });
        assertEquals("IDOR in rooms (draft)", title.getText(), "typed text kept");
    }

    @Test
    void highContrastThemeAppliesToMapsAndPersists() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            tab().showView("directory");
            ui.context().setThemeChoice("contrast");
        });
        SwingUtilities.invokeAndWait(() -> { });
        GraphView g = (GraphView) tab().views().get("directory");
        SwingUtilities.invokeAndWait(() -> g.applyNow());
        assertEquals(io.attacksurfacemapper.ui.Theme.Mode.HIGH_CONTRAST, ui.context().theme().mode);
        assertEquals("contrast", app.prefs().get("theme"));
        UiPreview.layout(tab(), 1600, 900);
        SwingUtilities.invokeAndWait(() -> g.canvas().fit());
        UiPreview.render(tab(), 1600, 900, "theme-high-contrast");
        SwingUtilities.invokeAndWait(() -> ui.context().setThemeChoice("burp"));
    }

    @Test
    void everyControlHasAnAccessibleName() throws Exception {
        List<String> missing = new java.util.ArrayList<>();
        SwingUtilities.invokeAndWait(() -> {
            for (String v : tab().views().keySet()) {
                tab().showView(v);
                collectUnnamed(tab(), missing);
            }
        });
        assertTrue(missing.isEmpty(), "controls without text or accessible name: " + missing);
    }

    static void collectUnnamed(Container c, List<String> out) {
        for (Component ch : c.getComponents()) {
            String pkg = ch.getClass().getName();
            boolean lafInternal = pkg.startsWith("javax.swing.plaf.") || pkg.startsWith("com.apple.laf.") || pkg.startsWith("com.formdev.")
                    || pkg.startsWith("sun.") || c instanceof javax.swing.JComboBox || c instanceof javax.swing.JScrollBar;
            if (!ch.isVisible() || lafInternal) continue; // hidden cards; look-and-feel internals
            if (ch instanceof javax.swing.JComponent jc && (jc instanceof AbstractButton || jc instanceof javax.swing.JComboBox
                    || jc instanceof javax.swing.text.JTextComponent && ((javax.swing.text.JTextComponent) jc).isEditable()
                    || jc instanceof javax.swing.JTable || jc instanceof javax.swing.JTree || jc instanceof javax.swing.JList)) {
                String name = jc.getAccessibleContext().getAccessibleName();
                if (name == null || name.isBlank()) {
                    String hint = jc.getToolTipText() != null ? jc.getToolTipText() : jc instanceof javax.swing.text.JTextComponent t ? t.getText() : "";
                    out.add(jc.getClass().getSimpleName() + "[" + hint + "] in " + c.getClass().getSimpleName());
                }
            }
            if (ch instanceof Container cc) collectUnnamed(cc, out);
        }
    }

    @Test
    void recordingStatusAndActingRoleAreVisible() throws Exception {
        var m = app.model();
        SwingUtilities.invokeAndWait(() -> ui.context().actAs("role-admin", "alice-admin"));
        m.write(() -> Recorder.start(m, "Create room", "role-admin", null, Set.of()));
        SwingUtilities.invokeAndWait(() -> {
            ui.context().refresher.flushNow();
            tab().updateAssessStatus();
        });
        String s = tab().assessStatusText();
        assertTrue(s.contains("Acting as Admin"), s);
        assertTrue(s.contains("Recording \"Create room\""), s);
        UiPreview.render(tab(), 1600, 900, "assess-recording");
        SwingUtilities.invokeAndWait(() -> ui.context().actAs(null, null));
    }

    @Test
    void recoveryBannerShownOnlyAfterUncleanShutdown() throws Exception {
        assertFalse(tab().recoveryBannerVisible());
        SwingUtilities.invokeAndWait(ui::dispose);
        ui = null;
        var info = app.current();
        app.close();
        // Simulate a crash: an open-but-never-closed project leaves clean_shutdown=false.
        try (var c = java.sql.DriverManager.getConnection("jdbc:sqlite:" + info.database());
             var st = c.createStatement()) {
            st.executeUpdate("update meta set value='false' where key='clean_shutdown'");
        }
        app = new MapperApp(home, new Prefs.Memory(), url -> true);
        app.open(info);
        assertTrue(app.recoveredFromCrash());
        ui = MapperUi.create(app, new StandaloneBridge(true));
        assertTrue(tab().recoveryBannerVisible());
        UiPreview.render(tab(), 1600, 900, "recovery-banner");
    }
}
