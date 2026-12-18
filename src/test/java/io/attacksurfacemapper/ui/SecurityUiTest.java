package io.attacksurfacemapper.ui;

import io.attacksurfacemapper.app.MapperApp;
import io.attacksurfacemapper.assessment.TestResult;
import io.attacksurfacemapper.assessment.TestStatus;
import io.attacksurfacemapper.fixture.Fx;
import io.attacksurfacemapper.security.Scenario;
import io.attacksurfacemapper.settings.Prefs;
import io.attacksurfacemapper.ui.views.ThreatModelView;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.swing.SwingUtilities;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SecurityUiTest {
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
                Fx.get("/api/v1/users/7").header("Cookie", "sid=a").role("role-user").respHeader("Server", "nginx/1.18.0")
                        .respBody("application/json", "{\"id\":7,\"email\":\"a@b.test\",\"passwordHash\":\"x\"}").build(),
                Fx.get("/api/v1/users/9").role("role-admin").header("Cookie", "sid=b").respBody("application/json", "{\"id\":9}").build(),
                Fx.req("POST", "/account/email").header("Cookie", "sid=a").body("application/x-www-form-urlencoded", "email=a@b.test").status(302).build(),
                Fx.get("/search?q=marker1234").respBody("text/html", "<p>marker1234</p>").build()));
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

    @Test
    void securityTabShowsAuthAndScenariosAndActionsAreUndoable() throws Exception {
        String users = endpoint("GET", "/api/v1/users/{id}");
        SwingUtilities.invokeAndWait(() -> {
            ui.context().selection.select(this, users);
            tab().inspector().selectTab("Security");
        });
        var panel = tab().inspector().security();
        List<String> rules = panel.scenarios().stream().map(Scenario::ruleId).toList();
        assertTrue(rules.containsAll(List.of("bola", "excessive-data", "version-disclosure")), rules.toString());
        UiPreview.layout(tab(), 1600, 900);
        UiPreview.render(tab(), 1600, 900, "inspector-security");

        SwingUtilities.invokeAndWait(() -> panel.select("bola"));
        SwingUtilities.invokeAndWait(() -> io.attacksurfacemapper.ui.panels.SecurityPanelAccess.markTested(panel));
        TestResult t = app.model().read(() -> app.model().test(TestResult.key(users, TestResult.ANY_ROLE, "authz")));
        assertNotNull(t);
        assertEquals(TestStatus.PASS, t.status());
        SwingUtilities.invokeAndWait(() -> ui.context().undo.undo());
        assertEquals(null, app.model().read(() -> app.model().test(TestResult.key(users, TestResult.ANY_ROLE, "authz"))));

        int findings = app.model().read(() -> app.model().findings().size());
        SwingUtilities.invokeAndWait(() -> io.attacksurfacemapper.ui.panels.SecurityPanelAccess.createFinding(panel));
        assertEquals(findings + 1, app.model().read(() -> app.model().findings().size()));
        var f = app.model().read(() -> app.model().findings().stream().filter(x -> x.title().startsWith("Object-level")).findFirst().orElseThrow());
        assertEquals(io.attacksurfacemapper.assessment.Finding.Verification.UNVERIFIED, f.verification());

        SwingUtilities.invokeAndWait(() -> io.attacksurfacemapper.ui.panels.SecurityPanelAccess.toggleDismiss(panel));
        assertFalse(panel.scenarios().stream().anyMatch(s -> s.ruleId().equals("bola")), "dismissed scenario hidden");
        assertTrue(app.model().read(() -> app.model().annotation(users).dismissed()).contains("bola"));
        SwingUtilities.invokeAndWait(() -> ui.context().undo.undo());
        SwingUtilities.invokeAndWait(() -> panel.reload());
        assertTrue(panel.scenarios().stream().anyMatch(s -> s.ruleId().equals("bola")), "undo restores");
    }

    @Test
    void threatModelViewListsFiltersAndOpensTheSecurityTab() throws Exception {
        SwingUtilities.invokeAndWait(() -> tab().showView("threats"));
        ThreatModelView v = (ThreatModelView) tab().views().get("threats");
        long end = System.currentTimeMillis() + 10_000;
        while (v.rows().isEmpty() && System.currentTimeMillis() < end) {
            Thread.sleep(50);
            SwingUtilities.invokeAndWait(() -> { });
        }
        assertFalse(v.rows().isEmpty());
        assertTrue(v.rows().stream().anyMatch(r -> r.scenario().ruleId().equals("csrf")), "CSRF candidate listed");
        assertTrue(v.rows().stream().anyMatch(r -> r.scenario().ruleId().equals("xss-reflected")));
        assertEquals(Scenario.Confidence.HIGH, v.rows().get(0).scenario().confidence(), "strongest signals first");
        UiPreview.layout(tab(), 1600, 900);
        UiPreview.render(tab(), 1600, 900, "view-threat-model");
        javax.swing.JTable table = AssessmentUiTest.find(v.component(), javax.swing.JTable.class, t -> true);
        String rule = v.rows().get(0).scenario().ruleId();
        String ep = v.rows().get(0).scenario().endpointId();
        SwingUtilities.invokeAndWait(() -> table.setRowSelectionInterval(0, 0));
        assertEquals(ep, ui.context().selection.primary());
        assertTrue(tab().inspector().security().scenarios().stream().anyMatch(s -> s.ruleId().equals(rule)));
    }
}
