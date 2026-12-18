package io.attacksurfacemapper.ui;

import io.attacksurfacemapper.ai.AiService;
import io.attacksurfacemapper.ai.FakeProvider;
import io.attacksurfacemapper.ai.PromptBuilder;
import io.attacksurfacemapper.ai.PromptLibrary;
import io.attacksurfacemapper.app.MapperApp;
import io.attacksurfacemapper.assessment.AiAnalysis;
import io.attacksurfacemapper.fixture.Fx;
import io.attacksurfacemapper.settings.Prefs;
import io.attacksurfacemapper.ui.panels.SecurityPanelAccess;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.swing.SwingUtilities;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AiUiTest {
    @TempDir
    Path home;
    MapperApp app;
    MapperUi ui;
    final FakeProvider fake = new FakeProvider();

    @BeforeEach
    void setUp() throws Exception {
        app = new MapperApp(home, new Prefs.Memory(), url -> true);
        app.openInitial();
        app.ingestor().ingest(List.of(
                Fx.get("/api/v1/users/7").header("Cookie", "sid=SECRETSESSION").respBody("application/json", "{\"id\":7,\"email\":\"a@b.test\"}").build()));
        app.saveNow();
        ui = MapperUi.create(app, new StandaloneBridge(true, List.of(fake)));
    }

    @AfterEach
    void tearDown() throws Exception {
        if (ui != null) SwingUtilities.invokeAndWait(ui::dispose);
        if (app != null) app.close();
    }

    Workspace tab() { return (Workspace) ui.suiteTab(); }

    String users() {
        return app.model().read(() -> app.model().endpoints().iterator().next().id());
    }

    AiAnalysis sendAndWait(String template) throws Exception {
        var ctx = ui.context();
        var m = app.model();
        var e = m.read(() -> m.endpoint(users()));
        var r = app.store().loadRecord(app.store().records(e.id(), 1).get(0).id());
        PromptBuilder.Built b = m.read(() -> PromptBuilder.build(m, e, r, PromptLibrary.builtIn(template), null, true));
        AtomicReference<AiAnalysis> got = new AtomicReference<>();
        AiService.send(ctx, e, PromptLibrary.builtIn(template), null, b, fake, got::set);
        long end = System.currentTimeMillis() + 10_000;
        while (got.get() == null && System.currentTimeMillis() < end) {
            Thread.sleep(20);
            SwingUtilities.invokeAndWait(() -> { });
        }
        assertNotNull(got.get(), "analysis delivered");
        return got.get();
    }

    @Test
    void analysisIsSentRedactedSavedShownAndManaged() throws Exception {
        String ep = users();
        SwingUtilities.invokeAndWait(() -> {
            ui.context().selection.select(this, ep);
            tab().inspector().selectTab("Security");
        });
        AiAnalysis a = sendAndWait("authz");
        assertFalse(a.failed());
        assertEquals("Fake model", a.provider());
        assertTrue(a.redacted());
        String sent = fake.calls.get(0).get(1).content();
        assertFalse(sent.contains("SECRETSESSION"), "redacted before sending");
        assertEquals(a, app.model().read(() -> app.model().analysis(a.id())), "persisted in the project");
        ui.context().refresher.flushNow();
        UiPreview.flushEdt();
        var panel = tab().inspector().security();
        assertEquals(List.of(a), SecurityPanelAccess.analyses(panel));
        assertTrue(SecurityPanelAccess.analysisText(panel).startsWith("AI output – unverified"));
        assertTrue(SecurityPanelAccess.analysisText(panel).contains("Try id=8"));
        SwingUtilities.invokeAndWait(panel::showAiTab);
        UiPreview.layout(tab(), 1600, 900);
        UiPreview.render(tab(), 1600, 900, "inspector-ai");

        int findings = app.model().read(() -> app.model().findings().size());
        SwingUtilities.invokeAndWait(() -> SecurityPanelAccess.findingFromAnalysis(panel));
        var f = app.model().read(() -> app.model().findings().stream().filter(x -> x.description().contains("AI output, not verified")).findFirst().orElseThrow());
        assertEquals(io.attacksurfacemapper.assessment.Finding.Verification.UNVERIFIED, f.verification());
        assertEquals(findings + 1, app.model().read(() -> app.model().findings().size()));

        SwingUtilities.invokeAndWait(() -> SecurityPanelAccess.deleteAnalysis(panel));
        assertEquals(null, app.model().read(() -> app.model().analysis(a.id())));
        SwingUtilities.invokeAndWait(() -> ui.context().undo.undo());
        assertEquals(a, app.model().read(() -> app.model().analysis(a.id())), "delete is undoable");
    }

    @Test
    void entryPointsAreDisabledWithTheReasonWhenNoProviderIsReady() throws Exception {
        assertEquals(null, AiService.unavailable(ui.context()));
        assertTrue(AiMenu.analyze(ui.context(), null, users()).isEnabled());
        fake.unavailable = "Burp AI needs Burp Suite Professional";
        String why = AiService.unavailable(ui.context());
        assertTrue(why.contains("needs Burp Suite Professional"), why);
        javax.swing.JMenu m = AiMenu.analyze(ui.context(), null, users());
        assertFalse(m.isEnabled());
        assertEquals(why, m.getToolTipText());
    }

    @Test
    void scopeIsCheckedAgainstARealPathAndErrorsRefuse() throws Exception {
        java.util.List<String> seen = new java.util.ArrayList<>();
        MapperApp other = new MapperApp(home.resolve("scope"), new Prefs.Memory(), url -> {
            seen.add(url);
            if (url.contains("{")) throw new IllegalArgumentException("not a URL");
            return true;
        });
        other.openInitial();
        try {
            other.ingestor().ingest(List.of(Fx.get("/api/v1/users/7").build(), Fx.get("/api/v1/users/9").build()));
            MapperUi u2 = MapperUi.create(other, new StandaloneBridge(true, List.of(fake)));
            try {
                var e = other.model().read(() -> other.model().endpoints().iterator().next());
                assertTrue(e.template().contains("{"), e.template());
                seen.clear();
                assertEquals(null, AiService.refusal(u2.context(), e));
                assertFalse(seen.isEmpty() || seen.get(seen.size() - 1).contains("{"), seen.toString());
            } finally {
                SwingUtilities.invokeAndWait(u2::dispose);
            }
        } finally {
            other.close();
        }
        MapperApp broken = new MapperApp(home.resolve("broken"), new Prefs.Memory(), url -> { throw new IllegalStateException("boom"); });
        broken.openInitial();
        try {
            var rec = Fx.get("/x").build();
            MapperUi u3 = MapperUi.create(broken, new StandaloneBridge(true, List.of(fake)));
            try {
                Fx.ingestor(broken.model()).ingest(List.of(rec));
                var e = broken.model().read(() -> broken.model().endpoints().iterator().next());
                String r = AiService.refusal(u3.context(), e);
                assertNotNull(r, "a failing scope check refuses (ScopePolicy treats Burp errors as out of scope)");
            } finally {
                SwingUtilities.invokeAndWait(u3::dispose);
            }
        } finally {
            broken.close();
        }
    }

    @Test
    void failuresAreStoredWithTheReason() throws Exception {
        fake.fail = "Burp AI request failed: out of credits";
        AiAnalysis a = sendAndWait("headers");
        assertTrue(a.failed());
        assertEquals("Burp AI request failed: out of credits", a.error());
    }

    @Test
    void outOfScopeEndpointsAreRefused() throws Exception {
        MapperApp other = new MapperApp(home.resolve("other"), new Prefs.Memory(), url -> false);
        other.openInitial();
        try {
            other.ingestor().ingest(List.of(Fx.get("/x").build()));
            MapperUi u2 = MapperUi.create(other, new StandaloneBridge(true, List.of(fake)));
            try {
                var e = other.model().read(() -> other.model().endpoints().iterator().next());
                assertNotNull(AiService.refusal(u2.context(), e));
            } finally {
                SwingUtilities.invokeAndWait(u2::dispose);
            }
        } finally {
            other.close();
        }
    }
}
