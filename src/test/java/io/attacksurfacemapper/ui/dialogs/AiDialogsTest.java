package io.attacksurfacemapper.ui.dialogs;

import io.attacksurfacemapper.ai.FakeProvider;
import io.attacksurfacemapper.ai.PromptLibrary;
import io.attacksurfacemapper.ai.PromptTemplate;
import io.attacksurfacemapper.app.MapperApp;
import io.attacksurfacemapper.fixture.Fx;
import io.attacksurfacemapper.settings.Prefs;
import io.attacksurfacemapper.ui.MapperUi;
import io.attacksurfacemapper.ui.StandaloneBridge;
import io.attacksurfacemapper.ui.UiPreview;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.swing.JComponent;
import javax.swing.SwingUtilities;
import java.awt.GraphicsEnvironment;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

class AiDialogsTest {
    @TempDir
    Path home;
    MapperApp app;
    MapperUi ui;
    final FakeProvider fake = new FakeProvider();

    @BeforeEach
    void setUp() throws Exception {
        assumeFalse(GraphicsEnvironment.isHeadless(), "dialogs need a display (run with -Pgui)");
        app = new MapperApp(home, new Prefs.Memory(), url -> true);
        app.openInitial();
        app.ingestor().ingest(List.of(Fx.req("POST", "/api/v1/users/7/email").header("Cookie", "sid=SECRETSESSION")
                .body("application/json", "{\"email\":\"a@b.test\",\"password\":\"Hunter2!\"}").respBody("application/json", "{\"ok\":true}").build()));
        app.saveNow();
        ui = MapperUi.create(app, new StandaloneBridge(false, List.of(fake)));
    }

    @AfterEach
    void tearDown() throws Exception {
        if (ui != null) SwingUtilities.invokeAndWait(ui::dispose);
        if (app != null) app.close();
    }

    void waitFor(java.util.function.BooleanSupplier c) throws Exception {
        long end = System.currentTimeMillis() + 10_000;
        while (!c.getAsBoolean() && System.currentTimeMillis() < end) {
            Thread.sleep(20);
            SwingUtilities.invokeAndWait(() -> { });
        }
        assertTrue(c.getAsBoolean(), "condition not met in time");
    }

    @Test
    void previewShowsRedactedTextAndSendsOnlyOnSend() throws Exception {
        var e = app.model().read(() -> app.model().endpoints().iterator().next());
        AiPreviewDialog[] d = new AiPreviewDialog[1];
        SwingUtilities.invokeAndWait(() -> d[0] = new AiPreviewDialog(null, ui.context(), e, PromptLibrary.builtIn("authz"), null, a -> { }));
        waitFor(() -> d[0].built != null);
        assertTrue(d[0].redact.isSelected(), "redaction on by default");
        String text = d[0].preview.getText();
        assertFalse(text.contains("SECRETSESSION") || text.contains("Hunter2!"), "preview is redacted");
        assertTrue(text.contains("POST https://app.acme.test/api/v1/users/7/email"));
        assertTrue(d[0].send.isEnabled());
        assertTrue(fake.calls.isEmpty(), "nothing sent before Send");
        UiPreview.layout((JComponent) d[0].getContentPane(), 1000, 640);
        UiPreview.render((JComponent) d[0].getContentPane(), 1000, 640, "dialog-ai-preview");

        fake.unavailable = "Burp AI needs Burp Suite Professional";
        SwingUtilities.invokeAndWait(() -> d[0].provider.setSelectedIndex(0));
        SwingUtilities.invokeAndWait(() -> d[0].rebuild());
        assertFalse(d[0].send.isEnabled(), "unavailable provider cannot send");
        assertTrue(d[0].status.getText().contains("needs Burp Suite Professional"));
        fake.unavailable = null;
        SwingUtilities.invokeAndWait(() -> d[0].rebuild());
        SwingUtilities.invokeAndWait(() -> d[0].send());
        waitFor(() -> !app.model().read(() -> app.model().analyses().isEmpty()));
        assertEquals(1, fake.calls.size());
        assertEquals("fake", app.prefs().get(io.attacksurfacemapper.ai.AiService.PROVIDER_KEY), "provider remembered");
    }

    @Test
    void promptLibraryEditsSaveAndReset() throws Exception {
        PromptLibraryDialog[] d = new PromptLibraryDialog[1];
        SwingUtilities.invokeAndWait(() -> d[0] = new PromptLibraryDialog(null, ui.context()));
        UiPreview.layout((JComponent) d[0].getContentPane(), 980, 560);
        UiPreview.render((JComponent) d[0].getContentPane(), 980, 560, "dialog-ai-prompts");
        SwingUtilities.invokeAndWait(() -> {
            d[0].list.setSelectedIndex(0);
            assertFalse(d[0].delete.isEnabled(), "built-ins cannot be deleted");
            d[0].instructions.setText("Short: {{endpoint}}");
            d[0].add();
            d[0].name.setText("My JWT check");
            d[0].save();
        });
        List<PromptTemplate> back = PromptLibrary.load(app.prefs());
        assertEquals("Short: {{endpoint}}", back.get(0).instructions());
        assertTrue(back.stream().anyMatch(t -> t.name().equals("My JWT check") && !t.builtIn()));
        SwingUtilities.invokeAndWait(() -> {
            PromptLibraryDialog again = new PromptLibraryDialog(null, ui.context());
            again.list.setSelectedIndex(0);
            again.resetSelected();
            again.save();
        });
        assertEquals(PromptLibrary.BUILT_IN.get(0), PromptLibrary.load(app.prefs()).get(0));
    }
}
