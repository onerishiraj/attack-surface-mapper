package io.attacksurfacemapper.ui.panels;

import io.attacksurfacemapper.app.MapperApp;
import io.attacksurfacemapper.fixture.Fx;
import io.attacksurfacemapper.graph.Projections;
import io.attacksurfacemapper.settings.Prefs;
import io.attacksurfacemapper.ui.MapperUi;
import io.attacksurfacemapper.ui.StandaloneBridge;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.swing.SwingUtilities;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The status bar explains an empty map: out-of-scope traffic is counted and, when nothing is in scope, how to fix it. */
class ScopeHintTest {
    @TempDir
    Path home;
    MapperApp app;
    MapperUi ui;

    @AfterEach
    void tearDown() throws Exception {
        if (ui != null) SwingUtilities.invokeAndWait(ui::dispose);
        if (app != null) app.close();
    }

    String[] status(SummaryStrip strip) throws Exception {
        AtomicReference<String[]> out = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            strip.refreshCapture();
            out.set(new String[]{strip.captureText(), strip.captureTip()});
        });
        return out.get();
    }

    @Test
    void nothingInScopeShowsHowToFixIt() throws Exception {
        app = new MapperApp(home, new Prefs.Memory(), url -> true);
        app.openInitial();
        ui = MapperUi.create(app, new StandaloneBridge(true));
        AtomicReference<SummaryStrip> strip = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> strip.set(new SummaryStrip(ui.context())));

        String[] quiet = status(strip.get());
        assertFalse(quiet[0].contains("scope"), "no hint before any traffic: " + quiet[0]);

        app.pipeline().stats().outOfScope.addAndGet(3);
        String[] none = status(strip.get());
        assertTrue(none[0].contains("nothing in scope (3 skipped)"), none[0]);
        assertTrue(none[1].contains("Add to scope"), "tooltip says how to add the target to scope");
        assertTrue(none[1].contains("Capture settings…"), "tooltip names where capture settings live in this host");
        assertTrue(none[1].contains("Import"), "tooltip mentions importing existing history");

        app.ingestor().ingest(List.of(Fx.get("/api/v1/items").respBody("application/json", "[]").build()));
        app.pipeline().stats().processed.incrementAndGet();
        String[] some = status(strip.get());
        assertFalse(some[0].contains("nothing in scope"), some[0]);
        assertTrue(some[0].contains("out of scope 3"), "skipped traffic stays visible: " + some[0]);
    }

    @Test
    void emptyMapMessageMentionsScope() {
        assertTrue(Projections.EMPTY_PROJECT.contains("target scope"));
        assertTrue(Projections.EMPTY_PROJECT.contains("Import"));
    }
}
