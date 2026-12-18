package io.attacksurfacemapper.ui.views;

import io.attacksurfacemapper.app.MapperApp;
import io.attacksurfacemapper.fixture.Fx;
import io.attacksurfacemapper.graph.EndpointFilter;
import io.attacksurfacemapper.settings.Prefs;
import io.attacksurfacemapper.ui.MapperUi;
import io.attacksurfacemapper.ui.StandaloneBridge;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.swing.SwingUtilities;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The inventory never builds its rows on the Swing thread, and only the newest reload is applied. */
class InventoryAsyncTest {
    @TempDir
    Path home;
    MapperApp app;
    MapperUi ui;

    @AfterEach
    void tearDown() throws Exception {
        if (ui != null) SwingUtilities.invokeAndWait(ui::dispose);
        if (app != null) app.close();
    }

    @Test
    void rowsAreBuiltOffTheEdtAndStaleResultsAreDropped() throws Exception {
        app = new MapperApp(home, new Prefs.Memory(), url -> true);
        app.openInitial();
        app.ingestor().ingest(List.of(Fx.get("/api/v1/a").respBody("application/json", "{}").build(),
                Fx.req("POST", "/api/v1/b").body("application/json", "{}").respBody("application/json", "{}").build()));
        ui = MapperUi.create(app, new StandaloneBridge(true));
        List<Runnable> queued = new ArrayList<>();
        AtomicReference<InventoryView> v = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            var c = ui.context();
            v.set(new InventoryView(c.model(), c.selection, c.theme(), queued::add)); // capture instead of running
        });
        SwingUtilities.invokeAndWait(() -> {
            assertEquals(0, v.get().rows().size(), "nothing is computed on the EDT");
            assertFalse(v.get().settled());
            EndpointFilter f = new EndpointFilter();
            f.applyPreset(EndpointFilter.Preset.STATE_CHANGING, 0);
            v.get().setFilter(f);
        });
        assertEquals(2, queued.size(), "one job per reload");
        String[] thread = new String[2];
        Thread t = new Thread(() -> {
            thread[0] = Thread.currentThread().getName();
            queued.get(1).run(); // newest first
            queued.get(0).run(); // stale result arrives last and must be ignored
        }, "worker");
        t.start();
        t.join();
        long end = System.currentTimeMillis() + 5000;
        boolean[] ok = {false};
        while (!ok[0] && System.currentTimeMillis() < end) {
            SwingUtilities.invokeAndWait(() -> ok[0] = v.get().settled());
            Thread.sleep(5);
        }
        SwingUtilities.invokeAndWait(() -> {
            assertTrue(v.get().settled());
            assertEquals(1, v.get().rows().size(), "the newer (state-changing) filter wins: " + v.get().rows());
            assertEquals("POST", v.get().rows().get(0).method());
        });
        assertEquals("worker", thread[0]);
    }
}
