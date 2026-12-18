package io.attacksurfacemapper.ui;

import io.attacksurfacemapper.app.MapperApp;
import io.attacksurfacemapper.fixture.Fx;
import io.attacksurfacemapper.settings.Prefs;
import io.attacksurfacemapper.ui.dialogs.StorageDialogAccess;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.swing.SwingUtilities;
import java.awt.GraphicsEnvironment;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

class StorageDialogTest {
    @TempDir
    Path home;

    @Test
    void storageDialogPreviewsAndPrunesOldRepeats() throws Exception {
        assumeFalse(GraphicsEnvironment.isHeadless(), "dialogs need a display (run with -Pgui)");
        MapperApp app = new MapperApp(home, new Prefs.Memory(), url -> true);
        MapperUi ui = null;
        try {
            app.openInitial();
            List<io.attacksurfacemapper.domain.HttpRecord> recs = new ArrayList<>();
            for (int i = 0; i < 12; i++) recs.add(Fx.get("/poll").respBody("application/json", "{\"n\":" + i + "}").at(i * 1000).build());
            app.ingestor().ingest(recs);
            app.saveNow();
            ui = MapperUi.create(app, new StandaloneBridge(true));
            UiContext ctx = ui.context();
            AtomicReference<StorageDialogAccess> d = new AtomicReference<>();
            SwingUtilities.invokeAndWait(() -> d.set(new StorageDialogAccess(ctx)));
            StorageDialogAccess dlg = d.get();
            awaitPending(dlg, 6, 5); // 12 repeats - newest 5 - first = 6
            SwingUtilities.invokeAndWait(() -> dlg.setKeep(3));
            awaitPending(dlg, 8, 3);
            UiPreview.render((javax.swing.JComponent) dlg.dialog().getContentPane(), 560, 300, "storage-dialog");
            SwingUtilities.invokeAndWait(() -> dlg.runPrune(3));
            awaitPending(dlg, 0, 3);
            assertEquals(4, app.store().storageStats().recordsWithBodies(), "first + newest three keep bodies");
            assertEquals(12, app.store().storageStats().records(), "metadata kept");
            SwingUtilities.invokeAndWait(() -> dlg.dialog().dispose());
        } finally {
            if (ui != null) SwingUtilities.invokeAndWait(ui::dispose);
            app.close();
        }
    }

    private static void awaitPending(StorageDialogAccess d, int expected, int keep) throws Exception {
        long end = System.currentTimeMillis() + 10_000;
        int[] got = {-2};
        while (System.currentTimeMillis() < end) {
            SwingUtilities.invokeAndWait(() -> got[0] = d.keep() == keep ? d.pending() : -3);
            if (got[0] == expected) return;
            Thread.sleep(50);
        }
        assertTrue(false, "pending prune count " + got[0] + ", expected " + expected);
    }
}
