package io.attacksurfacemapper.ui;

import io.attacksurfacemapper.app.MapperApp;
import io.attacksurfacemapper.fixture.Fx;
import io.attacksurfacemapper.settings.Prefs;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.swing.JDialog;
import javax.swing.JFrame;
import javax.swing.SwingUtilities;
import java.awt.Dialog;
import java.awt.GraphicsEnvironment;
import java.awt.Rectangle;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

/** Pop-outs are modeless dialogs owned by the host (Burp's suite frame) and can still go full screen and back. */
class PopOutWindowTest {
    @TempDir
    Path home;

    @Test
    void popOutIsAnOwnedModelessDialogWithFullScreen() throws Exception {
        assumeFalse(GraphicsEnvironment.isHeadless(), "needs a display (run with -Pgui)");
        MapperApp app = new MapperApp(home, new Prefs.Memory(), url -> true);
        app.openInitial();
        app.ingestor().ingest(List.of(Fx.get("/api/v1/users/7").respBody("application/json", "{}").build()));
        AtomicReference<JFrame> frame = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> frame.set(new JFrame("host")));
        MapperUi ui = MapperUi.create(app, new StandaloneBridge(true).withOwnerFrame(frame.get()));
        try {
            SwingUtilities.invokeAndWait(() -> ui.detach((Workspace) ui.suiteTab()));
            DetachedWindow w = ui.windows().get(0);
            SwingUtilities.invokeAndWait(() -> {
                assertTrue(w instanceof JDialog);
                assertSame(frame.get(), w.getOwner(), "owned by the host frame");
                assertEquals(Dialog.ModalityType.MODELESS, w.getModalityType(), "never blocks Burp");
                assertTrue(w.isResizable());
            });
            AtomicReference<Rectangle> before = new AtomicReference<>();
            SwingUtilities.invokeAndWait(() -> {
                before.set(w.getBounds());
                w.toggleFullscreen();
            });
            SwingUtilities.invokeAndWait(() -> {
                assertTrue(w.isFullscreen());
                assertTrue(w.isUndecorated());
                assertEquals(w.getGraphicsConfiguration().getBounds(), w.getBounds(), "covers its screen");
                assertSame(frame.get(), w.getOwner(), "still owned in full screen");
                w.toggleFullscreen();
            });
            SwingUtilities.invokeAndWait(() -> {
                assertFalse(w.isFullscreen());
                assertFalse(w.isUndecorated());
                assertEquals(before.get(), w.getBounds(), "previous size and position restored");
            });
        } finally {
            SwingUtilities.invokeAndWait(() -> {
                ui.dispose();
                frame.get().dispose();
            });
            app.close();
        }
    }
}
