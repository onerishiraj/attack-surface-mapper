package io.attacksurfacemapper.ui.dialogs;

import io.attacksurfacemapper.app.MapperApp;
import io.attacksurfacemapper.fixture.Fx;
import io.attacksurfacemapper.graph.EndpointFilter;
import io.attacksurfacemapper.settings.Prefs;
import io.attacksurfacemapper.ui.MapperUi;
import io.attacksurfacemapper.ui.StandaloneBridge;
import io.attacksurfacemapper.ui.UiContext;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.swing.JDialog;
import javax.swing.JFrame;
import javax.swing.SwingUtilities;
import java.awt.GraphicsEnvironment;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

/** Every dialog opened without a calling window is owned by the host frame (Burp's suite frame inside Burp). */
class DialogOwnerTest {
    @TempDir
    Path home;

    @Test
    void dialogsWithoutACallerAreOwnedByTheHostFrame() throws Exception {
        assumeFalse(GraphicsEnvironment.isHeadless(), "dialogs need a display (run with -Pgui)");
        MapperApp app = new MapperApp(home, new Prefs.Memory(), url -> true);
        app.openInitial();
        app.ingestor().ingest(List.of(Fx.get("/api/v1/users/7").respBody("application/json", "{}").build()));
        JFrame frame = new JFrame("host");
        MapperUi ui = MapperUi.create(app, new StandaloneBridge(true).withOwnerFrame(frame));
        try {
            UiContext ctx = ui.context();
            var e = app.model().read(() -> app.model().endpoints().iterator().next());
            List<Function<UiContext, JDialog>> makers = new ArrayList<>(List.of(
                    c -> new StorageDialog(null, c, () -> { }),
                    c -> new RolesDialog(null, c),
                    c -> new GroupsDialog(null, c),
                    c -> new CaptureSettingsDialog(null, c),
                    c -> new ProjectsDialog(null, c, () -> { }),
                    c -> new EndpointPicker(null, c, "Pick"),
                    c -> new FilterDialog(null, c, new EndpointFilter()),
                    c -> new PromptLibraryDialog(null, c),
                    c -> new AiPreviewDialog(null, c, e, null, null, null)));
            for (var make : makers) {
                SwingUtilities.invokeAndWait(() -> {
                    JDialog d = make.apply(ctx);
                    try {
                        assertSame(frame, d.getOwner(), d.getTitle());
                    } finally {
                        d.dispose();
                    }
                });
            }
        } finally {
            SwingUtilities.invokeAndWait(() -> {
                ui.dispose();
                frame.dispose();
            });
            app.close();
        }
    }
}
