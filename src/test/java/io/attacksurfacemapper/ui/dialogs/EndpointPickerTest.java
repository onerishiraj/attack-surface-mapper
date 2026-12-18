package io.attacksurfacemapper.ui.dialogs;

import io.attacksurfacemapper.app.MapperApp;
import io.attacksurfacemapper.fixture.Fx;
import io.attacksurfacemapper.settings.Prefs;
import io.attacksurfacemapper.ui.MapperUi;
import io.attacksurfacemapper.ui.StandaloneBridge;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import java.awt.GraphicsEnvironment;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

/** Typing in the picker filters once after a pause, not on every keystroke. */
class EndpointPickerTest {
    @TempDir
    Path home;

    @Test
    void filterRunsOnceAfterTypingPauses() throws Exception {
        assumeFalse(GraphicsEnvironment.isHeadless(), "dialogs need a display (run with -Pgui)");
        MapperApp app = new MapperApp(home, new Prefs.Memory(), url -> true);
        app.openInitial();
        List<io.attacksurfacemapper.domain.HttpRecord> recs = new ArrayList<>();
        for (int i = 0; i < 300; i++) recs.add(Fx.get("/api/v1/item" + i + "/detail").respBody("application/json", "{}").build());
        app.ingestor().ingest(recs);
        MapperUi ui = MapperUi.create(app, new StandaloneBridge(true));
        AtomicReference<EndpointPicker> p = new AtomicReference<>();
        try {
            SwingUtilities.invokeAndWait(() -> p.set(new EndpointPicker(null, ui.context(), "Pick")));
            int before = p.get().filterRuns();
            JTextField q = (JTextField) ((java.awt.BorderLayout) p.get().getContentPane().getLayout()).getLayoutComponent(java.awt.BorderLayout.NORTH);
            for (char c : "item12".toCharArray()) {
                SwingUtilities.invokeAndWait(() -> q.setText(q.getText() + c));
                Thread.sleep(20); // faster than the debounce
            }
            SwingUtilities.invokeAndWait(() -> assertEquals(before, p.get().filterRuns(), "no filtering while typing"));
            Thread.sleep(EndpointPicker.DEBOUNCE_MS * 3L);
            SwingUtilities.invokeAndWait(() -> {
                assertEquals(before + 1, p.get().filterRuns(), "one filter run after the pause");
                assertEquals(11, p.get().shownCount(), "item12 and item120..item129");
            });
            // Enter applies a pending filter immediately
            SwingUtilities.invokeAndWait(() -> {
                q.setText("item299");
                q.postActionEvent();
                assertEquals(1, p.get().shownCount());
            });
        } finally {
            SwingUtilities.invokeAndWait(() -> {
                if (p.get() != null) p.get().dispose();
                ui.dispose();
            });
            app.close();
        }
    }
}
