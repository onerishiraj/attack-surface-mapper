package io.attacksurfacemapper.ui;

import io.attacksurfacemapper.app.MapperApp;
import io.attacksurfacemapper.fixture.Fx;
import io.attacksurfacemapper.graph.EndpointFilter;
import io.attacksurfacemapper.settings.Prefs;
import io.attacksurfacemapper.ui.views.InventoryView;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.swing.SwingUtilities;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class WorkspaceUiTest {
    @TempDir
    Path home;
    MapperApp app;
    MapperUi ui;

    @BeforeEach
    void setUp() throws Exception {
        app = new MapperApp(home, new Prefs.Memory(), url -> true);
        app.openInitial();
        app.ingestor().ingest(Fx.regressionFlows());
        app.saveNow();
        ui = MapperUi.create(app, new StandaloneBridge(true));
        SwingUtilities.invokeAndWait(() -> ((Workspace) ui.suiteTab()).showView("inventory"));
    }

    @AfterEach
    void tearDown() throws Exception {
        if (ui != null) SwingUtilities.invokeAndWait(ui::dispose);
        if (app != null) app.close();
    }

    Workspace tab() {
        return (Workspace) ui.suiteTab();
    }

    /** Inventory rows are built in the background; wait until the latest result is shown. */
    static void settle(InventoryView v) throws Exception {
        long end = System.currentTimeMillis() + 10_000;
        boolean[] ok = {false};
        while (System.currentTimeMillis() < end) {
            SwingUtilities.invokeAndWait(() -> ok[0] = v.settled());
            if (ok[0]) return;
            Thread.sleep(10);
        }
        throw new AssertionError("inventory did not settle");
    }

    @Test
    void inventoryShowsFilteredEndpointsAndSelectionDrivesInspector() throws Exception {
        UiPreview.layout(tab(), 1600, 900);
        InventoryView inv = (InventoryView) tab().views().get("inventory");
        settle(inv);
        int defaultRows = inv.rows().size();
        assertTrue(defaultRows >= 15, "rows " + defaultRows);
        assertTrue(inv.rows().stream().noneMatch(r -> r.path().endsWith(".png")), "static hidden by default");

        String rooms = inv.rows().stream().filter(r -> r.path().equals("/home/rooms/{id}") && r.method().equals("GET")).findFirst().orElseThrow().id();
        SwingUtilities.invokeAndWait(() -> ctx().selection.select(this, rooms));
        assertEquals(rooms, tab().inspector().nodeId());
        assertEquals(1, inv.table().getSelectedRowCount(), "table follows shared selection");

        SwingUtilities.invokeAndWait(() -> {
            EndpointFilter f = new EndpointFilter();
            f.applyPreset(EndpointFilter.Preset.STATE_CHANGING, 0);
            tab().setFilter(f);
        });
        settle(inv);
        assertTrue(inv.rows().stream().allMatch(r -> r.stateChanging()));
        SwingUtilities.invokeAndWait(() -> { }); // the status update queued with the rows
        String status = tab().statusText();
        assertTrue(status.startsWith("Inventory: " + inv.rows().size() + " of "), "status follows the new rows at once: " + status);
        assertTrue(inv.rows().size() < defaultRows);

        // wait for background evidence load, then render for visual review
        Thread.sleep(400);
        UiPreview.flushEdt();
        SwingUtilities.invokeAndWait(() -> tab().setFilter(new EndpointFilter()));
        settle(inv);
        Path png = UiPreview.render(tab(), 1600, 900, "workspace-inventory");
        assertTrue(png.toFile().length() > 10_000);
    }

    @Test
    void searchMatchesParametersNotesAndTags() throws Exception {
        InventoryView inv = (InventoryView) tab().views().get("inventory");
        SwingUtilities.invokeAndWait(() -> {
            EndpointFilter f = new EndpointFilter();
            f.text = "password";
            tab().setFilter(f);
        });
        settle(inv);
        assertEquals(1, inv.rows().size(), "only the login POST has a 'password' parameter");
        assertEquals("POST", inv.rows().get(0).method());
    }

    @Test
    void popOutWindowsShareSelectionButNotFiltersAndCloseOnDispose() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeFalse(java.awt.GraphicsEnvironment.isHeadless(), "needs a display");
        SwingUtilities.invokeAndWait(() -> tab().getClass());
        SwingUtilities.invokeAndWait(() -> ui.detach(tab()));
        assertEquals(1, ui.windows().size());
        Workspace pop = ui.windows().get(0).workspace();
        SwingUtilities.invokeAndWait(() -> pop.showView("inventory"));
        SwingUtilities.invokeAndWait(() -> {
            EndpointFilter f = new EndpointFilter();
            f.text = "graphql";
            pop.setFilter(f);
        });
        InventoryView tabInv = (InventoryView) tab().views().get("inventory");
        InventoryView popInv = (InventoryView) pop.views().get("inventory");
        settle(tabInv);
        settle(popInv);
        assertTrue(popInv.rows().size() < tabInv.rows().size(), "filters are per window");
        String id = popInv.rows().get(0).id();
        SwingUtilities.invokeAndWait(() -> ctx().selection.select(pop, id));
        assertEquals(id, tab().inspector().nodeId(), "selection is shared");
        SwingUtilities.invokeAndWait(ui::dispose);
        assertEquals(0, ui.windows().size());
        assertTrue(java.util.Arrays.stream(java.awt.Window.getWindows()).noneMatch(w -> w.isDisplayable() && w instanceof DetachedWindow));
        ui = null;
    }

    @Test
    void disposeStopsUiThreads() throws Exception {
        UiContext c = ctx();
        SwingUtilities.invokeAndWait(ui::dispose);
        assertTrue(c.jobsStopped());
        ui = null;
        app.close();
        assertTrue(app.threadsStopped());
        app = null;
    }

    UiContext ctx() {
        return ui.context();
    }
}
