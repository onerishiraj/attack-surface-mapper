package io.surfaceatlas.ui;

import io.surfaceatlas.app.AtlasApp;
import io.surfaceatlas.capture.HistorySource;
import io.surfaceatlas.ui.dialogs.BurpImportDialog;
import io.surfaceatlas.ui.dialogs.CaptureSettingsDialog;
import io.surfaceatlas.ui.dialogs.ProjectsDialog;
import io.surfaceatlas.ui.views.FunctionsView;
import io.surfaceatlas.ui.views.HierarchyView;
import io.surfaceatlas.ui.views.InventoryView;
import io.surfaceatlas.ui.views.WorkflowView;

import javax.swing.JComponent;
import javax.swing.JOptionPane;
import javax.swing.SwingUtilities;
import java.awt.Window;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;

/** Root of all Surface Atlas – Attack Surface Mapper UI: the Burp suite tab plus any number of pop-out windows, all over one shared model. */
public final class AtlasUi implements Workspace.Host {
    private static final int MAX_WINDOWS = 4;
    private final UiContext ctx;
    private final Workspace tab;
    private final io.surfaceatlas.ui.panels.CaptureSettingsPanel settingsPanel;
    private final boolean settingsInHost;
    private final List<DetachedWindow> windows = new ArrayList<>();
    private boolean disposed;

    private AtlasUi(AtlasApp app, HostBridge host) {
        this.ctx = new UiContext(app, host);
        this.settingsPanel = new io.surfaceatlas.ui.panels.CaptureSettingsPanel(ctx, true);
        this.settingsInHost = host.registerSettingsPanel(settingsPanel, io.surfaceatlas.ui.panels.CaptureSettingsPanel.KEYWORDS);
        this.tab = newWorkspace(this, app.prefs().get("tab.view", "directory"));
        app.addListener(info -> SwingUtilities.invokeLater(this::projectSwitched));
    }

    /** Must run on the EDT (it does so itself if called elsewhere). */
    public static AtlasUi create(AtlasApp app, HostBridge host) {
        if (SwingUtilities.isEventDispatchThread()) return new AtlasUi(app, host);
        AtlasUi[] out = new AtlasUi[1];
        try {
            SwingUtilities.invokeAndWait(() -> out[0] = new AtlasUi(app, host));
        } catch (Exception e) {
            throw new IllegalStateException("Could not build " + io.surfaceatlas.Product.NAME + " UI", e);
        }
        return out[0];
    }

    public static List<Function<UiContext, View>> defaultViews() {
        List<Function<UiContext, View>> v = new ArrayList<>();
        v.add(c -> new HierarchyView(c, HierarchyView.Kind.DIRECTORY));
        v.add(c -> new HierarchyView(c, HierarchyView.Kind.MIND_MAP));
        v.add(c -> new FunctionsView(c));
        v.add(c -> new WorkflowView(c));
        v.add(c -> new io.surfaceatlas.ui.views.RelationsView(c));
        v.add(c -> new io.surfaceatlas.ui.views.SequenceView(c));
        v.add(c -> new HierarchyView(c, HierarchyView.Kind.COVERAGE));
        v.add(c -> {
            InventoryView iv = new InventoryView(c.model(), c.selection, c.theme(), c::layout);
            iv.setRowMenu(id -> {
                javax.swing.JPopupMenu p = new javax.swing.JPopupMenu();
                p.add(AiMenu.analyze(c, iv.table(), id));
                return p;
            });
            return iv;
        });
        v.add(c -> new io.surfaceatlas.ui.views.ParametersView(c));
        v.add(c -> new io.surfaceatlas.ui.views.AccessMatrixView(c));
        v.add(c -> new io.surfaceatlas.ui.views.ThreatModelView(c));
        v.add(c -> new io.surfaceatlas.ui.views.FindingsView(c));
        v.add(c -> new io.surfaceatlas.ui.views.CompareView(c));
        return v;
    }

    private Workspace newWorkspace(Workspace.Host host, String initial) {
        return new Workspace(ctx, host, defaultViews(), initial);
    }

    public JComponent suiteTab() { return tab; }
    public UiContext context() { return ctx; }
    public List<DetachedWindow> windows() { return List.copyOf(windows); }

    private void projectSwitched() {
        if (disposed) return;
        ctx.selection.clear(this);
        settingsPanel.reload(); // capture settings are per project
        ctx.actAs(null, null); // role ids are per project; the new project's capture pipeline starts unattributed
        ctx.refresher.modelChanged(java.util.EnumSet.of(io.surfaceatlas.model.ChangeKind.PROJECT), 0);
        windows.forEach(w -> w.setTitle(io.surfaceatlas.Product.NAME + " — " + (ctx.app.current() == null ? "map" : ctx.app.current().name())));
    }

    @Override
    public void detach(Workspace from) {
        if (windows.size() >= MAX_WINDOWS) {
            windows.get(windows.size() - 1).toFront();
            return;
        }
        int index = windows.size() + 1;
        Window owner = SwingUtilities.getWindowAncestor(tab);
        DetachedWindow[] holder = new DetachedWindow[1];
        Workspace.Host host = new Workspace.Host() {
            @Override public void detach(Workspace f) { AtlasUi.this.detach(f); }
            @Override public void redock(Workspace f) { closeWindow(holder[0]); }
            @Override public void toggleFullscreen(Workspace f) { holder[0].toggleFullscreen(); }
            @Override public boolean isDetached() { return true; }
            @Override public void showCaptureSettings(Workspace f) { AtlasUi.this.showCaptureSettings(f); }
            @Override public boolean captureSettingsButton() { return AtlasUi.this.captureSettingsButton(); }
            @Override public void showImport(Workspace f) { AtlasUi.this.showImport(f); }
            @Override public void showProjects(Workspace f) { AtlasUi.this.showProjects(f); }
            @Override public void showExport(Workspace f) { AtlasUi.this.showExport(f); }
        };
        String view = from.activeView() == null ? "directory" : from.activeView().id();
        DetachedWindow w = new DetachedWindow(ctx, index, h -> newWorkspace(h, view), host, owner);
        holder[0] = w;
        w.workspace().setFilter(from.filter());
        w.addWindowListener(new java.awt.event.WindowAdapter() {
            @Override
            public void windowClosed(java.awt.event.WindowEvent e) {
                if (windows.remove(w)) w.workspace().dispose();
            }
        });
        windows.add(w);
        w.setVisible(true);
    }

    private void closeWindow(DetachedWindow w) {
        if (w == null) return;
        windows.remove(w);
        w.close();
        Window owner = SwingUtilities.getWindowAncestor(tab);
        if (owner != null) owner.toFront();
    }

    @Override public void redock(Workspace from) { }
    @Override public void toggleFullscreen(Workspace from) { detach(from); }
    @Override public boolean isDetached() { return false; }

    @Override
    public boolean captureSettingsButton() { return !settingsInHost; }

    /** The panel shown in the host's settings window (test access). */
    public io.surfaceatlas.ui.panels.CaptureSettingsPanel settingsPanel() { return settingsPanel; }

    @Override
    public void showCaptureSettings(Workspace from) {
        if (settingsInHost) { // the panel lives in the host's settings window
            ctx.host.openSettingsWindow();
            return;
        }
        new CaptureSettingsDialog(SwingUtilities.getWindowAncestor(from), ctx).setVisible(true);
        ctx.refresher.flushNow();
    }

    @Override
    public void showImport(Workspace from) {
        HistorySource src = ctx.host.history();
        if (src == null) {
            io.surfaceatlas.ui.dialogs.FileImportFlow.run(from, ctx, this::projectSwitched);
            return;
        }
        Object[] choices = {"Burp history / site map / issues…", "File…", "Cancel"};
        int c = JOptionPane.showOptionDialog(from, "Import from Burp or from a file (HAR, Burp XML, OpenAPI, sitemap, URL list, CSV, " + io.surfaceatlas.Product.NAME + " bundle)?",
                "Import", JOptionPane.DEFAULT_OPTION, JOptionPane.QUESTION_MESSAGE, null, choices, choices[0]);
        if (c == 0) new BurpImportDialog(SwingUtilities.getWindowAncestor(from), ctx, src).setVisible(true);
        else if (c == 1) io.surfaceatlas.ui.dialogs.FileImportFlow.run(from, ctx, this::projectSwitched);
    }

    @Override
    public void showProjects(Workspace from) {
        new ProjectsDialog(SwingUtilities.getWindowAncestor(from), ctx, this::projectSwitched).setVisible(true);
    }

    @Override
    public void showExport(Workspace from) {
        View v = from.activeView();
        io.surfaceatlas.ui.graph.GraphView gv = v instanceof io.surfaceatlas.ui.graph.GraphView g ? g
                : (io.surfaceatlas.ui.graph.GraphView) from.views().get("directory");
        new io.surfaceatlas.ui.dialogs.ExportDialog(SwingUtilities.getWindowAncestor(from), ctx, from.filter(), gv::buildNow,
                gv.title()).setVisible(true);
    }

    /** Closes every window and stops UI timers and threads. Called on extension unload (EDT). */
    public void dispose() {
        if (disposed) return;
        disposed = true;
        for (DetachedWindow w : List.copyOf(windows)) w.close();
        windows.clear();
        tab.dispose();
        ctx.dispose();
    }
}
