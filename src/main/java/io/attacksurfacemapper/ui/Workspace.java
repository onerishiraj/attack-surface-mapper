package io.attacksurfacemapper.ui;

import io.attacksurfacemapper.graph.EndpointFilter;
import io.attacksurfacemapper.model.ChangeKind;
import io.attacksurfacemapper.ui.panels.InspectorPanel;
import io.attacksurfacemapper.ui.panels.NavTree;
import io.attacksurfacemapper.ui.panels.SummaryStrip;

import javax.swing.BorderFactory;
import javax.swing.ButtonGroup;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JSplitPane;
import javax.swing.JTextField;
import javax.swing.JToggleButton;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.FlowLayout;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

/**
 * The complete Attack Surface Mapper workspace: command bar, summary, navigation, active view, inspector and status bar. One
 * instance lives in the Burp tab and one in each pop-out window; they share the model and selection but each has
 * its own filter, active view and viewport.
 */
public final class Workspace extends JPanel implements UiRefresher.Target, SelectionModel.Listener {
    /** Window-level commands provided by the owner (tab or pop-out window). */
    public interface Host {
        void detach(Workspace from);

        void redock(Workspace from);

        void toggleFullscreen(Workspace from);

        boolean isDetached();

        void showCaptureSettings(Workspace from);

        /** False when capture settings live in the host's settings window, so the toolbar has no button for them. */
        default boolean captureSettingsButton() { return true; }

        void showImport(Workspace from);

        void showProjects(Workspace from);

        void showExport(Workspace from);
    }

    private final UiContext ctx;
    private final Host host;
    private final Map<String, View> views = new LinkedHashMap<>();
    private final CardLayout cards = new CardLayout();
    private final JPanel viewArea = new JPanel(cards);
    private final Map<String, JToggleButton> viewButtons = new LinkedHashMap<>();
    private final SummaryStrip summary;
    private final NavTree nav;
    private final InspectorPanel inspector;
    private final JLabel status = Ui.plain(" ");
    private final JLabel projectLabel = Ui.plain(" ");
    private final JLabel assessStatus = Ui.plain("");
    private final JPanel banner = new JPanel(new BorderLayout());
    private final JLabel bannerText = Ui.plain(" ");
    private String bannerDismissedFor;
    private final AssessMenu assess;
    private Runnable themeSync;
    private final JTextField search = new JTextField(22);
    private final JComboBox<EndpointFilter.Preset> presets = new JComboBox<>(EndpointFilter.Preset.values());
    private final JToggleButton captureToggle = new JToggleButton();
    private final JButton filtersButton;
    private final JButton undoButton;
    private final JButton redoButton;
    private final Timer statusTimer;
    private final JSplitPane outer;
    private final JSplitPane inner;
    private final Runnable undoListener = this::updateUndo;
    private EndpointFilter filter = new EndpointFilter();
    private View active;

    public Workspace(UiContext ctx, Host host, List<Function<UiContext, View>> viewFactories, String initialView) {
        super(new BorderLayout());
        this.ctx = ctx;
        this.host = host;
        Theme t = ctx.theme();
        summary = new SummaryStrip(ctx);
        nav = new NavTree(ctx);
        inspector = new InspectorPanel(ctx);

        for (Function<UiContext, View> f : viewFactories) {
            View v = f.apply(ctx);
            views.put(v.id(), v);
            v.setCountsListener(() -> { if (v == active) updateStatus(); });
            viewArea.add(v.component(), v.id());
        }

        JPanel command = new JPanel(new BorderLayout());
        command.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, t.line));
        JPanel leftCmd = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
        projectLabel.setFont(t.bold);
        leftCmd.add(projectLabel);
        leftCmd.add(Ui.button("Projects…", "Open, create, rename, back up or delete projects", e -> host.showProjects(this)));
        captureToggle.addActionListener(e -> {
            ctx.app.setCaptureSettings(ctx.app.captureSettings().withPaused(!captureToggle.isSelected()));
            updateCaptureToggle();
            summary.refreshCapture();
        });
        captureToggle.setToolTipText("Live capture of in-scope traffic from the selected Burp tools. " + io.attacksurfacemapper.Product.NAME + " never modifies or sends traffic.");
        leftCmd.add(captureToggle);
        if (host.captureSettingsButton()) {
            leftCmd.add(Ui.button("Capture settings…", "Tools, scope, exclusions and resource policy", e -> host.showCaptureSettings(this)));
        } else {
            captureToggle.setToolTipText(captureToggle.getToolTipText() + " Tools, scope and exclusions: " + ctx.host.captureSettingsLocation() + ".");
        }
        leftCmd.add(Ui.button("Import…", "Import Burp history, site map, issues or files", e -> host.showImport(this)));
        leftCmd.add(Ui.button("Export…", "Export the map or project (sensitive values redacted by default)", e -> host.showExport(this)));
        assess = new AssessMenu(ctx, this, () -> showView("compare"));
        if (!host.captureSettingsButton()) assess.setCaptureSettings(() -> host.showCaptureSettings(this));
        leftCmd.add(assess.button());
        command.add(leftCmd, BorderLayout.WEST);

        JPanel rightCmd = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 4));
        undoButton = Ui.button("Undo", null, e -> {
            ctx.undo.undo();
            ctx.refresher.flushNow();
        });
        redoButton = Ui.button("Redo", null, e -> {
            ctx.undo.redo();
            ctx.refresher.flushNow();
        });
        assessStatus.setFont(t.bold);
        assessStatus.getAccessibleContext().setAccessibleName("Recording and role status");
        rightCmd.add(assessStatus);
        JComboBox<String> colours = new JComboBox<>(new String[]{"Map colours: follow Burp", "Dark", "Light", "High contrast"});
        String[] keys = {"burp", "dark", "light", "contrast"};
        colours.setSelectedIndex(Math.max(0, java.util.Arrays.asList(keys).indexOf(ctx.themeChoice())));
        colours.setToolTipText("Colour scheme of maps; high contrast uses white on black with thick outlines");
        colours.getAccessibleContext().setAccessibleName("Map colour scheme");
        colours.addActionListener(e -> {
            if (!keys[colours.getSelectedIndex()].equals(ctx.themeChoice())) ctx.setThemeChoice(keys[colours.getSelectedIndex()]);
        });
        themeSync = () -> SwingUtilities.invokeLater(() -> {
            int i = java.util.Arrays.asList(keys).indexOf(ctx.themeChoice());
            if (i >= 0 && colours.getSelectedIndex() != i) colours.setSelectedIndex(i);
        });
        ctx.addThemeListener(themeSync);
        rightCmd.add(colours);
        rightCmd.add(undoButton);
        rightCmd.add(redoButton);
        if (host.isDetached()) {
            rightCmd.add(Ui.button("Full screen", "Toggle full screen (F11, Esc to leave)", e -> host.toggleFullscreen(this)));
            rightCmd.add(Ui.button("Re-dock", "Close this window and return to the Burp tab", e -> host.redock(this)));
        } else {
            rightCmd.add(Ui.button("Pop out", "Open this map in a separate resizable window (Ctrl+Shift+D)", e -> host.detach(this)));
        }
        command.add(rightCmd, BorderLayout.EAST);

        JPanel viewBar = new JPanel(new WrapLayout(FlowLayout.LEFT, 0, 0));
        JPanel viewSwitch = new JPanel(new FlowLayout(FlowLayout.LEFT, 2, 4));
        ButtonGroup group = new ButtonGroup();
        int key = 1;
        for (View v : views.values()) {
            JToggleButton b = new JToggleButton(v.title());
            b.setToolTipText(v.title() + " (Alt+" + key + ")");
            b.addActionListener(e -> showView(v.id()));
            group.add(b);
            viewButtons.put(v.id(), b);
            viewSwitch.add(b);
            if (key <= 9) {
                final String vid = v.id();
                Ui.bindKey(this, "alt " + key, "view-" + vid, () -> showView(vid));
            }
            key++;
        }
        viewBar.add(viewSwitch);
        JPanel filterBar = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 4));
        search.putClientProperty("JTextField.placeholderText", "Search path, parameter, note, #tag");
        search.setToolTipText("Search paths, examples, parameters, labels, notes and #tags (Ctrl+F)");
        search.getAccessibleContext().setAccessibleName("Search endpoints");
        Timer searchDelay = new Timer(200, e -> applyFilterChange(f -> f.text = search.getText()));
        searchDelay.setRepeats(false);
        search.getDocument().addDocumentListener(new DocumentListener() {
            public void insertUpdate(DocumentEvent e) { searchDelay.restart(); }
            public void removeUpdate(DocumentEvent e) { searchDelay.restart(); }
            public void changedUpdate(DocumentEvent e) { searchDelay.restart(); }
        });
        presets.setToolTipText("Quick filter presets");
        presets.getAccessibleContext().setAccessibleName("Filter preset");
        presets.addActionListener(e -> applyFilterChange(f -> f.applyPreset((EndpointFilter.Preset) presets.getSelectedItem(),
                ctx.model().read(ctx.model()::seq))));
        filtersButton = Ui.button("Filters", "All filter criteria for this window", e -> openFilterDialog());
        filterBar.add(new JLabel("Search"));
        filterBar.add(search);
        filterBar.add(presets);
        filterBar.add(filtersButton);
        filterBar.add(Ui.button("Fit", "Fit the whole map in view (F)", e -> { if (active != null) active.fitToScreen(); }));
        viewBar.add(filterBar);
        viewBar.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, t.line));

        JPanel top = new JPanel(new BorderLayout());
        JPanel north = new JPanel(new BorderLayout());
        north.add(command, BorderLayout.NORTH);
        north.add(banner, BorderLayout.SOUTH);
        buildBanner();
        top.add(north, BorderLayout.NORTH);
        top.add(summary, BorderLayout.CENTER);
        top.add(viewBar, BorderLayout.SOUTH);
        add(top, BorderLayout.NORTH);

        viewArea.setPreferredSize(new java.awt.Dimension(400, 300)); // let the inspector keep its preferred width
        viewArea.setMinimumSize(new java.awt.Dimension(200, 150));
        inner = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, viewArea, inspector);
        inner.setResizeWeight(1.0);
        inner.setBorder(null);
        outer = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, nav, inner);
        outer.setResizeWeight(0.0);
        outer.setBorder(null);
        outer.setDividerLocation(240);
        add(outer, BorderLayout.CENTER);

        JPanel statusBar = new JPanel(new BorderLayout());
        statusBar.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, t.line),
                BorderFactory.createEmptyBorder(3, 8, 3, 8)));
        status.setFont(t.small);
        statusBar.add(status, BorderLayout.WEST);
        add(statusBar, BorderLayout.SOUTH);

        Ui.bindKey(this, "ctrl F", "focus-search", search::requestFocusInWindow);
        Ui.bindKey(this, "meta F", "focus-search-mac", search::requestFocusInWindow);
        Ui.bindKey(this, "ctrl Z", "undo", () -> undoButton.doClick());
        Ui.bindKey(this, "meta Z", "undo-mac", () -> undoButton.doClick());
        Ui.bindKey(this, "ctrl shift Z", "redo", () -> redoButton.doClick());
        Ui.bindKey(this, "meta shift Z", "redo-mac", () -> redoButton.doClick());
        Ui.bindKey(this, "alt LEFT", "back", () -> ctx.selection.goBack(this));
        Ui.bindKey(this, "alt RIGHT", "forward", () -> ctx.selection.goForward(this));
        if (!host.isDetached()) Ui.bindKey(this, "ctrl shift D", "detach", () -> host.detach(this));
        else {
            Ui.bindKey(this, "F11", "fullscreen", () -> host.toggleFullscreen(this));
        }

        ctx.refresher.add(this);
        ctx.selection.addListener(this);
        ctx.undo.addListener(undoListener);
        statusTimer = new Timer(1000, e -> {
            summary.refreshCapture();
            updateStatus();
        });
        statusTimer.start();
        updateCaptureToggle();
        updateProject();
        updateUndo();
        showView(views.containsKey(initialView) ? initialView : views.keySet().iterator().next());
    }

    public UiContext context() { return ctx; }
    public View activeView() { return active; }
    public Map<String, View> views() { return views; }
    public EndpointFilter filter() { return filter.copy(); }
    public InspectorPanel inspector() { return inspector; }
    public NavTree nav() { return nav; }
    public SummaryStrip summary() { return summary; }

    public void showView(String id) {
        View v = views.get(id);
        if (v == null) return;
        active = v;
        cards.show(viewArea, id);
        JToggleButton b = viewButtons.get(id);
        if (b != null) b.setSelected(true);
        v.setFilter(filter.copy());
        v.selectionChanged(null);
        if (!host.isDetached()) ctx.app.prefs().put("tab.view", id);
        updateStatus();
        v.focus();
    }

    public void setFilter(EndpointFilter f) {
        filter = f.copy();
        filtersButton.setText(filter.activeCount() == 0 ? "Filters" : "Filters (" + filter.activeCount() + ")");
        if (!search.getText().equals(filter.text)) search.setText(filter.text);
        nav.setFilter(filter.copy());
        if (active != null) active.setFilter(filter.copy());
        updateStatus();
    }

    private void applyFilterChange(java.util.function.Consumer<EndpointFilter> change) {
        EndpointFilter f = filter.copy();
        change.accept(f);
        setFilter(f);
    }

    private void openFilterDialog() {
        io.attacksurfacemapper.ui.dialogs.FilterDialog d = new io.attacksurfacemapper.ui.dialogs.FilterDialog(javax.swing.SwingUtilities.getWindowAncestor(this),
                ctx, filter.copy());
        d.setVisible(true);
        if (d.result() != null) setFilter(d.result());
    }

    private void updateCaptureToggle() {
        boolean live = !ctx.app.captureSettings().paused();
        captureToggle.setSelected(live);
        captureToggle.setText(live ? "● Capturing" : "❚❚ Capture paused");
        captureToggle.getAccessibleContext().setAccessibleName(live ? "Capture is on; press to pause" : "Capture is paused; press to resume");
    }

    public void updateProject() {
        var p = ctx.app.current();
        projectLabel.setText(p == null ? "No project" : p.name());
        projectLabel.setToolTipText(p == null ? null : p.dir().toString());
    }

    private void updateUndo() {
        undoButton.setEnabled(ctx.undo.canUndo());
        redoButton.setEnabled(ctx.undo.canRedo());
        undoButton.setToolTipText(ctx.undo.canUndo() ? "Undo " + ctx.undo.undoLabel() + " (Ctrl+Z)" : "Nothing to undo");
        redoButton.setToolTipText(ctx.undo.canRedo() ? "Redo " + ctx.undo.redoLabel() + " (Ctrl+Shift+Z)" : "Nothing to redo");
    }

    private void buildBanner() {
        banner.setBackground(Theme.hex(0x5A4A12));
        banner.setBorder(BorderFactory.createEmptyBorder(4, 10, 4, 6));
        bannerText.setForeground(java.awt.Color.WHITE);
        banner.add(bannerText, BorderLayout.CENTER);
        JPanel b = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 0));
        b.setOpaque(false);
        b.add(Ui.button("Dismiss", null, e -> {
            var p = ctx.app.current();
            bannerDismissedFor = p == null ? null : p.id();
            updateBanner();
        }));
        banner.add(b, BorderLayout.EAST);
        updateBanner();
    }

    /** Recovery notice after an unclean shutdown: the last committed state was restored. */
    void updateBanner() {
        var p = ctx.app.current();
        boolean show = p != null && ctx.app.recoveredFromCrash() && !p.id().equals(bannerDismissedFor);
        if (show) bannerText.setText("\"" + p.name() + "\" was not closed cleanly last time (Burp quit or crashed). The last saved state was restored;"
                + " changes from the final ~2 seconds before the crash may be missing.");
        banner.setVisible(show);
    }

    public boolean recoveryBannerVisible() { return banner.isVisible(); }

    public void updateAssessStatus() {
        String s = AssessMenu.status(ctx);
        assessStatus.setText(s == null ? "" : s);
        assessStatus.setForeground(s != null && s.contains("● Recording") ? Theme.hex(0xE5534B) : ctx.theme().ink);
    }

    public String assessStatusText() { return assessStatus.getText(); }

    public AssessMenu assessMenu() { return assess; }

    /** The bottom status line (test access). */
    public String statusText() { return status.getText(); }

    private void updateStatus() {
        updateAssessStatus();
        StringBuilder b = new StringBuilder();
        if (active != null) b.append(active.title()).append(": ").append(active.counts());
        if (filter.activeCount() > 0) b.append("  ·  filters: ").append(filter.activeCount());
        String err = ctx.app.lastSaveError();
        if (err != null) b.append("  ·  SAVE FAILED, retrying: ").append(err);
        else {
            var s = ctx.app.store();
            if (s != null && s.lastFlush() > 0) b.append("  ·  saved ").append(Ui.shortTime(s.lastFlush()));
        }
        status.setText(b.toString());
        status.setForeground(err != null ? Theme.hex(0xE5534B) : ctx.theme().muted);
    }

    @Override
    public void refresh(Set<ChangeKind> kinds) {
        if (kinds.contains(ChangeKind.PROJECT)) {
            updateProject();
            updateCaptureToggle();
            updateBanner();
        }
        summary.refresh();
        if (kinds.contains(ChangeKind.ENDPOINTS) || kinds.contains(ChangeKind.ANNOTATIONS) || kinds.contains(ChangeKind.PROJECT)
                || kinds.contains(ChangeKind.GROUPS)) nav.reload();
        if (active != null) active.refresh(kinds);
        inspector.refresh(kinds);
        updateStatus();
    }

    @Override
    public void selectionChanged(Object source) {
        nav.selectionChanged(source);
        if (active != null) active.selectionChanged(source);
        String id = ctx.selection.primary();
        if (ctx.selection.selectedEdge() != null) inspector.showEdge(ctx.selection.selectedEdge());
        else if (!java.util.Objects.equals(id, inspector.nodeId())) inspector.show(id);
    }

    /** Persists per-window UI state such as divider positions and the active view. */
    public Map<String, String> state() {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("view", active == null ? "" : active.id());
        m.put("nav", String.valueOf(outer.getDividerLocation()));
        m.put("inspector", String.valueOf(inner.getDividerLocation()));
        return m;
    }

    public void dispose() {
        if (themeSync != null) ctx.removeThemeListener(themeSync);
        statusTimer.stop();
        ctx.refresher.remove(this);
        ctx.selection.removeListener(this);
        ctx.undo.removeListener(undoListener);
        List<View> vs = new ArrayList<>(views.values());
        vs.forEach(View::dispose);
    }
}
