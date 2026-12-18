package io.attacksurfacemapper.ui.graph;

import io.attacksurfacemapper.graph.EndpointFilter;
import io.attacksurfacemapper.graph.Projections;
import io.attacksurfacemapper.layout.Scene;
import io.attacksurfacemapper.model.Annotation;
import io.attacksurfacemapper.model.ChangeKind;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.LayoutPos;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.ui.Ui;
import io.attacksurfacemapper.ui.UiContext;
import io.attacksurfacemapper.ui.View;
import io.attacksurfacemapper.util.Log;

import javax.swing.BorderFactory;
import javax.swing.JComponent;
import javax.swing.JMenuItem;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Point;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.util.EnumSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Base for canvas views: projections are computed off the EDT on a snapshot of the filter/options, stale results
 * are dropped by generation number, and rebuilds are debounced under live traffic.
 */
public abstract class GraphView implements View, GraphCanvas.Listener {
    protected final UiContext ctx;
    protected final GraphCanvas canvas;
    protected final JPanel root = new JPanel(new BorderLayout());
    protected final JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 3));
    protected final Projections.Options options = new Projections.Options();
    protected EndpointFilter filter = new EndpointFilter();
    private final AtomicLong generation = new AtomicLong();
    private final Timer debounce;
    private volatile long lastBuildMs;
    private boolean everBuilt;

    @SuppressWarnings("this-escape") // the timer only fires after construction
    protected GraphView(UiContext ctx) {
        this.ctx = ctx;
        this.canvas = new GraphCanvas(ctx.theme());
        toolbar.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, ctx.theme().line));
        root.add(toolbar, BorderLayout.NORTH);
        root.add(canvas, BorderLayout.CENTER);
        debounce = new Timer(700, e -> rebuild());
        debounce.setRepeats(false);
    }

    /** Subclass state is ready here (not in the constructor), so id()/title() are safe to call. */
    private boolean wired;

    private void wire() {
        if (wired) return;
        wired = true;
        canvas.setListener(this);
        canvas.getAccessibleContext().setAccessibleName(title() + " map");
        ctx.addThemeListener(themeListener);
    }

    /** Builds the scene; called on the layout thread inside model.read(). */
    protected abstract Scene project(ProjectModel m, EndpointFilter f, Projections.Options o, Projections.TextMeasure tm);

    protected GraphCanvas.TreeMode treeMode() { return GraphCanvas.TreeMode.NONE; }

    public GraphCanvas canvas() { return canvas; }

    @Override
    public JComponent component() {
        wire();
        return root;
    }

    @Override
    public void setFilter(EndpointFilter f) {
        filter = f;
        rebuild();
    }

    @Override
    public void refresh(Set<ChangeKind> kinds) {
        if (kinds.contains(ChangeKind.PROJECT)) {
            options.expanded.clear();
            options.collapsed.clear();
            rebuild();
            return;
        }
        if (affectedBy(kinds)) {
            // live traffic: at most one rebuild per debounce interval, longer for big graphs
            debounce.setInitialDelay((int) Math.min(3000, 500 + lastBuildMs * 3));
            if (!debounce.isRunning()) debounce.start();
        }
    }

    protected boolean affectedBy(Set<ChangeKind> kinds) {
        return kinds.contains(ChangeKind.ENDPOINTS) || kinds.contains(ChangeKind.EDGES) || kinds.contains(ChangeKind.ANNOTATIONS)
                || kinds.contains(ChangeKind.LAYOUT) || kinds.contains(ChangeKind.FINDINGS);
    }

    /** Recomputes the projection off the EDT; the newest request wins. */
    public void rebuild() {
        wire();
        long gen = generation.incrementAndGet();
        EndpointFilter f = filter.copy();
        Projections.Options o = snapshotOptions();
        Projections.TextMeasure tm = canvas.measure();
        ProjectModel m = ctx.model();
        ctx.layout(() -> {
            if (generation.get() != gen) return;
            long t0 = System.nanoTime();
            Scene s;
            try {
                o.pinned = m.read(() -> m.layout(id()));
                s = m.read(() -> project(m, f, o, tm));
            } catch (RuntimeException ex) {
                Log.error(title() + " layout failed", ex);
                return;
            }
            lastBuildMs = (System.nanoTime() - t0) / 1_000_000;
            SwingUtilities.invokeLater(() -> {
                if (generation.get() != gen) return;
                canvas.setTreeMode(treeMode());
                canvas.setScene(s, everBuilt);
                everBuilt = true;
                canvas.setHighlighted(ctx.selection.selected(), ctx.selection.primary());
                afterScene(s);
            });
        });
    }

    /** Runs the projection synchronously (tests, exports). */
    public Scene buildNow() {
        Projections.Options o = snapshotOptions();
        ProjectModel m = ctx.model();
        o.pinned = m.read(() -> m.layout(id()));
        return m.read(() -> project(m, filter.copy(), o, canvas.measure()));
    }

    /** Synchronous build + apply on the EDT (tests and exports). */
    public Scene applyNow() {
        wire();
        Scene s = buildNow();
        canvas.setTreeMode(treeMode());
        canvas.setScene(s, false);
        canvas.setHighlighted(ctx.selection.selected(), ctx.selection.primary());
        afterScene(s);
        return s;
    }

    public GraphCanvas.TreeMode currentTreeMode() { return treeMode(); }

    protected void afterScene(Scene s) {}

    private Projections.Options snapshotOptions() {
        Projections.Options o = new Projections.Options();
        o.expanded = new java.util.HashSet<>(options.expanded);
        o.collapsed = new java.util.HashSet<>(options.collapsed);
        o.autoExpandBudget = options.autoExpandBudget;
        o.overlay = options.overlay.isEmpty() ? EnumSet.noneOf(io.attacksurfacemapper.model.EdgeType.class) : EnumSet.copyOf(options.overlay);
        o.includeHeuristic = options.includeHeuristic;
        o.color = options.color;
        o.recordingId = options.recordingId;
        o.maxNodes = options.maxNodes;
        o.view = id();
        return o;
    }

    @Override
    public void selectionChanged(Object source) {
        canvas.setHighlighted(ctx.selection.selected(), ctx.selection.primary());
        canvas.setSelectedEdge(ctx.selection.selectedEdge());
        if (source != this && ctx.selection.primary() != null) reveal(ctx.selection.primary());
    }

    @Override
    public void reveal(String nodeId) {
        canvas.reveal(nodeId);
    }

    @Override public void focus() { canvas.requestFocusInWindow(); }
    @Override public void fitToScreen() { canvas.fit(); }
    @Override public void zoom(double f) { canvas.zoom(f); }
    @Override public boolean supportsZoom() { return true; }

    @Override
    public String counts() {
        Scene s = canvas.scene();
        long eps = s.nodes.stream().filter(n -> n.kind == Scene.NodeKind.ENDPOINT).count();
        return eps + " endpoint nodes, " + s.nodes.size() + " nodes, " + s.edges.stream().filter(e -> !"TREE".equals(e.type)).count()
                + " relations · zoom " + Math.round(canvas.scale() * 100) + "%";
    }

    // ------------------------------------------------------------------ canvas events

    @Override
    public void nodeClicked(Scene.Node n, boolean toggle) {
        if (n.refId == null) {
            if (n.expandable) toggleFolder(n);
            return;
        }
        if (toggle) {
            Set<String> sel = new LinkedHashSet<>(ctx.selection.selected());
            if (!sel.remove(n.refId)) sel.add(n.refId);
            ctx.selection.select(this, sel, sel.contains(n.refId) ? n.refId : ctx.selection.primary());
        } else ctx.selection.select(this, n.refId);
    }

    @Override
    public void nodeActivated(Scene.Node n) {
        if (n.refId == null && n.expandable) toggleFolder(n);
        else if (n.refId != null) ctx.selection.select(this, n.refId);
    }

    protected void toggleFolder(Scene.Node n) {
        if (n.collapsed) {
            options.collapsed.remove(n.id);
            options.expanded.add(n.id);
        } else {
            options.expanded.remove(n.id);
            options.collapsed.add(n.id);
        }
        rebuild();
    }

    @Override
    public void backgroundClicked() {
        ctx.selection.clear(this);
    }

    @Override
    public void lassoSelected(List<Scene.Node> nodes, boolean add) {
        Set<String> ids = new LinkedHashSet<>(add ? ctx.selection.selected() : Set.of());
        String primary = null;
        for (Scene.Node n : nodes) {
            if (n.refId == null) continue;
            ids.add(n.refId);
            if (primary == null) primary = n.refId;
        }
        ctx.selection.select(this, ids, primary);
    }

    @Override
    public void nodeMoved(Scene.Node n, double oldX, double oldY, boolean wasPinned) {
        ProjectModel m = ctx.model();
        String view = id(), nid = n.id;
        LayoutPos after = new LayoutPos(n.x, n.y, true);
        LayoutPos before = m.read(() -> m.layout(view).get(nid));
        m.write(() -> m.putLayout(view, nid, after));
        ctx.undo.push("Move node", () -> m.write(() -> {
            if (before == null) m.putLayout(view, nid, null);
            else m.putLayout(view, nid, before);
        }), () -> m.write(() -> m.putLayout(view, nid, after)));
    }

    @Override
    public void edgeClicked(Scene.Edge e) {
        if (e.refId != null) ctx.selection.selectEdge(this, e.refId);
    }

    @Override
    public void contextMenu(Scene.Node n, Point p) {
        JPopupMenu menu = new JPopupMenu();
        ProjectModel m = ctx.model();
        if (n != null) {
            if (n.expandable) menu.add(item(n.collapsed ? "Expand" : "Collapse", () -> toggleFolder(n)));
            if (n.pinned) menu.add(item("Unpin (return to automatic layout)", () -> {
                String view = id(), nid = n.id;
                LayoutPos before = m.read(() -> m.layout(view).get(nid));
                m.write(() -> m.putLayout(view, nid, null));
                ctx.undo.push("Unpin node", () -> m.write(() -> { if (before != null) m.putLayout(view, nid, before); }),
                        () -> m.write(() -> m.putLayout(view, nid, null)));
            }));
            if (n.refId != null) {
                Endpoint e = m.read(() -> m.endpoint(n.refId));
                if (e != null) {
                    Annotation a = m.read(() -> m.annotation(e.id()));
                    menu.add(item(a.bookmarked() ? "Remove bookmark" : "Bookmark", () -> editAnnotation(e.id(), a, a.withBookmarked(!a.bookmarked()), "Bookmark")));
                    menu.add(item("Hide from views", () -> editAnnotation(e.id(), a, a.withHidden(true), "Hide endpoint")));
                    menu.add(item("Copy URL", () -> copy(e.origin().label() + e.examples().stream().findFirst().orElse(e.template()))));
                    menu.add(item("Copy path template", () -> copy(e.method() + " " + e.origin().label() + e.displayPath())));
                    menu.addSeparator();
                    menu.add(io.attacksurfacemapper.ui.AiMenu.analyze(ctx, canvas, e.id()));
                }
            }
            menu.addSeparator();
        }
        menu.add(item("Fit to screen (F)", canvas::fit));
        menu.add(item(canvas.showLegend() ? "Hide legend (L)" : "Show legend (L)", () -> canvas.setShowLegend(!canvas.showLegend())));
        menu.add(item(canvas.showMinimap() ? "Hide minimap (M)" : "Show minimap (M)", () -> canvas.setShowMinimap(!canvas.showMinimap())));
        menu.add(item("Unpin all nodes in this view", () -> {
            Map<String, LayoutPos> before = m.read(() -> Map.copyOf(m.layout(id())));
            m.write(() -> m.clearLayout(id(), false));
            ctx.undo.push("Unpin all", () -> m.write(() -> before.forEach((k, v) -> m.putLayout(id(), k, v))),
                    () -> m.write(() -> m.clearLayout(id(), false)));
        }));
        menu.show(canvas, p.x, p.y);
    }

    private void editAnnotation(String id, Annotation before, Annotation after, String label) {
        ProjectModel m = ctx.model();
        m.write(() -> m.putAnnotation(after));
        ctx.undo.push(label, () -> m.write(() -> m.putAnnotation(before)), () -> m.write(() -> m.putAnnotation(after)));
        ctx.refresher.flushNow();
    }

    private static void copy(String s) {
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(s), null);
    }

    protected static JMenuItem item(String label, Runnable r) {
        JMenuItem i = new JMenuItem(label);
        i.addActionListener(e -> r.run());
        return i;
    }

    protected void addToolbarLabel(String text) {
        toolbar.add(Ui.muted(text, ctx.theme()));
    }

    private final Runnable themeListener = () -> javax.swing.SwingUtilities.invokeLater(this::themeChanged);

    private void themeChanged() {
        canvas.setTheme(ctx.theme());
        rebuild();
    }

    @Override
    public void dispose() {
        ctx.removeThemeListener(themeListener);
        debounce.stop();
        generation.incrementAndGet();
    }
}
